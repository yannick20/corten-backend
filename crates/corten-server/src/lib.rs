//! Bibliothèque interne de `corten-server` (utilisée par le binaire principal
//! et les tests d'intégration multi-tenant).
//!
//! Architecture V1 : mono-binaire mono-instance (ADR #2). Les modules sont
//! séparés dans le code mais compilés ensemble — extraction en services
//! autonomes possible en V2 sans réécriture (contrats via `corten-core`).

pub mod auth;
pub mod billing;
pub mod console;
pub mod contact;
pub mod cron;
pub mod crypto;
pub mod data;
pub mod gateway;
pub mod inapp;
pub mod mailer;
pub mod messaging;
pub mod metering;
pub mod notify;
pub mod realtime;
pub mod storage;
pub mod webhooks;

// PUSH & EDGE FUNCTIONS : cloud uniquement (décision d'édition — le
// binaire Community n'embarque NI ces modules NI leurs routes ; toute
// route oubliée qui y référencerait crate::push ou crate::functions
// casse la compilation self-hosted).
#[cfg(not(feature = "self-hosted"))]
pub mod functions;
#[cfg(not(feature = "self-hosted"))]
pub mod push;

#[derive(Clone)]
pub struct AppState {
    /// Base GLOBALE : tables console (developers, plans, subscriptions,
    /// audit_logs, mfa…) — jamais shardée.
    pub db: sqlx::PgPool,
    /// Shards de DONNÉES PROJET (documents, files, users, devices…).
    /// Vide (mono-base, défaut) → tout va dans `db`. Configuré par
    /// `CORTEN_SHARDS=url1,url2,…` — chaque URL est un Postgres indépendant
    /// dont le schéma est migré au boot.
    pub shards: Vec<sqlx::PgPool>,
    /// Cache de routage tenant → index de shard (mémoire, invalidé par
    /// l'admin après un rééquilibrage).
    pub route_cache:
        std::sync::Arc<std::sync::RwLock<std::collections::HashMap<uuid::Uuid, usize>>>,
    pub jwt_secret: Vec<u8>,
    #[cfg(not(feature = "self-hosted"))]
    pub redis: Option<redis::aio::ConnectionManager>,
    pub mailer: mailer::Mailer,
    pub s3: Option<storage::s3::S3Config>,
    pub config: Config,
}

impl AppState {
    /// Pool du shard responsable de `project_id`.
    ///
    /// Ordre de résolution :
    /// 1. cache mémoire (route éditée par une migration admin),
    /// 2. `projects.shard_id` en base (rééquilibrage v1.8.0),
    /// 3. sinon placement historique `hash(project_id) % N` (v1.4.0).
    ///
    /// Mono-base (défaut) : retourne toujours le pool global `db`.
    pub fn project_db(&self, project_id: uuid::Uuid) -> &sqlx::PgPool {
        let n = self.shards.len();
        if n == 0 {
            return &self.db;
        }
        // 1. cache mémoire (route éditée par une migration admin) — chargé
        //    au démarrage depuis projects.shard_id et mis à jour par l'admin
        if let Some(slot) = self.route_cache.read().unwrap().get(&project_id) {
            if *slot < n {
                return &self.shards[*slot];
            }
        }
        // 2. placement historique : hash stable % N (tenants sans route éditée)
        let bytes = project_id.as_bytes();
        let h = u64::from_le_bytes(bytes[..8].try_into().expect("16 bytes uuid"));
        let idx = (h % n as u64) as usize;
        self.route_cache.write().unwrap().insert(project_id, idx);
        &self.shards[idx]
    }

    /// Charge le mapping tenant → shard depuis la base globale
    /// (projects.shard_id — routes éditées par rééquilibrage). Appelé au
    /// démarrage et après chaque migration admin.
    pub async fn load_routes(&self) {
        let Ok(rows) = sqlx::query!("SELECT id, shard_id FROM projects WHERE shard_id IS NOT NULL")
            .fetch_all(&self.db)
            .await
        else {
            return;
        };
        let mut cache = self.route_cache.write().unwrap();
        for r in rows {
            if let Some(idx) = r.shard_id {
                if (idx as usize) < self.shards.len() {
                    cache.insert(r.id, idx as usize);
                }
            }
        }
    }

    /// Invalide la route en cache d'un tenant (après migration admin).
    pub fn invalidate_project_route(&self, project_id: uuid::Uuid) {
        self.route_cache.write().unwrap().remove(&project_id);
    }

    /// Force la route d'un tenant vers un shard (après bascule admin).
    pub fn set_route(&self, project_id: uuid::Uuid, idx: usize) {
        self.route_cache.write().unwrap().insert(project_id, idx);
    }

    /// Pools à sonder quand le projet d'une ressource est inconnu a priori
    /// (ex. téléchargement d'un fichier par son seul id). Mono-base : le
    /// global seul. Shardé : le global (console) puis chaque shard.
    pub fn lookup_pools(&self) -> Vec<&sqlx::PgPool> {
        if self.shards.is_empty() {
            vec![&self.db]
        } else {
            let mut v = vec![&self.db];
            v.extend(self.shards.iter());
            v
        }
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct Config {
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_database_url")]
    pub database_url: String,
    pub redis_url: Option<String>,
    #[serde(default = "default_jwt_secret")]
    pub jwt_secret: String,
    #[serde(default = "default_access_ttl")]
    pub access_token_ttl_secs: i64,
    #[serde(default = "default_refresh_ttl")]
    pub refresh_token_ttl_days: i64,
    #[serde(default = "default_master_key")]
    /// Clé maîtresse HKDF courante — scelle tout nouveau chiffrement.
    pub encryption_master_key: String,
    /// Toutes les clés maîtresses acceptées à l'ouverture (rotation sans
    /// downtime) : la 1re est la courante, les suivantes sont les anciennes.
    /// `CORTEN_ENCRYPTION_MASTER_KEYS=a,b` — par défaut : [encryption_master_key].
    #[serde(default)]
    pub encryption_master_keys: Vec<String>,
    /// Cache des limites de plan (~60 s) — middleware quotas.
    #[serde(skip)]
    plan_cache: gateway::quota_middleware::PlanCache,
}

impl Config {
    pub fn plan_cache(&self) -> &gateway::quota_middleware::PlanCache {
        &self.plan_cache
    }

    pub fn with_fresh_plan_cache(self) -> Self {
        Self {
            plan_cache: gateway::quota_middleware::PlanCache::new(),
            ..self
        }
    }

    /// Charge la configuration : env CORTEN_* > fichier corten.toml > défauts.
    pub fn load() -> anyhow::Result<Self> {
        // NOTE config 0.14 : avec `separator("__")`, même les clés
        // plates (CORTEN_BIND) deviennent illisibles (bug confirmé par
        // test). On n'utilise donc PAS separator : les variables sont
        // plates (CORTEN_DATABASE_URL). Les cas historiques à
        // double-underscore restent acceptés via env_flat().
        // CORTEN_ENCRYPTION_MASTER_KEYS (liste à virgules) est lue hors du
        // builder : le provider env plat ne sait pas désérialiser une liste.
        let rotated_keys_env = std::env::var("CORTEN_ENCRYPTION_MASTER_KEYS").ok();
        std::env::remove_var("CORTEN_ENCRYPTION_MASTER_KEYS");

        let builder = config::Config::builder()
            .add_source(config::File::with_name("corten").required(false))
            .add_source(config::Environment::with_prefix("CORTEN"));

        let mut config: Config = builder.build()?.try_deserialize()?;

        // Compat clés historiques à double underscore (avant le fix) :
        // CORTEN_DATABASE__URL, CORTEN_REDIS__URL, CORTEN_JWT__SECRET…
        if let Some(v) = env_flat("CORTEN_DATABASE__URL") {
            config.database_url = v;
        }
        if let Some(v) = env_flat("CORTEN_REDIS__URL") {
            config.redis_url = Some(v);
        }
        if let Some(v) = env_flat("CORTEN_JWT__SECRET") {
            config.jwt_secret = v;
        }
        if let Some(v) = env_flat("CORTEN_ENCRYPTION__MASTER__KEY") {
            config.encryption_master_key = v;
        }
        // Défaut : la clé courante seule (pas de rotation configurée).
        if config.encryption_master_keys.is_empty() {
            config.encryption_master_keys = vec![config.encryption_master_key.clone()];
        }
        // Rotation : liste de clés acceptées à l'ouverture (env, lu plus haut).
        if let Some(v) = rotated_keys_env {
            let keys: Vec<String> = v
                .split(',')
                .map(|k| k.trim().to_string())
                .filter(|k| !k.is_empty())
                .collect();
            if !keys.is_empty() {
                config.encryption_master_keys = keys;
            }
        }

        Ok(config)
    }

    /// Configuration minimale pour les tests d'intégration (sans Redis ni S3).
    pub fn for_tests(database_url: String) -> Self {
        Self {
            bind: "127.0.0.1:0".into(),
            database_url,
            redis_url: None,
            jwt_secret: "test-jwt-secret-must-stay-stable-during-run".into(),
            access_token_ttl_secs: default_access_ttl(),
            refresh_token_ttl_days: default_refresh_ttl(),
            encryption_master_key: "test-master-key-0123456789abcdef".into(),
            encryption_master_keys: vec!["test-master-key-0123456789abcdef".into()],
            plan_cache: gateway::quota_middleware::PlanCache::new(),
        }
    }
}

/// Charge un champ optionnel depuis l'env, en essayant le nom avec
/// séparateurs (compat : CORTEN_OAUTH_GOOGLE_CLIENTS).
fn env_flat(name: &str) -> Option<String> {
    let v = std::env::var(name).ok()?;
    (!v.is_empty()).then_some(v)
}

fn default_bind() -> String {
    "0.0.0.0:8080".into()
}
fn default_database_url() -> String {
    "postgres://corten:corten@localhost:5432/corten".into()
}
fn default_jwt_secret() -> String {
    "dev-insecure-change-me".into()
}
fn default_access_ttl() -> i64 {
    15 * 60
} // 15 minutes (cahier §3.1)
fn default_refresh_ttl() -> i64 {
    30
} // 30 jours
fn default_master_key() -> String {
    "dev-insecure-master-key".into()
}
