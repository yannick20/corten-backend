//! corten-server : binaire principal (gateway + tous les services).
//!
//! Architecture V1 : mono-binaire mono-instance (ADR #2). Les modules sont
//! séparés dans le code mais compilés ensemble — extraction en services
//! autonomes possible en V2 sans réécriture (contrats via `corten-core`).

mod auth;
mod console;
mod crypto;
mod data;
mod gateway;
mod mailer;
mod messaging;
mod push;
mod realtime;
mod storage;

use sqlx::postgres::PgPoolOptions;
use std::time::Duration;

#[derive(Clone)]
pub struct AppState {
    pub db: sqlx::PgPool,
    pub jwt_secret: Vec<u8>,
    #[cfg(not(feature = "self-hosted"))]
    pub redis: Option<redis::aio::ConnectionManager>,
    pub mailer: mailer::Mailer,
    pub s3: Option<storage::s3::S3Config>,
    pub config: Config,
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
    /// Clé maîtresse HKDF pour dériver les clés de chiffrement par projet.
    pub encryption_master_key: String,
    /// Cache des limites de plan (~60 s) — middleware quotas.
    #[serde(skip)]
    plan_cache: gateway::quota_middleware::PlanCache,
}

impl Config {
    pub fn plan_cache(&self) -> &gateway::quota_middleware::PlanCache {
        &self.plan_cache
    }
}

/// Charge un champ optionnel depuis l'env, en essayant le nom avec
/// séparateurs (compat : CORTEN_OAUTH_GOOGLE_CLIENTS). Le separator
/// du crate config (0.14) casse les clés plates (CORTEN_BIND illisible
/// avec separator "__") — on lit donc std::env directement pour les
/// clés composées.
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

impl Config {
    pub fn load() -> anyhow::Result<Self> {
        // Précedence : env CORTEN_* > fichier corten.toml > défauts.
        //
        // NOTE config 0.14 : avec `separator("__")`, même les clés
        // plates (CORTEN_BIND) deviennent illisibles (bug confirmé par
        // test). On n'utilise donc PAS separator : les variables sont
        // plates (CORTEN_DATABASE_URL). Les cas historiques à
        // double-underscore restent acceptés via env_flat().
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

        Ok(config)
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "corten_server=debug,tower_http=info".into()),
        )
        .init();

    let config = Config::load()?;
    let bind = config.bind.clone();
    tracing::info!(bind = %bind, edition = edition(), "starting corten-server");

    // Pool Postgres
    let db = PgPoolOptions::new()
        .max_connections(20)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&config.database_url)
        .await?;
    tracing::info!("database connection established");

    // Migrations (idempotent)
    sqlx::migrate!("../../migrations").run(&db).await?;
    tracing::info!("migrations applied");

    // Redis (cloud uniquement : compteurs de quotas + consolidation nocturne).
    #[cfg(not(feature = "self-hosted"))]
    let redis = match &config.redis_url {
        Some(url) => {
            let client = redis::Client::open(url.as_str())?;
            let manager = redis::aio::ConnectionManager::new(client).await?;
            tracing::info!("redis connection established (quota counting enabled)");
            Some(manager)
        }
        None => {
            tracing::warn!(
                "no redis configured — quota middleware will use best-effort passthrough"
            );
            None
        }
    };

    let state = AppState {
        db,
        jwt_secret: config.jwt_secret.clone().into_bytes(),
        mailer: mailer::Mailer::from_config(),
        s3: storage::s3::S3Config::from_env(),
        #[cfg(not(feature = "self-hosted"))]
        redis,
        config: Config {
            plan_cache: gateway::quota_middleware::PlanCache::new(),
            ..config
        },
    };

    // Listener PostgreSQL : NOTIFICATIONS doc_change → hub temps réel.
    realtime::spawn_listener(&state).await?;
    // Workers PUSH internes (V1) : consomment push_jobs (SKIP LOCKED).
    push::spawn_worker(&state).await?;

    // Bucket MinIO : créé au boot si absent (une seule requête) — avant le
    // move de state dans le router.
    if let Some(s3cfg) = &state.s3 {
        match storage::s3::ensure_bucket(s3cfg).await {
            Ok(()) => tracing::info!(bucket = %s3cfg.bucket, "s3 bucket ready"),
            Err(e) => {
                tracing::warn!(error = ?e, "s3 bucket init failed — uploads rejetteront à l'usage")
            }
        }
    }

    // Router principal
    let app = gateway::router(state);

    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!("corten-server listening on {}", bind);
    axum::serve(listener, app).await?;
    Ok(())
}

fn edition() -> &'static str {
    if cfg!(feature = "self-hosted") {
        "self-hosted (no quotas, no metering)"
    } else {
        "cloud (quota counting enabled)"
    }
}
