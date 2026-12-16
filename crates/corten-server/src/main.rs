//! corten-server : binaire principal (gateway + tous les services).

use corten_server::{gateway, mailer, metering, realtime, storage, AppState, Config};
use sqlx::postgres::PgPoolOptions;
use std::time::Duration;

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

    // Sharding applicatif (V2) : CORTEN_SHARDS=url1,url2,… — chaque shard
    // est un Postgres indépendant (même schéma), migré au boot. Vide par
    // défaut → mono-base, tout passe dans le pool global.
    let mut shards = Vec::new();
    if let Ok(spec) = std::env::var("CORTEN_SHARDS") {
        for (i, url) in spec
            .split(',')
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .enumerate()
        {
            let pool = PgPoolOptions::new()
                .max_connections(10)
                .acquire_timeout(Duration::from_secs(5))
                .connect(url)
                .await?;
            sqlx::migrate!("../../migrations").run(&pool).await?;
            tracing::info!(shard = i, "shard connected + migrated");
            shards.push(pool);
        }
    }
    let shard_count = shards.len();

    let state = AppState {
        db,
        shards,
        route_cache: std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
        jwt_secret: config.jwt_secret.clone().into_bytes(),
        mailer: mailer::Mailer::from_config(),
        s3: storage::s3::S3Config::from_env(),
        #[cfg(not(feature = "self-hosted"))]
        redis,
        config: config.with_fresh_plan_cache(),
    };

    state.load_routes().await;

    // Listener PostgreSQL : NOTIFICATIONS doc_change → hub temps réel.
    realtime::spawn_listener(&state).await?;
    realtime::spawn_redis_subscriber(&state).await?;
    // Scheduler Cron Jobs (SKIP LOCKED, toutes éditions : Community + Cloud).
    corten_server::cron::spawn_worker(&state).await?;
    // Workers PUSH internes : consomment push_jobs (SKIP LOCKED) — cloud
    // uniquement (le module push n'est pas compilé en self-hosted).
    #[cfg(not(feature = "self-hosted"))]
    corten_server::push::spawn_worker(&state).await?;
    corten_server::webhooks::spawn_worker(&state).await?;
    // Consolidation des compteurs de quotas (Redis → usage_counters, cloud).
    metering::spawn_consolidation(&state).await?;

    // Édition Enterprise : sauvegardes managées quotidiennes (~02:00 UTC).
    #[cfg(feature = "managed-backups")]
    corten_server::console::backups::spawn_backup_worker(&state);
    metering::spawn_auto_archive(&state);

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
    if shard_count > 0 {
        tracing::info!(shards = shard_count, "project-data sharding enabled");
    }
    tracing::info!("corten-server listening on {}", bind);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await?;
    Ok(())
}

fn edition() -> &'static str {
    if cfg!(feature = "self-hosted") {
        "self-hosted (no quotas, no metering)"
    } else {
        "cloud (quota counting enabled)"
    }
}
