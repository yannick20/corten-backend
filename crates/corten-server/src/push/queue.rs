//! File PUSH — deux modes, choisis par `CORTEN_PUSH_QUEUE` :
//!
//! - `postgres` (défaut, V1) : les jobs restent dans la table `push_jobs`
//!   avec `status='pending'` ; le dispatcher interne (SKIP LOCKED) les
//!   consomme. Mono-instance.
//! - `redis` (V2) : le job est inséré en base avec `status='redis'`
//!   (audit/traçabilité, ignoré par le dispatcher PG) ET publié dans le
//!   stream Redis `corten:push:queue` ; les workers indépendants
//!   (`corten-worker`) le consomment en consumer group (`XREADGROUP`).
//!   Horizontal scaling sans SKIP LOCKED.
//!
//! Si Redis est indisponible au moment du XADD, le job est basculé en
//! `pending` (fallback PostgreSQL) — aucune notification perdue.

use uuid::Uuid;

pub const QUEUE_KEY: &str = "corten:push:queue";
pub const DEAD_KEY: &str = "corten:push:queue:dead";
/// Consumer group des workers extraits.
pub const GROUP: &str = "push-workers";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Postgres,
    Redis,
}

/// Mode de file actif. `CORTEN_PUSH_QUEUE=redis` sans `CORTEN_REDIS_URL`
/// → fallback PostgreSQL avec un warning (pas de job dans le vide).
pub fn mode() -> Mode {
    let wants_redis = std::env::var("CORTEN_PUSH_QUEUE")
        .unwrap_or_default()
        .eq_ignore_ascii_case("redis");
    if wants_redis {
        if std::env::var("CORTEN_REDIS_URL")
            .map(|u| !u.is_empty())
            .unwrap_or(false)
        {
            Mode::Redis
        } else {
            tracing::warn!(
                "CORTEN_PUSH_QUEUE=redis mais CORTEN_REDIS_URL absent — fallback postgres"
            );
            Mode::Postgres
        }
    } else {
        Mode::Postgres
    }
}

/// Connexion Redis partagée (ConnectionManager auto-reconnectant).
async fn redis_conn() -> anyhow::Result<redis::aio::ConnectionManager> {
    static CONN: tokio::sync::OnceCell<redis::aio::ConnectionManager> =
        tokio::sync::OnceCell::const_new();
    let conn = CONN
        .get_or_try_init(|| async {
            let url = std::env::var("CORTEN_REDIS_URL")
                .map_err(|_| anyhow::anyhow!("no CORTEN_REDIS_URL"))?;
            let client = redis::Client::open(url.as_str())?;
            Ok::<_, anyhow::Error>(redis::aio::ConnectionManager::new(client).await?)
        })
        .await?;
    Ok(conn.clone())
}

/// XADD du job dans le stream (best-effort : retourne Err → fallback PG).
async fn xadd_job(
    job_id: Uuid,
    project_id: Uuid,
    user_id: Option<Uuid>,
    title: &str,
    body: &str,
    data: &serde_json::Value,
) -> anyhow::Result<()> {
    let mut conn = redis_conn().await?;
    let mut cmd = redis::cmd("XADD");
    cmd.arg(QUEUE_KEY)
        .arg("*")
        .arg("job_id")
        .arg(job_id.to_string())
        .arg("project_id")
        .arg(project_id.to_string())
        .arg("user_id")
        .arg(user_id.map(|u: Uuid| u.to_string()).unwrap_or_default())
        .arg("title")
        .arg(title)
        .arg("body")
        .arg(body)
        .arg("data")
        .arg(data.to_string());
    let _: String = cmd.query_async(&mut conn).await?;
    Ok(())
}

/// Insère un job push. Un seul point d'entrée pour les 3 producteurs
/// (API `POST /v1/push`, déclencheurs DATA, messages) — le mode
/// (PG vs Redis) est appliqué uniformément.
pub async fn insert_job(
    db: &sqlx::PgPool,
    project_id: Uuid,
    user_id: Option<Uuid>,
    source: &str,
    title: &str,
    body: &str,
    data: &serde_json::Value,
) -> anyhow::Result<()> {
    let job_id = Uuid::now_v7();
    let redis_mode = mode() == Mode::Redis;
    let status = if redis_mode { "redis" } else { "pending" };

    sqlx::query!(
        r#"
        INSERT INTO push_jobs (id, project_id, user_id, source, title, body, data, status)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        "#,
        job_id,
        project_id,
        user_id,
        source,
        title,
        body,
        data,
        status,
    )
    .execute(db)
    .await?;

    if redis_mode {
        if let Err(e) = xadd_job(job_id, project_id, user_id, title, body, data).await {
            // Redis indisponible au moment de l'ajout : le job repasse en
            // file PostgreSQL — le dispatcher interne le reprendra.
            tracing::error!(%job_id, error = %e, "XADD failed — fallback to postgres queue");
            sqlx::query!(
                "UPDATE push_jobs SET status = 'pending' WHERE id = $1",
                job_id
            )
            .execute(db)
            .await?;
        }
    }
    Ok(())
}
