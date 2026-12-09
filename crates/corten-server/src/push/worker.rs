//! Worker PUSH indépendant (V2, arch. §5.3) — logique du binaire `corten-worker`.
//!
//! Consomme le stream Redis `corten:push:queue` en consumer group
//! `push-workers` (XREADGROUP) — plusieurs workers scalent sans collision.
//!
//! - Traitement : réutilise `dispatch_one` (providers web/android/ios réels)
//!   puis met à jour `push_jobs` (audit) et `XACK` le message.
//! - Retry : erreur transitoire → pas de XACK (message PENDING) ; un
//!   XAUTOCLAIM périodique reprend les messages abandonnés (worker mort).
//!   Après `MAX_ATTEMPTS` échecs : XACK + stream dead-letter
//!   `corten:push:queue:dead` + job `failed` en base.
//! - Tokens morts : purge des devices + XACK immédiat (jamais de retry).
//!
//! Env : CORTEN_DATABASE_URL, CORTEN_REDIS_URL, CORTEN_WORKER_NAME
//! (facultatif, défaut `worker-<pid>`), CORTEN_ENCRYPTION_MASTER_KEY
//! (déchiffrement des tokens — identique au serveur).

use super::dispatcher::{dispatch_one, PushError, MAX_ATTEMPTS};
use super::queue::{DEAD_KEY, GROUP, QUEUE_KEY};
use sqlx::postgres::PgPoolOptions;
use std::time::Duration;
use uuid::Uuid;

/// Secondes d'inactivité d'un message PENDING avant qu'un autre worker
/// ne le réclame (XAUTOCLAIM MIN-IDLE-TIME) — un envoi réel peut être lent.
const CLAIM_IDLE_MS: u64 = 60_000;
/// Période entre deux passes de réclamation des messages orphelins.
const CLAIM_EVERY: Duration = Duration::from_secs(30);
/// Blocage XREADGROUP : réactif aux nouveaux messages sans bouffer de CPU.
const BLOCK_MS: u64 = 5_000;

/// Point d'entrée du worker (appelé par le binaire `corten-worker`).
/// Boucle infinie : XREADGROUP + passes XAUTOCLAIM périodiques.
pub async fn run() -> anyhow::Result<()> {
    let db = PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(5))
        .connect(
            &std::env::var("CORTEN_DATABASE_URL")
                .unwrap_or_else(|_| "postgres://corten:corten@localhost:5432/corten".into()),
        )
        .await?;
    tracing::info!("worker connected to postgres");

    let redis_url = std::env::var("CORTEN_REDIS_URL")
        .map_err(|_| anyhow::anyhow!("CORTEN_REDIS_URL requis pour corten-worker"))?;
    let client = redis::Client::open(redis_url.as_str())?;
    let mut conn = redis::aio::ConnectionManager::new(client).await?;
    tracing::info!("worker connected to redis");

    let consumer = std::env::var("CORTEN_WORKER_NAME")
        .unwrap_or_else(|_| format!("worker-{}", std::process::id()));

    // Consumer group : créé une fois, idempotent (BUSYGROUP = déjà là).
    let mut g = redis::cmd("XGROUP");
    g.arg("CREATE")
        .arg(QUEUE_KEY)
        .arg(GROUP)
        .arg("$")
        .arg("MKSTREAM");
    if let Err(e) = g.query_async::<String>(&mut conn).await {
        if !e.to_string().contains("BUSYGROUP") {
            return Err(e.into());
        }
    }
    tracing::info!(%consumer, %QUEUE_KEY, %GROUP, "push worker started");

    let mut claim_tick = tokio::time::interval(CLAIM_EVERY);
    claim_tick.tick().await; // premier tick immédiat : consommé, pas de passe à t=0

    loop {
        tokio::select! {
            _ = claim_tick.tick() => {
                // Messages PENDING dont le worker d'origine est mort (crash,
                // réseau) : on les réclame et on les traite comme les autres.
                match xautoclaim(&mut conn, &consumer).await {
                    Ok(entries) if !entries.is_empty() => {
                        tracing::info!(count = entries.len(), "reclaimed orphaned messages");
                        process(&db, &mut conn, &consumer, entries).await;
                    }
                    Ok(_) => {}
                    Err(e) => tracing::error!(error = %e, "XAUTOCLAIM failed"),
                }
            }
            result = xreadgroup(&mut conn, &consumer) => {
                match result {
                    Ok(Some(streams)) => {
                        let entries: StreamEntries =
                            streams.into_iter().flat_map(|(_, e)| e).collect();
                        process(&db, &mut conn, &consumer, entries).await
                    }
                    Ok(None) => {}
                    Err(e) => tracing::error!(error = %e, "XREADGROUP failed"),
                }
            }
        }
    }
}

/// XREADGROUP : nouveaux messages du group (curseur `>`), blocage 5 s.
async fn xreadgroup(
    conn: &mut redis::aio::ConnectionManager,
    consumer: &str,
) -> redis::RedisResult<Option<Vec<(String, StreamEntries)>>> {
    redis::cmd("XREADGROUP")
        .arg("GROUP")
        .arg(GROUP)
        .arg(consumer)
        .arg("BLOCK")
        .arg(BLOCK_MS)
        .arg("COUNT")
        .arg(10i64)
        .arg("STREAMS")
        .arg(QUEUE_KEY)
        .arg(">")
        .query_async(conn)
        .await
}

type StreamEntries = Vec<(String, Vec<(String, String)>)>;

/// XAUTOCLAIM : reprend les messages du group PENDING depuis > 60 s
/// (RESP2 : tableau [next-curseur, entries]).
async fn xautoclaim(
    conn: &mut redis::aio::ConnectionManager,
    consumer: &str,
) -> anyhow::Result<StreamEntries> {
    let claimed: redis::Value = redis::cmd("XAUTOCLAIM")
        .arg(QUEUE_KEY)
        .arg(GROUP)
        .arg(consumer)
        .arg(CLAIM_IDLE_MS)
        .arg("0-0")
        .arg("COUNT")
        .arg(10i64)
        .query_async(conn)
        .await?;
    // Redis ≥ 6.2 renvoie [curseur, entries, ids-supprimés] — on prend entries.
    if let redis::Value::Array(items) = claimed {
        if items.len() >= 2 {
            if let redis::Value::Array(entries) = &items[1] {
                return Ok(entries.iter().filter_map(parse_entry).collect());
            }
        }
    }
    Ok(Vec::new())
}

fn parse_entry(v: &redis::Value) -> Option<(String, Vec<(String, String)>)> {
    if let redis::Value::Array(pair) = v {
        if pair.len() == 2 {
            let id = match &pair[0] {
                redis::Value::BulkString(d) => String::from_utf8_lossy(d).to_string(),
                redis::Value::SimpleString(s) => s.clone(),
                _ => return None,
            };
            let fields = match &pair[1] {
                redis::Value::Array(fl) => fl
                    .chunks(2)
                    .filter_map(|c| match (&c[0], &c[1]) {
                        (redis::Value::BulkString(k), redis::Value::BulkString(v)) => Some((
                            String::from_utf8_lossy(k).to_string(),
                            String::from_utf8_lossy(v).to_string(),
                        )),
                        _ => None,
                    })
                    .collect(),
                _ => return None,
            };
            return Some((id, fields));
        }
    }
    None
}

/// Traite un lot d'entrées du stream : dispatch + audit PG + ack.
async fn process(
    db: &sqlx::PgPool,
    conn: &mut redis::aio::ConnectionManager,
    consumer: &str,
    entries: StreamEntries,
) {
    for (stream_id, fields) in entries {
        let job_id: Option<Uuid> = fields
            .iter()
            .find(|(k, _)| k == "job_id")
            .and_then(|(_, v)| v.parse().ok());
        let Some(job_id) = job_id else {
            // Entrée inexploitable : on ne la laisse pas bloquer le PEL.
            tracing::warn!(id = %stream_id, "entry without job_id — acked/discarded");
            let _ = xack(conn, &stream_id).await;
            continue;
        };

        // État du job en base (audit) : absent ou déjà finalisé → ack simple.
        let row = sqlx::query!(
            "SELECT project_id, user_id, title, body, data, attempts, status
             FROM push_jobs WHERE id = $1",
            job_id
        )
        .fetch_optional(db)
        .await;
        let Some(job) = row.ok().flatten() else {
            tracing::debug!(%job_id, id = %stream_id, "job row missing/finalized — acked");
            let _ = xack(conn, &stream_id).await;
            continue;
        };
        if job.status == "sent" {
            let _ = xack(conn, &stream_id).await;
            continue;
        }
        if job.attempts >= MAX_ATTEMPTS {
            to_dead(db, conn, &stream_id, &job_id, job.attempts, "max attempts").await;
            continue;
        }

        match dispatch_one(
            db,
            job_id,
            job.project_id,
            job.user_id,
            &job.title,
            &job.body,
            &job.data,
        )
        .await
        {
            Ok(()) => {
                let _ = sqlx::query!(
                    "UPDATE push_jobs SET status = 'sent', sent_at = now() WHERE id = $1",
                    job_id
                )
                .execute(db)
                .await;
                ack(conn, &stream_id, job_id, consumer).await;
                tracing::info!(%job_id, consumer, "push job sent (redis worker)");
            }
            Err(PushError::InvalidToken(devices)) => {
                for d in devices {
                    let _ = sqlx::query!("DELETE FROM devices WHERE id = $1", d)
                        .execute(db)
                        .await;
                }
                let _ = sqlx::query!(
                    "UPDATE push_jobs SET status = 'invalid_token', attempts = attempts + 1,
                     last_error = 'devices purged (uninstalled/expired)' WHERE id = $1",
                    job_id
                )
                .execute(db)
                .await;
                ack(conn, &stream_id, job_id, consumer).await;
            }
            Err(PushError::Transient(e)) => {
                let attempts = job.attempts + 1;
                if attempts >= MAX_ATTEMPTS {
                    to_dead(db, conn, &stream_id, &job_id, attempts, &e).await;
                } else {
                    // Retry : pas de XACK — le message reste PENDING dans le
                    // group et sera repris par XAUTOCLAIM (autre worker ou lui-même).
                    let _ = sqlx::query!(
                        "UPDATE push_jobs SET attempts = $2, last_error = $3 WHERE id = $1",
                        job_id,
                        attempts,
                        e,
                    )
                    .execute(db)
                    .await;
                    tracing::warn!(%job_id, attempts, error = %e, "transient — will retry via claim");
                }
            }
        }
    }
}

/// Passage en dead-letter : XACK + job `failed` + copie dans le stream dead.
async fn to_dead(
    db: &sqlx::PgPool,
    conn: &mut redis::aio::ConnectionManager,
    stream_id: &str,
    job_id: &Uuid,
    attempts: i32,
    error: &str,
) {
    let _ = sqlx::query!(
        "UPDATE push_jobs SET status = 'failed', attempts = $2, last_error = $3 WHERE id = $1",
        job_id,
        attempts,
        error,
    )
    .execute(db)
    .await;
    let _: Result<(), _> = redis::cmd("XADD")
        .arg(DEAD_KEY)
        .arg("*")
        .arg("job_id")
        .arg(job_id.to_string())
        .arg("error")
        .arg(error)
        .query_async(conn)
        .await;
    let _ = xack(conn, stream_id).await;
    tracing::error!(%job_id, attempts, error, "push job dead-lettered");
}

/// XACK + trace ; un échec d'ack n'est pas fatal (XAUTOCLAIM reprendra).
async fn ack(
    conn: &mut redis::aio::ConnectionManager,
    stream_id: &str,
    job_id: Uuid,
    consumer: &str,
) {
    if let Err(e) = xack(conn, stream_id).await {
        tracing::warn!(%job_id, %stream_id, error = %e, "XACK failed (will be reclaimed)");
    } else {
        tracing::debug!(%job_id, %stream_id, consumer, "acked");
    }
}

async fn xack(conn: &mut redis::aio::ConnectionManager, stream_id: &str) -> anyhow::Result<()> {
    let _: i64 = redis::cmd("XACK")
        .arg(QUEUE_KEY)
        .arg(GROUP)
        .arg(stream_id)
        .query_async(conn)
        .await?;
    Ok(())
}
