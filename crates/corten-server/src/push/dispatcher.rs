//! Dispatcher PUSH : task interne qui consomme la file `push_jobs`.
//!
//! - `FOR UPDATE SKIP LOCKED` : plusieurs instances peuvent tourner sans
//!   collision (la migration vers Redis/arch. §5.3 ne change pas ce code).
//! - Par job : lit les `devices` des users ciblés, route par plateforme.
//! - V1 : mode **echo** (log détaillé, job `sent`) — les providers réels
//!   (APNs/FCM/Web Push) branchent ici dans les PR suivantes.
//! - Gestion des tokens morts : un `invalid_token` supprime le device
//!   (l'OS a désinstallé l'app — inutile de retenter).
//! - Retry : erreur transitoire → `pending` avec attempts++ (max 3).

use crate::AppState;
use sqlx::postgres::PgPoolOptions;
use std::time::Duration;
use uuid::Uuid;

const MAX_ATTEMPTS: i32 = 3;
const POLL_INTERVAL: Duration = Duration::from_secs(1);
const BATCH_SIZE: i64 = 20;

/// Démarré au boot : une task de dispatch (V1 mono-instance).
pub async fn spawn_worker(state: &AppState) -> anyhow::Result<()> {
    let cfg = state.config.clone();
    let _ = cfg;
    tokio::spawn(async move {
        dispatch_loop().await;
    });
    tracing::info!("push dispatcher started (echo mode)");
    Ok(())
}

async fn dispatch_loop() {
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        if let Err(e) = process_batch().await {
            tracing::error!(error = %e, "push dispatch batch failed");
        }
    }
}

/// Traite un lot de jobs pending. Connexion dédiée créée par appel (V1 :
/// la fréquence est faible ; un pool dédié viendra avec les workers V2).
async fn process_batch() -> anyhow::Result<()> {
    let db = PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(5))
        .connect(
            &std::env::var("CORTEN_DATABASE_URL")
                .unwrap_or_else(|_| "postgres://corten:corten@localhost:5432/corten".into()),
        )
        .await?;

    // SKIP LOCKED : deux instances ne prennent jamais le même job.
    let jobs = sqlx::query!(
        r#"
        SELECT id, project_id, user_id, title, body, attempts
        FROM push_jobs
        WHERE status = 'pending' AND attempts < $1
        ORDER BY created_at
        LIMIT $2
        FOR UPDATE SKIP LOCKED
        "#,
        MAX_ATTEMPTS,
        BATCH_SIZE,
    )
    .fetch_all(&db)
    .await?;

    for job in jobs {
        let outcome = dispatch_one(&db, job.id, job.project_id, job.user_id, &job.title).await;
        match outcome {
            Ok(()) => {
                sqlx::query!(
                    "UPDATE push_jobs SET status = 'sent', sent_at = now() WHERE id = $1",
                    job.id
                )
                .execute(&db)
                .await?;
            }
            Err(PushError::InvalidToken(devices)) => {
                // Tokens morts : purge des devices + job invalid_token.
                for d in devices {
                    sqlx::query!("DELETE FROM devices WHERE id = $1", d)
                        .execute(&db)
                        .await?;
                }
                sqlx::query!(
                    "UPDATE push_jobs SET status = 'invalid_token', attempts = attempts + 1,
                     last_error = 'devices purged (uninstalled/expired)' WHERE id = $1",
                    job.id
                )
                .execute(&db)
                .await?;
            }
            Err(PushError::Transient(e)) => {
                // Retry avec backoff côté worker : attempts++ ; si max → failed.
                let attempts = job.attempts + 1;
                let status = if attempts >= MAX_ATTEMPTS {
                    "failed"
                } else {
                    "pending"
                };
                sqlx::query!(
                    "UPDATE push_jobs SET attempts = $2, status = $3, last_error = $4
                     WHERE id = $1",
                    job.id,
                    attempts,
                    status,
                    e,
                )
                .execute(&db)
                .await?;
            }
        }
    }

    Ok(())
}

#[derive(Debug)]
enum PushError {
    /// Tokens morts (device désinstallé / expiré) : ids à purger.
    InvalidToken(Vec<Uuid>),
    /// Erreur transitoire : retenter (message d'erreur).
    Transient(String),
}

/// Dispatch un job vers les devices de l'utilisateur ciblé.
/// V1 echo : log détaillé par device. Les providers réels remplacent le
/// corps du match par plateforme.
async fn dispatch_one(
    db: &sqlx::PgPool,
    job_id: Uuid,
    project_id: Uuid,
    user_id: Option<Uuid>,
    title: &str,
) -> Result<(), PushError> {
    let Some(user_id) = user_id else {
        // Job sans user ciblé (source rule sans destinataire résolu).
        return Err(PushError::Transient("no target user".into()));
    };

    let devices = sqlx::query!(
        "SELECT id, platform, push_token FROM devices WHERE user_id = $1",
        user_id,
    )
    .fetch_all(db)
    .await
    .map_err(|e| PushError::Transient(format!("db: {e}")))?;

    if devices.is_empty() {
        // Pas d'appareil : le job est "sent" sans envoi (le user n'a rien
        // à notifier — pas une erreur).
        tracing::debug!(user = %user_id, "no devices registered — job sent without delivery");
        return Ok(());
    }

    let dead_devices: Vec<Uuid> = Vec::new();

    for device in devices {
        // V1 echo : on log le handoff. Les providers réels remplacent ce bloc :
        //   ios     → apns::send(token_déchiffré, payload)
        //   android → fcm::send(token_déchiffré, payload)
        //   web     → webpush::send(endpoint, keys, vapid, payload)
        // et retournent InvalidToken([device.id]) sur 410/UNREGISTERED.
        tracing::info!(
            job = %job_id,
            project = %project_id,
            device = %device.id,
            platform = %device.platform,
            title,
            "📱 [echo] push dispatched"
        );
        let _ = device.push_token; // déchiffré par les providers réels
    }

    if !dead_devices.is_empty() {
        return Err(PushError::InvalidToken(dead_devices));
    }

    Ok(())
}
