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

use crate::push::queue::{self, Mode};
use crate::AppState;
use sqlx::postgres::PgPoolOptions;
use std::time::Duration;
use uuid::Uuid;

pub const MAX_ATTEMPTS: i32 = 3;
const POLL_INTERVAL: Duration = Duration::from_secs(1);
const BATCH_SIZE: i64 = 20;

/// Démarré au boot : une task de dispatch (V1 mono-instance).
/// En mode Redis (`CORTEN_PUSH_QUEUE=redis`), la file est consommée par
/// les workers indépendants (`corten-worker`) — le dispatcher PG ne
/// démarre pas (aucun double envoi possible : les jobs sont `status='redis'`).
pub async fn spawn_worker(state: &AppState) -> anyhow::Result<()> {
    let cfg = state.config.clone();
    let _ = cfg;
    if queue::mode() == Mode::Redis {
        tracing::info!(
            "push queue = redis — in-process dispatcher disabled (corten-worker consumes)"
        );
        return Ok(());
    }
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
        SELECT id, project_id, user_id, title, body, data, attempts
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
        let outcome = dispatch_one(
            &db,
            job.id,
            job.project_id,
            job.user_id,
            &job.title,
            &job.body,
            &job.data,
        )
        .await;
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
pub enum PushError {
    /// Tokens morts (device désinstallé / expiré) : ids à purger.
    InvalidToken(Vec<Uuid>),
    /// Erreur transitoire : retenter (message d'erreur).
    Transient(String),
}

/// Dispatch un job vers les devices de l'utilisateur ciblé.
/// V1 echo : log détaillé par device. Les providers réels remplacent le
/// corps du match par plateforme.
/// Pub : partagé avec le worker indépendant (`corten-worker`).
pub async fn dispatch_one(
    db: &sqlx::PgPool,
    job_id: Uuid,
    project_id: Uuid,
    user_id: Option<Uuid>,
    title: &str,
    body: &str,
    data: &serde_json::Value,
) -> Result<(), PushError> {
    let Some(user_id) = user_id else {
        // Job sans user ciblé (source rule sans destinataire résolu).
        return Err(PushError::Transient("no target user".into()));
    };

    // Défense en profondeur multi-tenant : on vérifie encore au dispatch que
    // l'utilisateur appartient bien au projet du job.
    let devices = sqlx::query!(
        r#"
        SELECT d.id, d.platform, d.push_token, d.endpoint, d.keys
        FROM devices d
        JOIN users u ON u.id = d.user_id
        WHERE d.user_id = $1 AND u.project_id = $2
        "#,
        user_id,
        project_id,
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

    let mut dead_devices: Vec<Uuid> = Vec::new();
    let mut transient_errors: Vec<String> = Vec::new();

    // Payload JSON commun à toutes les plateformes.
    let payload = serde_json::json!({ "title": title, "body": body }).to_string();

    // Clé de chiffrement du projet (pour déchiffrer les tokens natifs).
    let master = std::env::var("CORTEN_ENCRYPTION_MASTER_KEY")
        .unwrap_or_else(|_| "dev-insecure-master-key".into());
    let project_key = crate::crypto::project_key(&master, project_id);

    for device in devices {
        // Token natif déchiffré (AES-GCM, clé projet) — APNs/FCM (PR suivante).
        let token_plain = crate::crypto::open_bytes(&project_key, &device.push_token)
            .map(|b| String::from_utf8_lossy(&b).to_string())
            .unwrap_or_default();

        match device.platform.as_str() {
            // Web Push : envoi réel (VAPID + RFC 8291) — PR actuelle.
            "web" => {
                let (Some(endpoint), Some(keys)) = (device.endpoint.clone(), device.keys.clone())
                else {
                    dead_devices.push(device.id); // abonnement incomplet : purge
                    continue;
                };
                let sub = match crate::push::webpush::subscription_from_parts(endpoint, keys) {
                    Ok(s) => s,
                    Err(_) => {
                        dead_devices.push(device.id); // clés invalides : purge
                        continue;
                    }
                };
                // VAPID du projet : clé privée déchiffrée depuis
                // push_credentials (générée au premier device web).
                let (public, private) =
                    match crate::push::webpush::ensure_vapid_with(db, project_id).await {
                        Ok(v) => v,
                        Err(e) => {
                            transient_errors.push(format!("vapid: {e}"));
                            continue;
                        }
                    };
                let _ = public; // sert au Service Worker du développeur
                match crate::push::webpush::send_web_push(&private, sub, &payload).await {
                    Ok(()) => tracing::info!(
                        job = %job_id,
                        project = %project_id,
                        device = %device.id,
                        title,
                        "🔔 web push delivered"
                    ),
                    Err(crate::push::webpush::WebPushSendError::DeadEndpoint) => {
                        dead_devices.push(device.id); // abonnement mort → purge
                    }
                    Err(crate::push::webpush::WebPushSendError::Transient(msg)) => {
                        transient_errors.push(msg);
                    }
                }
            }
            // Android (FCM HTTP v1) — envoi réel si credentials configurés.
            "android" => {
                let Some(fcm) = crate::console::credentials::reader::load_fcm(
                    db,
                    &std::env::var("CORTEN_ENCRYPTION_MASTER_KEY")
                        .unwrap_or_else(|_| "dev-insecure-master-key".into()),
                    project_id,
                )
                .await
                .map_err(|e| PushError::Transient(format!("fcm creds: {e}")))?
                else {
                    tracing::warn!(
                        job = %job_id,
                        project = %project_id,
                        "no FCM credentials — android push skipped"
                    );
                    continue;
                };
                match crate::push::providers::fcm_send(
                    &fcm.service_account_json,
                    &token_plain,
                    title,
                    body,
                    data,
                )
                .await
                {
                    Ok(()) => tracing::info!(
                        job = %job_id,
                        project = %project_id,
                        device = %device.id,
                        title,
                        "🤖 FCM push delivered"
                    ),
                    Err(crate::push::providers::FcmError::DeadToken) => {
                        dead_devices.push(device.id);
                    }
                    Err(crate::push::providers::FcmError::Transient(msg)) => {
                        transient_errors.push(msg);
                    }
                }
            }
            // iOS (APNs HTTP/2) — envoi réel si credentials configurés.
            "ios" => {
                let Some(apns) = crate::console::credentials::reader::load_apns(
                    db,
                    &std::env::var("CORTEN_ENCRYPTION_MASTER_KEY")
                        .unwrap_or_else(|_| "dev-insecure-master-key".into()),
                    project_id,
                )
                .await
                .map_err(|e| PushError::Transient(format!("apns creds: {e}")))?
                else {
                    tracing::warn!(
                        job = %job_id,
                        project = %project_id,
                        "no APNs credentials — ios push skipped"
                    );
                    continue;
                };
                match crate::push::providers::apns_send(
                    &apns.p8_content,
                    &apns.key_id,
                    &apns.team_id,
                    apns.sandbox,
                    &token_plain,
                    title,
                    body,
                    data,
                )
                .await
                {
                    Ok(()) => tracing::info!(
                        job = %job_id,
                        project = %project_id,
                        device = %device.id,
                        title,
                        "🍎 APNs push delivered"
                    ),
                    Err(crate::push::providers::ApnsError::DeadToken) => {
                        dead_devices.push(device.id);
                    }
                    Err(crate::push::providers::ApnsError::Transient(msg)) => {
                        transient_errors.push(msg);
                    }
                }
            }
            other => {
                tracing::warn!(platform = other, "unknown platform — skipped");
            }
        }
    }

    if !dead_devices.is_empty() {
        return Err(PushError::InvalidToken(dead_devices));
    }

    if let Some(e) = transient_errors.first() {
        return Err(PushError::Transient(e.clone()));
    }

    Ok(())
}
