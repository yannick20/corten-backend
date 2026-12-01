//! Module PUSH : enregistrement d'appareils, file de jobs, workers.
//!
//! V1 (ce module) : workers **internes** (tokio task, SKIP LOCKED sur
//! PostgreSQL — arch. §5 le migrera vers Redis pub/sub sans changer l'API).
//! V2 : extraction en workers indépendants (arch. §5.3).
//!
//! Providers réels (APNs/FCM/Web Push) : PR suivantes. En attendant le
//! worker tourne en mode **echo** : les jobs sont marqués `sent` avec un
//! log détaillé — toute la mécanique de file/retry/purge est éprouvée.

pub mod devices;
pub mod dispatcher;
pub mod providers;
pub mod triggers;
pub mod webpush;

pub use triggers::{delete_trigger, list_triggers, set_trigger};
pub use webpush::console_vapid_public;

pub use devices::{delete_device, register_device};
pub use dispatcher::spawn_worker;

use crate::gateway::RequireAuth;
use crate::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::push::SendPushRequest;
use uuid::Uuid;

/// POST /v1/push — dépose des notifications pour des utilisateurs ciblés.
/// 202 immédiat : les workers prennent le relais (job en file).
pub async fn send(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    Json(body): Json<SendPushRequest>,
) -> Result<StatusCode, ApiError> {
    let ctx = ctx.0;

    // Quota push : dépassement hard → 402 (lectures jamais bloquées).
    #[cfg(not(feature = "self-hosted"))]
    if let Some(redis) = state.redis.clone() {
        let max_pushes: i64 = sqlx::query_scalar!(
            r#"
            SELECT p.max_pushes
            FROM subscriptions s JOIN plans p ON p.code = s.plan_code
            WHERE s.project_id = $1 AND s.status = 'active'
            "#,
            ctx.project_id
        )
        .fetch_optional(&state.db)
        .await?
        .unwrap_or(1000);

        let (period_key, _today) =
            crate::gateway::quota_middleware::period_of_plan(&state.db, ctx.project_id).await;
        let key = format!("q:{}:{}:push", ctx.project_id, period_key);

        let mut conn = redis::aio::ConnectionManager::clone(&redis);
        let (count,): (i64,) = redis::pipe()
            .atomic()
            .cmd("INCR")
            .arg(&key)
            .cmd("EXPIRE")
            .arg(&key)
            .arg(172_800i64)
            .ignore()
            .query_async(&mut conn)
            .await
            .map_err(|e| ApiError::Internal(anyhow::anyhow!("redis: {e}")))?;

        if count + body.user_ids.len() as i64 > max_pushes {
            return Err(ApiError::PaymentRequired {
                resource: "push notifications".into(),
            });
        }
    }

    // Isolation tenant : ne cibler que des utilisateurs qui appartiennent
    // réellement à ce projet (empêche un projet B de notifier ou faire
    // purger les devices d'un utilisateur du projet A).
    let valid_user_ids: Vec<Uuid> = if body.user_ids.is_empty() {
        Vec::new()
    } else {
        sqlx::query_scalar!(
            "SELECT id FROM users WHERE project_id = $1 AND id = ANY($2)",
            ctx.project_id,
            &body.user_ids,
        )
        .fetch_all(&state.db)
        .await?
    };

    // Un job PAR utilisateur ciblé (un device par user, dispatch par plateforme).
    let mut inserted = 0;
    for user_id in &valid_user_ids {
        let rows = sqlx::query!(
            r#"
            INSERT INTO push_jobs (id, project_id, user_id, source, title, body, data)
            VALUES ($1, $2, $3, 'api', $4, $5, $6)
            "#,
            Uuid::now_v7(),
            ctx.project_id,
            user_id,
            body.title,
            body.body,
            body.data,
        )
        .execute(&state.db)
        .await?;
        inserted += rows.rows_affected() as usize;
    }

    tracing::info!(
        project = %ctx.project_id,
        jobs = inserted,
        "push jobs enqueued"
    );

    Ok(StatusCode::ACCEPTED)
}

use corten_core::ApiError;
