//! Module PUSH : envoi multi-plateforme (APNs / FCM / Web Push).
//!
//! V1 : les workers sortants ne sont pas implémentés (credentials
//! développeur requis) — l'API accepte les requêtes, persiste les appareils
//! et journalise les envois. V2 : extraction en workers indépendants avec
//! file d'attente Redis (architecture §5).

use crate::gateway::RequireAuth;
use crate::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::push::SendPushRequest;
use corten_core::ApiError;

/// POST /v1/push — envoie une notification à des utilisateurs finaux.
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

        // Compteur sur la période du plan (même clé que la gateway).
        let (period_key, _reset) =
            crate::gateway::quota_middleware::period_of_plan(&state.db, ctx.project_id).await;
        let key = format!("q:{}:{}:push", ctx.project_id, period_key);

        let mut conn = redis;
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

        if count > max_pushes {
            return Err(ApiError::PaymentRequired {
                resource: "push notifications".into(),
            });
        }
    }

    // Appareils des utilisateurs ciblés (tokens chiffrés en base).
    let user_ids: Vec<uuid::Uuid> = body.user_ids.clone();
    let devices = sqlx::query_scalar!(
        r#"
        SELECT d.platform FROM devices d
        JOIN users u ON u.id = d.user_id
        WHERE u.project_id = $1 AND d.user_id = ANY($2)
        "#,
        ctx.project_id,
        &user_ids,
    )
    .fetch_all(&state.db)
    .await?;

    // V1 : journalisation — les workers APNs/FCM/WebPush sont branchés ici
    // avec les credentials du développeur (phase d'intégration).
    tracing::info!(
        project = %ctx.project_id,
        targets = devices.len(),
        title = %body.title,
        "push accepted (workers pending integration)"
    );

    Ok(StatusCode::ACCEPTED)
}
