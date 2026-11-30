//! Enregistrement des appareils push (cahier §2.5).
//! JWT utilisateur requis : un appareil appartient à un UTILISATEUR
//! final, jamais à une api_key (serveur-à-serveur).

use crate::gateway::RequireAuth;
use crate::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::push::RegisterDevice;
use corten_core::ApiError;
use uuid::Uuid;

/// POST /v1/devices — enregistre (ou met à jour) l'appareil de
/// l'utilisateur authentifié. Le token est chiffré (AES-256-GCM, clé
/// projet) avant insertion — jamais de token push en clair en base
/// (mcd.md §2.1).
pub async fn register_device(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    Json(body): Json<RegisterDevice>,
) -> Result<StatusCode, ApiError> {
    let ctx = ctx.0;
    let Some(user_id) = ctx.user_id else {
        return Err(ApiError::Unauthorized); // api_key seul : pas d'appareil
    };

    if !matches!(body.platform.as_str(), "ios" | "android" | "web") {
        return Err(ApiError::BadRequest(
            "platform must be ios, android or web".into(),
        ));
    }

    // Web Push : endpoint + keys obligatoires ; natifs : token obligatoire.
    if body.platform == "web" && body.endpoint.is_none() {
        return Err(ApiError::BadRequest(
            "web devices require endpoint + keys".into(),
        ));
    }
    if body.platform != "web" && body.token.is_none() {
        return Err(ApiError::BadRequest(format!(
            "{} devices require a push token",
            body.platform
        )));
    }

    // Token chiffré avant stockage (clé dérivée du projet, ADR #4).
    let key = crate::crypto::project_key(&state.config.encryption_master_key, ctx.project_id);
    let push_token_encrypted = match (&body.token, &body.endpoint) {
        (Some(t), _) => crate::crypto::seal_bytes(&key, t.as_bytes())?,
        (None, Some(ep)) => crate::crypto::seal_bytes(&key, ep.as_bytes())?,
        _ => {
            return Err(ApiError::BadRequest(
                "missing push token or endpoint".into(),
            ))
        }
    };

    // Upsert : un appareil = une identité (platform, app_id, user).
    sqlx::query!(
        r#"
        INSERT INTO devices (id, user_id, platform, push_token, app_id, endpoint, keys)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        ON CONFLICT (platform, app_id, user_id) DO UPDATE SET
            push_token = EXCLUDED.push_token,
            endpoint = EXCLUDED.endpoint,
            keys = EXCLUDED.keys
        "#,
        Uuid::now_v7(),
        user_id,
        body.platform,
        push_token_encrypted,
        body.app_id,
        body.endpoint,
        body.keys,
    )
    .execute(&state.db)
    .await?;

    tracing::info!(user = %user_id, platform = %body.platform, "device registered");

    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /v1/devices/{id} — désenregistre un appareil (désinstallation,
/// logout). Filtré par user : on ne supprime que SES appareils.
pub async fn delete_device(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    Path(device_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let Some(user_id) = ctx.0.user_id else {
        return Err(ApiError::Unauthorized);
    };

    let result = sqlx::query!(
        "DELETE FROM devices WHERE id = $1 AND user_id = $2",
        device_id,
        user_id,
    )
    .execute(&state.db)
    .await?;

    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound("device".into()));
    }

    Ok(StatusCode::NO_CONTENT)
}
