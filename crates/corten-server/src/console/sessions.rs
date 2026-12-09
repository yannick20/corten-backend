//! Sessions console (niveau 1) : change password, logout-all, liste des
//! sessions développeur, révocation ciblée.
//!
//! Mêmes garanties que le niveau 2 (§ sessions AUTH), sur les tables
//! dédiées console — jamais de mélange entre les deux niveaux.

use crate::gateway::RequireConsole;
use crate::AppState;
use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::console_auth::{ConsoleChangePasswordRequest, ConsoleSessionDto};
use corten_core::ApiError;
use uuid::Uuid;

/// POST /console/auth/password — changement de mot de passe développeur.
/// Vérifie l'ancien (Argon2), révoque TOUTES les sessions console dans la
/// même transaction. Le client doit se reconnecter.
pub async fn change_password(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Json(body): Json<ConsoleChangePasswordRequest>,
) -> Result<StatusCode, ApiError> {
    let developer_id = ctx.0.developer_id();

    // Anti brute-force sur l'ancien mot de passe : 5 essais / 15 min.
    crate::gateway::auth_throttle::throttle(
        &state,
        "password",
        &developer_id.to_string(),
        crate::gateway::auth_throttle::limits::PASSWORD_MAX,
        crate::gateway::auth_throttle::limits::PASSWORD_WINDOW.as_secs() as i64,
    )
    .await?;

    if body.new_password.len() < 8 {
        return Err(ApiError::BadRequest(
            "new password must be at least 8 characters".into(),
        ));
    }

    let developer = sqlx::query!(
        "SELECT password_hash FROM developers WHERE id = $1",
        developer_id,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::Unauthorized)?;

    let parsed = PasswordHash::new(&developer.password_hash)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("argon2 parse: {e}")))?;
    Argon2::default()
        .verify_password(body.current_password.as_bytes(), &parsed)
        .map_err(|_| ApiError::Unauthorized)?;

    let salt = SaltString::generate(&mut OsRng);
    let new_hash = Argon2::default()
        .hash_password(body.new_password.as_bytes(), &salt)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("argon2: {e}")))?
        .to_string();

    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("tx: {e}")))?;

    sqlx::query!(
        "UPDATE developers SET password_hash = $2 WHERE id = $1",
        developer_id,
        new_hash,
    )
    .execute(&mut *tx)
    .await?;

    sqlx::query!(
        "UPDATE console_refresh_tokens SET revoked_at = now()
         WHERE developer_id = $1 AND revoked_at IS NULL",
        developer_id,
    )
    .execute(&mut *tx)
    .await?;

    tx.commit()
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("tx commit: {e}")))?;

    crate::console::audit::record(
        &state.db,
        Some(developer_id),
        None,
        crate::console::audit::actions::PASSWORD_CHANGED,
        "password",
        "",
        true,
        serde_json::json!({ "sessions_revoked": true }),
    )
    .await;
    tracing::info!(dev = %developer_id, "console password changed, all sessions revoked");

    Ok(StatusCode::NO_CONTENT)
}

/// POST /console/auth/logout-all — révoque toutes les sessions console du
/// développeur ("se déconnecter de tous les appareils").
pub async fn logout_all(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
) -> Result<StatusCode, ApiError> {
    let developer_id = ctx.0.developer_id();

    sqlx::query!(
        "UPDATE console_refresh_tokens SET revoked_at = now()
         WHERE developer_id = $1 AND revoked_at IS NULL",
        developer_id,
    )
    .execute(&state.db)
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

/// GET /console/auth/sessions — sessions console actives (appareils).
pub async fn list_sessions(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
) -> Result<Json<corten_core::ApiResponse<Vec<ConsoleSessionDto>>>, ApiError> {
    let sessions = sqlx::query_as!(
        ConsoleSessionDto,
        r#"
        SELECT id, device_name, platform, created_at
        FROM console_refresh_tokens
        WHERE developer_id = $1 AND revoked_at IS NULL AND expires_at > now()
        ORDER BY created_at DESC
        "#,
        ctx.0.developer_id(),
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(corten_core::ApiResponse::from(sessions)))
}

/// DELETE /console/auth/sessions/{id} — révocation ciblée (filtre
/// developer_id : on ne révoque que SES sessions, 404 sinon).
pub async fn revoke_session(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(session_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let result = sqlx::query!(
        "UPDATE console_refresh_tokens SET revoked_at = now()
         WHERE id = $1 AND developer_id = $2 AND revoked_at IS NULL",
        session_id,
        ctx.0.developer_id(),
    )
    .execute(&state.db)
    .await?;

    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound("session".into()));
    }

    Ok(StatusCode::NO_CONTENT)
}
