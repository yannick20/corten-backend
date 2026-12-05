//! Configuration OAuth PAR PROJET — vue console (niveau développeur,
//! propriétaire du projet).
//!
//! Le développeur déclare ses client_id / client_secret par fournisseur
//! (google | apple | github). Le secret est chiffré AES-256-GCM avec la
//! clé du projet et n'est JAMAIS renvoyé par l'API (masqué). Le handler
//! `/v1/auth/oauth/*` lit cette table d'abord, puis retombe sur les
//! variables d'environnement d'instance (CORTEN_OAUTH_*).

use crate::gateway::RequireConsole;
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::{ApiError, ApiResponse};
use serde::Deserialize;
use serde::Serialize;
use uuid::Uuid;

const PROVIDERS: [&str; 3] = ["google", "apple", "github"];

#[derive(Debug, Serialize)]
pub struct OAuthConfigDto {
    pub provider: String,
    pub client_id: String,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Résout le projet possédé par le développeur console (même logique que
/// les autres modules console — query param `project`).
async fn owned_project(
    state: &AppState,
    ctx: &RequireConsole,
    params: &std::collections::HashMap<String, String>,
) -> Result<Uuid, ApiError> {
    crate::console::security_rules::owned_project(state, ctx, params).await
}

/// GET /console/oauth?project={id} — configuration OAuth du projet
/// (client_id par fournisseur ; les secrets ne sont jamais exposés).
pub async fn list_oauth_configs(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<Vec<OAuthConfigDto>>>, ApiError> {
    let project_id = owned_project(&state, &ctx, &params).await?;

    let rows = sqlx::query!(
        r#"
        SELECT provider, client_id, updated_at
        FROM oauth_configs
        WHERE project_id = $1
        ORDER BY provider
        "#,
        project_id,
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(
        rows.into_iter()
            .map(|r| OAuthConfigDto {
                provider: r.provider,
                client_id: r.client_id,
                updated_at: r.updated_at,
            })
            .collect::<Vec<_>>(),
    )))
}

/// PUT /console/oauth/{provider}?project={id} — enregistre (ou remplace)
/// la configuration d'un fournisseur pour le projet.
#[derive(Debug, Deserialize)]
pub struct UpsertOAuthConfig {
    pub client_id: String,
    pub client_secret: String,
}

pub async fn upsert_oauth_config(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(provider): Path<String>,
    Query(params): Query<std::collections::HashMap<String, String>>,
    Json(body): Json<UpsertOAuthConfig>,
) -> Result<Json<ApiResponse<OAuthConfigDto>>, ApiError> {
    let project_id = owned_project(&state, &ctx, &params).await?;

    let provider = provider.to_lowercase();
    if !PROVIDERS.contains(&provider.as_str()) {
        return Err(ApiError::BadRequest(
            "provider must be google, apple or github".into(),
        ));
    }
    if body.client_id.trim().is_empty() || body.client_secret.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "client_id and client_secret are required".into(),
        ));
    }

    let key = crate::crypto::project_key(&state.config.encryption_master_key, project_id);
    let secret_enc = crate::crypto::seal_bytes(&key, body.client_secret.trim().as_bytes())?;

    let row = sqlx::query!(
        r#"
        INSERT INTO oauth_configs (id, project_id, provider, client_id, client_secret_enc)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (project_id, provider) DO UPDATE
        SET client_id = EXCLUDED.client_id,
            client_secret_enc = EXCLUDED.client_secret_enc,
            updated_at = now()
        RETURNING provider, client_id, updated_at
        "#,
        Uuid::now_v7(),
        project_id,
        provider,
        body.client_id.trim(),
        secret_enc,
    )
    .fetch_one(&state.db)
    .await?;

    tracing::info!(project = %project_id, provider = %provider, "oauth config saved (console)");

    Ok(Json(ApiResponse::from(OAuthConfigDto {
        provider: row.provider,
        client_id: row.client_id,
        updated_at: row.updated_at,
    })))
}

/// DELETE /console/oauth/{provider}?project={id} — supprime la config du
/// fournisseur (retour à la config d'instance / provider inactif).
pub async fn delete_oauth_config(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(provider): Path<String>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<StatusCode, ApiError> {
    let project_id = owned_project(&state, &ctx, &params).await?;

    let provider = provider.to_lowercase();
    let result = sqlx::query!(
        "DELETE FROM oauth_configs WHERE project_id = $1 AND provider = $2",
        project_id,
        provider,
    )
    .execute(&state.db)
    .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound("oauth config".into()));
    }

    tracing::info!(project = %project_id, provider = %provider, "oauth config deleted (console)");
    Ok(StatusCode::NO_CONTENT)
}
