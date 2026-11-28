//! Gestion des projets (console développeur) — disponible dans TOUTES
//! les éditions : c'est le minimum vital pour utiliser Corten en local
//! (créer un projet, récupérer son api_key).

use crate::gateway::RequireConsole;
use crate::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use base64::Engine;
use corten_core::{ApiError, ApiResponse};
use rand::RngCore;
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;

#[derive(Debug, Serialize)]
pub struct ProjectDto {
    pub id: Uuid,
    pub name: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Uniquement à la création et à la rotation : JAMAIS relu (hash en base).
    pub api_key: Option<String>,
}

fn hash_api_key(key: &str) -> String {
    Sha256::digest(key.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn generate_api_key() -> String {
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    format!(
        "corten_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)
    )
}

/// POST /console/projects — crée un projet + abonnement Free (cloud).
/// L'api_key est affichée UNE fois : seule la version hashée est stockée.
pub async fn create_project(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Json(body): Json<CreateProject>,
) -> Result<(StatusCode, Json<ApiResponse<ProjectDto>>), ApiError> {
    let developer_id = ctx.0.developer_id();
    let api_key = generate_api_key();
    let project_id = Uuid::now_v7();

    let project = sqlx::query!(
        r#"
        INSERT INTO projects (id, developer_id, name, api_key_hash)
        VALUES ($1, $2, $3, $4)
        RETURNING id, name, created_at
        "#,
        project_id,
        developer_id,
        body.name,
        hash_api_key(&api_key),
    )
    .fetch_one(&state.db)
    .await?;

    // Abonnement Free par défaut — cloud uniquement (pas de plans en
    // self-hosted : aucun quota n'est compté, la ligne est inutile).
    #[cfg(not(feature = "self-hosted"))]
    sqlx::query!(
        r#"
        INSERT INTO subscriptions (id, project_id, plan_code, status, period_start, period_end)
        VALUES ($1, $2, 'free', 'active', now(), now() + interval '30 days')
        "#,
        Uuid::now_v7(),
        project.id,
    )
    .execute(&state.db)
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::from(ProjectDto {
            id: project.id,
            name: project.name,
            created_at: project.created_at,
            api_key: Some(api_key),
        })),
    ))
}

#[derive(Debug, serde::Deserialize)]
pub struct CreateProject {
    pub name: String,
}

/// GET /console/projects — les projets du développeur connecté.
pub async fn list_projects(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
) -> Result<Json<ApiResponse<Vec<ProjectDto>>>, ApiError> {
    let projects: Vec<ProjectDto> = sqlx::query!(
        "SELECT id, name, created_at FROM projects WHERE developer_id = $1 ORDER BY created_at DESC",
        ctx.0.developer_id(),
    )
    .fetch_all(&state.db)
    .await?
    .into_iter()
    .map(|p| ProjectDto {
        id: p.id,
        name: p.name,
        created_at: p.created_at,
        api_key: None,
    })
    .collect();

    Ok(Json(ApiResponse::from(projects)))
}

/// POST /console/projects/:id/rotate-key — nouvelle api_key (l'ancienne
/// est invalidée immédiatement). Affichée une seule fois.
pub async fn rotate_api_key(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(project_id): Path<Uuid>,
) -> Result<Json<ApiResponse<ProjectDto>>, ApiError> {
    let developer_id = ctx.0.developer_id();
    let new_key = generate_api_key();

    let updated = sqlx::query!(
        r#"
        UPDATE projects SET api_key_hash = $3
        WHERE id = $1 AND developer_id = $2
        RETURNING id, name, created_at
        "#,
        project_id,
        developer_id,
        hash_api_key(&new_key),
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("project".into()))?;

    Ok(Json(ApiResponse::from(ProjectDto {
        id: updated.id,
        name: updated.name,
        created_at: updated.created_at,
        api_key: Some(new_key),
    })))
}

/// DELETE /console/projects/:id — cascade complète (droit à l'effacement :
/// tous les documents, utilisateurs, fichiers partent avec, via ON DELETE
/// CASCADE du MCD).
pub async fn delete_project(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(project_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let result = sqlx::query!(
        "DELETE FROM projects WHERE id = $1 AND developer_id = $2",
        project_id,
        ctx.0.developer_id(),
    )
    .execute(&state.db)
    .await?;

    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound("project".into()));
    }

    Ok(StatusCode::NO_CONTENT)
}
