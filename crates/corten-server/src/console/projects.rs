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
    /// active | archived (archivé = sans trafic depuis 30 jours, ou manuel).
    pub status: String,
    /// Uniquement à la création et à la rotation : JAMAIS relu (hash en base).
    pub api_key: Option<String>,
}

/// Plan Gratuit : 5 projets ACTIFS max (les archivés libèrent le slot).
const FREE_ACTIVE_PROJECT_LIMIT: i64 = 5;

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

    // Rôles exclusifs : un compte ADMIN ne gère que la plateforme — il ne
    // crée pas de projets (côté développeur réservé aux comptes dev).
    let is_admin = sqlx::query_scalar!(
        "SELECT is_admin FROM developers WHERE id = $1",
        developer_id,
    )
    .fetch_one(&state.db)
    .await?;
    if is_admin {
        return Err(ApiError::Forbidden);
    }

    let api_key = generate_api_key();
    let project_id = Uuid::now_v7();

    // Plan Gratuit : 5 projets actifs max. Les projets archivés ne comptent
    // pas (l'archivage libère le slot). Hors cloud (self-hosted, pas
    // d'abonnement), la limite ne s'applique pas.
    let active_free = sqlx::query_scalar!(
        r#"
        SELECT COUNT(*)::BIGINT
        FROM projects p
        JOIN subscriptions s ON s.project_id = p.id AND s.status = 'active'
        WHERE p.developer_id = $1 AND p.status = 'active' AND s.plan_code = 'free'
        "#,
        developer_id,
    )
    .fetch_one(&state.db)
    .await?;
    if active_free.unwrap_or(0) >= FREE_ACTIVE_PROJECT_LIMIT {
        return Err(ApiError::BadRequest(
            "Free plan is limited to 5 active projects — archive unused ones (or upgrade to Pro) before creating a new one."
                .into(),
        ));
    }

    let project = sqlx::query!(
        r#"
        INSERT INTO projects (id, developer_id, name, api_key_hash)
        VALUES ($1, $2, $3, $4)
        RETURNING id, name, created_at, status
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
            status: project.status,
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
    // Projets possédés + projets assignés via l'équipe (team_member_projects,
    // membership actif par e-mail) — sinon les projets attribués à un membre
    // n'apparaissaient jamais dans sa console.
    let projects: Vec<ProjectDto> = sqlx::query!(
        r#"
        SELECT p.id, p.name, p.created_at, p.status FROM projects p
        WHERE p.developer_id = $1
           OR p.id IN (
               SELECT tmp.project_id
               FROM team_member_projects tmp
               JOIN team_members tm ON tm.id = tmp.member_id
               WHERE tm.status = 'active'
                 AND tm.email = (SELECT email FROM developers WHERE id = $1)
           )
        ORDER BY p.created_at DESC
        "#,
        ctx.0.developer_id(),
    )
    .fetch_all(&state.db)
    .await?
    .into_iter()
    .map(|p| ProjectDto {
        id: p.id,
        name: p.name,
        created_at: p.created_at,
        status: p.status,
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
        RETURNING id, name, created_at, status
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
        status: updated.status,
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
    // Purge des données projet VIVANT DANS LE SHARD (documents, files,
    // conversations/messages, rules) — plus de cascade cross-base depuis
    // la suppression de la FK (migration 0029). Le pool est résolu par
    // hash AVANT la suppression de la ligne globale.
    let shard = state.project_db(project_id).clone();
    for table in ["documents", "messages", "conversations", "files", "rules"] {
        let _ = sqlx::query(&format!("DELETE FROM {table} WHERE project_id = $1"))
            .bind(project_id)
            .execute(&shard)
            .await;
    }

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

/// POST /console/projects/:id/archive — archiver manuellement (libère le
/// slot du plan Free ; restaurable).
pub async fn archive_project(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let result = sqlx::query!(
        "UPDATE projects SET status = 'archived', archived_at = now() WHERE id = $1 AND developer_id = $2 AND status = 'active'",
        id,
        ctx.0.developer_id(),
    )
    .execute(&state.db)
    .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound("active project".into()));
    }
    tracing::info!(project = %id, "project archived (manual)");
    Ok(StatusCode::NO_CONTENT)
}

/// POST /console/projects/:id/restore — restaurer un projet archivé.
/// Refusé si le plan Free est déjà à 5 projets actifs.
pub async fn restore_project(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let developer_id = ctx.0.developer_id();

    // Le projet doit exister et être archivé, et appartenir au développeur.
    let exists = sqlx::query!(
        "SELECT 1 AS one FROM projects WHERE id = $1 AND developer_id = $2 AND status = 'archived'",
        id,
        developer_id,
    )
    .fetch_optional(&state.db)
    .await?
    .is_some();
    if !exists {
        return Err(ApiError::NotFound("archived project".into()));
    }

    // Garde-fou limite Free (hors cloud / plan payant : pas de limite).
    let active_free = sqlx::query_scalar!(
        r#"
        SELECT COUNT(*)::BIGINT
        FROM projects p
        JOIN subscriptions s ON s.project_id = p.id AND s.status = 'active'
        WHERE p.developer_id = $1 AND p.status = 'active' AND s.plan_code = 'free'
        "#,
        developer_id,
    )
    .fetch_one(&state.db)
    .await?;
    if active_free.unwrap_or(0) >= FREE_ACTIVE_PROJECT_LIMIT {
        return Err(ApiError::BadRequest(
            "Free plan is limited to 5 active projects — archive or upgrade to restore this one."
                .into(),
        ));
    }

    sqlx::query!(
        "UPDATE projects SET status = 'active', archived_at = NULL, last_activity_at = now() WHERE id = $1 AND developer_id = $2",
        id,
        developer_id,
    )
    .execute(&state.db)
    .await?;
    tracing::info!(project = %id, "project restored");
    Ok(StatusCode::NO_CONTENT)
}
