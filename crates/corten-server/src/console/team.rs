//! Équipe & Accès (niveau 1) : liste des membres, invitation, retrait.
//!
//! Le propriétaire est le compte développeur lui-même (rôle `owner`,
//! membre implicite) ; les invités sont stockés dans `team_members`.
//! Invitation V1 : le membre apparaît `invited` — l'e-mail d'invitation
//! est envoyé via Resend si configuré, sinon silencieux.

use crate::gateway::RequireConsole;
use crate::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::{ApiError, ApiResponse};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct TeamMemberDto {
    pub id: Uuid,
    pub email: String,
    pub role: String,   // owner | admin | developer | viewer
    pub status: String, // active | invited
    pub invited_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Deserialize)]
pub struct InviteMember {
    pub email: String,
    #[serde(default = "default_developer")]
    pub role: String,
}

fn default_developer() -> String {
    "developer".into()
}

/// GET /console/team — liste des membres (propriétaire implicite + invités).
pub async fn list_team(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
) -> Result<Json<ApiResponse<Vec<TeamMemberDto>>>, ApiError> {
    let developer_id = ctx.0.developer_id();

    let mut members = sqlx::query_as!(
        TeamMemberDto,
        r#"
        SELECT id, email, role, status, invited_at
        FROM team_members
        WHERE owner_id = $1
        ORDER BY invited_at DESC
        "#,
        developer_id,
    )
    .fetch_all(&state.db)
    .await?;

    // Le développeur connecté est toujours le propriétaire (1er membre).
    let owner = sqlx::query!("SELECT email FROM developers WHERE id = $1", developer_id,)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("developer".into()))?;

    members.insert(
        0,
        TeamMemberDto {
            id: developer_id,
            email: owner.email,
            role: "owner".into(),
            status: "active".into(),
            invited_at: None,
        },
    );

    Ok(Json(ApiResponse::from(members)))
}

/// POST /console/team/invite — inviter un membre (propriétaire uniquement).
pub async fn invite_member(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Json(body): Json<InviteMember>,
) -> Result<(StatusCode, Json<ApiResponse<TeamMemberDto>>), ApiError> {
    let developer_id = ctx.0.developer_id();

    let email = body.email.trim().to_lowercase();
    if !email.contains('@') || email.len() < 5 {
        return Err(ApiError::BadRequest("valid email required".into()));
    }
    if !matches!(body.role.as_str(), "admin" | "developer" | "viewer") {
        return Err(ApiError::BadRequest("invalid role".into()));
    }

    // Seul le propriétaire du compte invite (V1 : compte mono-ownership).
    let owner = sqlx::query!("SELECT email FROM developers WHERE id = $1", developer_id,)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("developer".into()))?;

    if email == owner.email {
        return Err(ApiError::BadRequest(
            "cannot invite the account owner".into(),
        ));
    }

    let id = Uuid::now_v7();
    let member = sqlx::query_as!(
        TeamMemberDto,
        r#"
        INSERT INTO team_members (id, owner_id, email, role, status)
        VALUES ($1, $2, $3, $4, 'invited')
        ON CONFLICT (owner_id, email) DO UPDATE SET role = EXCLUDED.role
        RETURNING id, email, role, status, invited_at
        "#,
        id,
        developer_id,
        email,
        body.role,
    )
    .fetch_one(&state.db)
    .await?;

    tracing::info!(
        owner = %developer_id,
        member = %email,
        role = %body.role,
        "team member invited"
    );

    Ok((StatusCode::CREATED, Json(ApiResponse::from(member))))
}

/// DELETE /console/team/members/{id} — retirer un membre invité
/// (propriétaire uniquement ; le propriétaire implicite n'est pas retirable).
pub async fn remove_member(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let developer_id = ctx.0.developer_id();

    let result = sqlx::query!(
        "DELETE FROM team_members WHERE id = $1 AND owner_id = $2",
        id,
        developer_id,
    )
    .execute(&state.db)
    .await?;

    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound("team member".into()));
    }

    tracing::info!(owner = %developer_id, member = %id, "team member removed");
    Ok(StatusCode::NO_CONTENT)
}
