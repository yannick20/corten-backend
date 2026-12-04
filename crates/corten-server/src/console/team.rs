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

    // E-mail d'invitation bilingue (EN + FR) via le Mailer (Resend).
    // Non bloquant : l'échec d'envoi n'invalide pas l'invitation (elle reste
    // en base, statut `invited`).
    let role_label = match body.role.as_str() {
        "admin" => "Admin / Admin",
        "viewer" => "Viewer / Observateur",
        _ => "Developer / Développeur",
    };
    let invite_body = format!(
        r#"<p style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:14px;color:#dec0b8;line-height:22px;margin:0 0 8px 0;"><strong style="color:#F4F4F6;">{}</strong> has invited you to their Corten team as <strong style="color:#F2A65A;">{}</strong>. / <strong style="color:#F4F4F6;">{}</strong> vous a invité dans son équipe Corten en tant que <strong style="color:#F2A65A;">{}</strong>.</p>
<p style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:13px;color:#8a8a92;line-height:20px;margin:0 0 8px 0;">Sign in to the Corten Console with this email address ({email}) to accept the invitation. / Connectez-vous à la Console Corten avec cette adresse email ({email}) pour accepter l'invitation.</p>"#,
        owner.email,
        role_label.split(" / ").next().unwrap_or("Developer"),
        owner.email,
        role_label.split(" / ").nth(1).unwrap_or("Développeur"),
    );
    // Lien Console : CORTEN_APP_CONSOLE_URL pour l'environnement local /
    // self-hosted, sinon l'app managée de production.
    let console_url = std::env::var("CORTEN_APP_CONSOLE_URL")
        .unwrap_or_else(|_| "https://app.corten.dev/console".into());
    let invite_button = crate::mailer::corten_button(
        "Open the Corten Console / Ouvrir la Console Corten",
        &console_url,
    );
    let invite_html = crate::mailer::corten_envelope(
        "You've been invited to a Corten team / Vous êtes invité dans une équipe Corten",
        &format!("{invite_body}{invite_button}"),
    );
    let mail_result = state
        .mailer
        .send(&crate::mailer::Email {
            to: email.clone(),
            subject: format!(
                "[Corten] Team invitation / Invitation d'équipe — {}",
                owner.email
            ),
            html: invite_html,
        })
        .await;
    if let Err(e) = &mail_result {
        tracing::warn!(member = %email, error = %e, "team invite e-mail failed (invitation kept in DB)");
    }

    Ok((StatusCode::CREATED, Json(ApiResponse::from(member))))
}

/// DELETE /console/team/members/{id} — retirer un membre invité
/// (propriétaire uniquement ; le propriétaire implicite n'est JAMAIS
/// retirable — pas par un admin, pas par lui-même).
pub async fn remove_member(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let developer_id = ctx.0.developer_id();

    // Garde-fou explicite : l'id du propriétaire implicite est celui du
    // compte développeur — impossible à retirer, quel que soit le rôle de
    // l'appelant (admin, futur RBAC inclus).
    if id == developer_id {
        return Err(ApiError::Forbidden);
    }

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

/// GET /console/team/members/{id}/projects — projets assignés à un membre
/// confirmé. Le propriétaire a accès à tous les projets par défaut.
pub async fn list_member_projects(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(id): Path<Uuid>,
) -> Result<Json<ApiResponse<Vec<Uuid>>>, ApiError> {
    let developer_id = ctx.0.developer_id();

    let assigned = sqlx::query_scalar!(
        r#"
        SELECT tmp.project_id
        FROM team_member_projects tmp
        JOIN team_members tm ON tm.id = tmp.member_id
        WHERE tmp.member_id = $1 AND tm.owner_id = $2
        "#,
        id,
        developer_id,
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(assigned)))
}

#[derive(Debug, Deserialize)]
pub struct AssignProjects {
    pub project_ids: Vec<Uuid>,
}

/// POST /console/team/members/{id}/projects — remplacer la liste des projets
/// assignés à un membre confirmé (propriétaire uniquement).
pub async fn assign_member_projects(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(id): Path<Uuid>,
    Json(body): Json<AssignProjects>,
) -> Result<StatusCode, ApiError> {
    let developer_id = ctx.0.developer_id();

    // Le membre doit appartenir au compte et être confirmé.
    let member = sqlx::query!(
        "SELECT email FROM team_members WHERE id = $1 AND owner_id = $2 AND status = 'active'",
        id,
        developer_id,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("confirmed team member".into()))?;

    // Vérifier que tous les projets appartiennent au propriétaire.
    let owned = sqlx::query_scalar!(
        "SELECT id FROM projects WHERE developer_id = $1",
        developer_id,
    )
    .fetch_all(&state.db)
    .await?;
    let owned: std::collections::HashSet<Uuid> = owned.into_iter().collect();
    for pid in &body.project_ids {
        if !owned.contains(pid) {
            return Err(ApiError::BadRequest(
                "project does not belong to this account".into(),
            ));
        }
    }

    let mut tx = state.db.begin().await?;
    sqlx::query!("DELETE FROM team_member_projects WHERE member_id = $1", id)
        .execute(&mut *tx)
        .await?;
    for pid in &body.project_ids {
        sqlx::query!(
            "INSERT INTO team_member_projects (id, member_id, project_id) VALUES ($1, $2, $3)",
            Uuid::now_v7(),
            id,
            pid,
        )
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    tracing::info!(
        owner = %developer_id,
        member = %member.email,
        projects = body.project_ids.len(),
        "projects assigned to team member"
    );
    Ok(StatusCode::NO_CONTENT)
}
