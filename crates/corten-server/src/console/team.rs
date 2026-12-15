//! Équipe & Accès (niveau 1) avec RBAC réel :
//!   - **Owner** : tous les droits (inviter/retirer/assigner, tous rôles,
//!     accès à tous les projets par défaut)
//!   - **Admin** : gestion de l'équipe — inviter (developer/viewer),
//!     retirer (non-admins), assigner des projets
//!   - **Développeur** : accès en lecture/écriture à ses projets assignés,
//!     aucune gestion d'équipe
//!   - **Observateur** : lecture seule de ses projets assignés, aucune
//!     gestion d'équipe
//!
//! Le propriétaire est le compte développeur lui-même (rôle `owner`,
//! membre implicite) ; les invités sont stockés dans `team_members`.
//! L'invitation envoie un e-mail via Resend si configuré.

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallerRole {
    Owner,
    Admin,
    Developer,
    Viewer,
}

/// Rôle effectif de l'appelant + l'équipe concernée :
/// - membre confirmé d'une équipe → rôle de cette équipe (l'équipe est
///   celle du `owner_id` de la ligne de membership)
/// - sinon → Owner de sa propre équipe (aucun membership actif)
async fn caller_role(
    db: &sqlx::PgPool,
    developer_id: Uuid,
) -> Result<(CallerRole, Uuid), ApiError> {
    let email = sqlx::query!("SELECT email FROM developers WHERE id = $1", developer_id)
        .fetch_optional(db)
        .await?
        .ok_or(ApiError::NotFound("developer".into()))?
        .email;

    let membership = sqlx::query!(
        r#"
        SELECT owner_id, role
        FROM team_members
        WHERE email = $1 AND status = 'active'
        ORDER BY invited_at DESC
        LIMIT 1
        "#,
        email,
    )
    .fetch_optional(db)
    .await?;

    Ok(match membership {
        Some(m) => (
            match m.role.as_str() {
                "admin" => CallerRole::Admin,
                "developer" => CallerRole::Developer,
                _ => CallerRole::Viewer,
            },
            m.owner_id,
        ),
        None => (CallerRole::Owner, developer_id),
    })
}

/// L'appelant peut-il accéder au projet ?
/// - Owner du projet (developer_id), OU
/// - membre actif d'une équipe à qui ce projet est assigné
///   (team_member_projects, membership par e-mail).
pub async fn can_access_project(
    db: &sqlx::PgPool,
    developer_id: Uuid,
    project_id: Uuid,
) -> Result<bool, ApiError> {
    let owned = sqlx::query_scalar!(
        "SELECT EXISTS(SELECT 1 FROM projects WHERE id = $1 AND developer_id = $2) AS \"owns!\"",
        project_id,
        developer_id,
    )
    .fetch_one(db)
    .await?;
    if owned {
        return Ok(true);
    }
    let assigned = sqlx::query_scalar!(
        r#"
        SELECT EXISTS(
            SELECT 1
            FROM team_member_projects tmp
            JOIN team_members tm ON tm.id = tmp.member_id
            WHERE tmp.project_id = $1
              AND tm.status = 'active'
              AND tm.email = (SELECT email FROM developers WHERE id = $2)
        ) AS "assigned!"
        "#,
        project_id,
        developer_id,
    )
    .fetch_one(db)
    .await?;
    Ok(assigned)
}

impl CallerRole {
    fn as_str(&self) -> &'static str {
        match self {
            CallerRole::Owner => "owner",
            CallerRole::Admin => "admin",
            CallerRole::Developer => "developer",
            CallerRole::Viewer => "viewer",
        }
    }
    /// Gestion d'équipe : Owner et Admin uniquement.
    fn can_manage_team(&self) -> bool {
        matches!(self, CallerRole::Owner | CallerRole::Admin)
    }
    /// Attribution du rôle admin : Owner uniquement.
    fn can_grant_admin(&self) -> bool {
        matches!(self, CallerRole::Owner)
    }
}

/// GET /console/team — liste des membres de l'équipe de l'appelant
/// (propriétaire implicite + invités). Visible par tous les rôles.
pub async fn list_team(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
) -> Result<Json<ApiResponse<Vec<TeamMemberDto>>>, ApiError> {
    let developer_id = ctx.0.developer_id();
    let (role, team_owner_id) = caller_role(&state.db, developer_id).await?;

    let mut members = sqlx::query_as!(
        TeamMemberDto,
        r#"
        SELECT id, email, role, status, invited_at
        FROM team_members
        WHERE owner_id = $1
        ORDER BY invited_at DESC
        "#,
        team_owner_id,
    )
    .fetch_all(&state.db)
    .await?;

    // Le propriétaire de l'équipe est toujours le 1er membre.
    let owner = sqlx::query!("SELECT email FROM developers WHERE id = $1", team_owner_id)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("developer".into()))?;

    members.insert(
        0,
        TeamMemberDto {
            id: team_owner_id,
            email: owner.email,
            role: "owner".into(),
            status: "active".into(),
            invited_at: None,
        },
    );

    let _ = role; // la liste est visible de tous les rôles
    Ok(Json(ApiResponse::from(members)))
}

#[derive(Debug, Serialize)]
pub struct MyRoleDto {
    pub role: String,
}

/// GET /console/team/role — rôle effectif de l'appelant
/// (owner | admin | developer | viewer) pour adapter l'UI.
pub async fn my_role(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
) -> Result<Json<ApiResponse<MyRoleDto>>, ApiError> {
    let developer_id = ctx.0.developer_id();
    let (role, _) = caller_role(&state.db, developer_id).await?;
    Ok(Json(ApiResponse::from(MyRoleDto {
        role: role.as_str().into(),
    })))
}

/// POST /console/team/invite — inviter un membre.
/// Owner : tous les rôles. Admin : developer/viewer uniquement.
/// Développeur/Observateur : 403.
pub async fn invite_member(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Json(body): Json<InviteMember>,
) -> Result<(StatusCode, Json<ApiResponse<TeamMemberDto>>), ApiError> {
    let developer_id = ctx.0.developer_id();
    let (role, team_owner_id) = caller_role(&state.db, developer_id).await?;

    if !role.can_manage_team() {
        return Err(ApiError::Forbidden);
    }
    if body.role == "admin" && !role.can_grant_admin() {
        return Err(ApiError::Forbidden);
    }

    let email = body.email.trim().to_lowercase();
    if !email.contains('@') || email.len() < 5 {
        return Err(ApiError::BadRequest("valid email required".into()));
    }
    if !matches!(body.role.as_str(), "admin" | "developer" | "viewer") {
        return Err(ApiError::BadRequest("invalid role".into()));
    }

    let owner = sqlx::query!("SELECT email FROM developers WHERE id = $1", team_owner_id)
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
        team_owner_id,
        email,
        body.role,
    )
    .fetch_one(&state.db)
    .await?;

    tracing::info!(
        caller = %developer_id,
        caller_role = role.as_str(),
        member = %email,
        invited_role = %body.role,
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

/// DELETE /console/team/members/{id} — retirer un membre invité.
/// Owner : n'importe quel membre. Admin : les membres non-admins.
/// Le propriétaire implicite n'est JAMAIS retirable.
pub async fn remove_member(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let developer_id = ctx.0.developer_id();
    let (role, team_owner_id) = caller_role(&state.db, developer_id).await?;

    if !role.can_manage_team() {
        return Err(ApiError::Forbidden);
    }

    // Garde-fou explicite : l'id du propriétaire implicite est celui du
    // compte développeur propriétaire de l'équipe — impossible à retirer,
    // quel que soit le rôle de l'appelant (admin inclus).
    if id == team_owner_id {
        return Err(ApiError::Forbidden);
    }

    // Un Admin ne retire que les membres non-admins (l'Owner n'est pas limité).
    let delete_query = if role.can_grant_admin() {
        "DELETE FROM team_members WHERE id = $1 AND owner_id = $2"
    } else {
        "DELETE FROM team_members WHERE id = $1 AND owner_id = $2 AND role != 'admin'"
    };
    let result = sqlx::query(delete_query)
        .bind(id)
        .bind(team_owner_id)
        .execute(&state.db)
        .await
        .map_err(ApiError::from)?;

    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound("team member".into()));
    }

    tracing::info!(
        caller = %developer_id,
        caller_role = role.as_str(),
        member = %id,
        "team member removed"
    );
    Ok(StatusCode::NO_CONTENT)
}

/// GET /console/team/members/{id}/projects — projets assignés à un membre
/// confirmé. Accessible au Owner, aux Admins et au membre lui-même.
/// Le propriétaire a accès à tous les projets par défaut.
pub async fn list_member_projects(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(id): Path<Uuid>,
) -> Result<Json<ApiResponse<Vec<Uuid>>>, ApiError> {
    let developer_id = ctx.0.developer_id();
    let (role, team_owner_id) = caller_role(&state.db, developer_id).await?;

    // Lecture : Owner/Admin de l'équipe, ou le membre lui-même.
    if !role.can_manage_team() && id != developer_id {
        return Err(ApiError::Forbidden);
    }

    let assigned = sqlx::query_scalar!(
        r#"
        SELECT tmp.project_id
        FROM team_member_projects tmp
        JOIN team_members tm ON tm.id = tmp.member_id
        WHERE tmp.member_id = $1 AND tm.owner_id = $2
        "#,
        id,
        team_owner_id,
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
/// assignés à un membre confirmé. Owner et Admin uniquement ; un Admin ne
/// peut assigner qu'aux membres developer/viewer.
pub async fn assign_member_projects(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(id): Path<Uuid>,
    Json(body): Json<AssignProjects>,
) -> Result<StatusCode, ApiError> {
    let developer_id = ctx.0.developer_id();
    let (role, team_owner_id) = caller_role(&state.db, developer_id).await?;

    if !role.can_manage_team() {
        return Err(ApiError::Forbidden);
    }

    // Le membre doit appartenir à l'équipe et être confirmé.
    // Un Admin n'assigne qu'aux developer/viewer (le Owner n'est pas limité).
    let is_owner = role.can_grant_admin();
    let member = sqlx::query!(
        "SELECT email FROM team_members
         WHERE id = $1 AND owner_id = $2 AND status = 'active'
           AND ($3 OR role != 'admin')",
        id,
        team_owner_id,
        is_owner,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("confirmed team member".into()))?;

    // Vérifier que tous les projets appartiennent au propriétaire de l'équipe.
    let owned = sqlx::query_scalar!(
        "SELECT id FROM projects WHERE developer_id = $1",
        team_owner_id,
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
        caller = %developer_id,
        caller_role = role.as_str(),
        member = %member.email,
        projects = body.project_ids.len(),
        "projects assigned to team member"
    );
    Ok(StatusCode::NO_CONTENT)
}
