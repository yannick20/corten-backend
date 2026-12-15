//! Module CONSOLE : niveau 1 (compte développeur).
//!
//! Frontière d'édition (cahier §2.2.1) :
//!   - **Console locale basique** : inscription/connexion développeur,
//!     création de projets + api_key, profil — DISPOSIBLE en Community
//!     (self-hosted) comme sur le cloud.
//!   - **PUSH** (VAPID, credentials APNs/FCM, déclencheurs) et
//!     **chiffrement par collection** : CLOUD UNIQUEMENT (décision
//!     d'édition) — le module `push` n'est pas compilé en self-hosted.
//!   - **Console managée avancée** : dashboard usage consolidé, gestion
//!     des plans/abonnements, facturation, KYC — RÉSERVÉE au cloud ;
//!     les endpoints ne sont pas routés en édition self-hosted.
//!   - **SSO/SAML** et **sauvegardes managées** : réservés à
//!     l'offre Enterprise (features Cargo `enterprise-sso` /
//!     `managed-backups`) — absents du binaire Community.
//!
//! La règle CONTRIBUTING s'applique : toute fonctionnalité cloud-only va
//! derrière un `#[cfg(...)]` explicite, jamais en if runtime discret.

pub mod admin;
pub mod audit;
pub mod auth;
pub mod db_docs;
pub mod documents;
pub mod files;
pub mod messaging;
pub mod mfa;
pub mod newsletter;
pub mod oauth;
pub mod profile;
pub mod projects;
pub mod security_rules;
pub mod sessions;
pub mod shards;
pub mod team;

// Credentials push (APNs/FCM) — cloud uniquement (comme le module push).
#[cfg(not(feature = "self-hosted"))]
pub mod credentials;

pub(crate) use crate::gateway::console_auth::sign_console_token;
pub(crate) use auth::{generate_token, hash_token};
pub use auth::{login, logout, refresh, signup, verify_email};
#[cfg(not(feature = "self-hosted"))]
pub use credentials::{get_credentials, set_credentials};
pub use db_docs::{
    create_console_document, delete_console_document, list_console_documents,
    update_console_document,
};
pub use files::{
    delete_file as delete_console_file, download_file, list_files,
    upload_file as upload_console_file,
};
pub use messaging::{list_console_conversations, list_console_messages, list_console_presence};
pub use oauth::{delete_oauth_config, list_oauth_configs, upsert_oauth_config};
pub use profile::{get_kyc, get_profile, get_profile_avatar, submit_kyc, update_profile};
pub use security_rules::{delete_rule, list_collections, list_rules, set_rule};
pub use sessions::{change_password, list_sessions, logout_all, revoke_session};
pub use team::{
    assign_member_projects, invite_member, list_member_projects, list_team, my_role, remove_member,
};

pub use projects::{
    archive_project, create_project, delete_project, list_projects, restore_project, rotate_api_key,
};

// ---------------------------------------------------------------------------
// Endpoints avancés — cloud uniquement (§2.2.1 « Non inclus » en Community)
// ---------------------------------------------------------------------------

/// Dashboard usage : compteurs consolidés (Redis + usage_counters),
/// alerte 80 % — réservé au cloud : le comptage n'existe pas en self-hosted.
#[cfg(not(feature = "self-hosted"))]
pub mod usage {
    use crate::gateway::RequireConsole;
    use crate::AppState;
    use axum::extract::State;
    use axum::Extension;
    use axum::Json;
    use corten_core::{ApiError, ApiResponse};
    use serde::Serialize;

    #[derive(Debug, sqlx::FromRow)]
    pub struct PlanLimits {
        pub plan_code: String,
        pub max_requests: i64,
        pub max_documents: i64,
        pub max_storage_bytes: i64,
        pub max_users: i64,
        pub max_pushes: i64,
        pub max_ws_connections: i32,
    }

    #[derive(Debug, Serialize)]
    pub struct ProjectUsage {
        pub project_id: uuid::Uuid,
        /// Compteurs de la période courante (consolidés dans usage_counters).
        pub period: chrono::NaiveDate,
        pub requests: i64,
        pub documents: i64,
        pub storage_bytes: i64,
        pub pushes: i64,
        pub users: i64,
        pub ws_peak: i32,
        // Plan actif du projet (table plans) — l'UI console s'ajuste
        // automatiquement si les limites changent en base.
        pub plan_code: String,
        pub max_requests: i64,
        pub max_documents: i64,
        pub max_storage_bytes: i64,
        pub max_users: i64,
        pub max_pushes: i64,
        pub max_ws_connections: i32,
    }

    /// GET /console/usage/alerts?project={id} — préférence d'alerte 80 %.
    pub async fn get_quota_alert(
        State(state): State<AppState>,
        Extension(ctx): Extension<RequireConsole>,
        axum::extract::Query(params): axum::extract::Query<
            std::collections::HashMap<String, String>,
        >,
    ) -> Result<Json<ApiResponse<serde_json::Value>>, ApiError> {
        let developer_id = ctx.0.developer_id();
        let Some(project_id) = params
            .get("project")
            .and_then(|v| v.parse::<uuid::Uuid>().ok())
        else {
            return Err(ApiError::BadRequest("missing `project` parameter".into()));
        };
        let row = sqlx::query!(
            r#"
            SELECT p.quota_alert_enabled FROM projects p
            WHERE p.id = $1 AND p.developer_id = $2
            "#,
            project_id,
            developer_id,
        )
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("project".into()))?;
        Ok(Json(ApiResponse::from(serde_json::json!({
            "enabled": row.quota_alert_enabled,
        }))))
    }

    #[derive(Debug, serde::Deserialize)]
    pub struct PatchQuotaAlert {
        pub project_id: uuid::Uuid,
        pub enabled: bool,
    }

    /// PATCH /console/usage/alerts — active/désactive l'alerte 80 % du projet.
    pub async fn patch_quota_alert(
        State(state): State<AppState>,
        Extension(ctx): Extension<RequireConsole>,
        Json(body): Json<PatchQuotaAlert>,
    ) -> Result<Json<ApiResponse<serde_json::Value>>, ApiError> {
        let developer_id = ctx.0.developer_id();
        let row = sqlx::query!(
            r#"
            UPDATE projects SET quota_alert_enabled = $3
            WHERE id = $1 AND developer_id = $2
            RETURNING quota_alert_enabled
            "#,
            body.project_id,
            developer_id,
            body.enabled,
        )
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("project".into()))?;
        Ok(Json(ApiResponse::from(serde_json::json!({
            "enabled": row.quota_alert_enabled,
        }))))
    }

    /// GET /console/projects/:id/usage — usage courant + limites du plan.
    /// 404 en édition self-hosted : la route n'y est pas montée.
    pub async fn project_usage(
        State(state): State<AppState>,
        Extension(ctx): Extension<RequireConsole>,
        axum::extract::Path(project_id): axum::extract::Path<uuid::Uuid>,
    ) -> Result<Json<ApiResponse<ProjectUsage>>, ApiError> {
        let project = sqlx::query!("SELECT id FROM projects WHERE id = $1", project_id,)
            .fetch_optional(&state.db)
            .await?
            .ok_or(ApiError::NotFound("project".into()))?;

        // Accès : possesseur du projet OU membre assigné (équipes).
        if !crate::console::team::can_access_project(&state.db, ctx.0.developer_id(), project.id)
            .await?
        {
            return Err(ApiError::NotFound("project".into()));
        }

        // Plan actif du projet (créé automatiquement en 'free' à la création).
        let plan = sqlx::query_as!(
            PlanLimits,
            r#"
            SELECT pl.code AS plan_code, pl.max_requests, pl.max_documents,
                   pl.max_storage_bytes, pl.max_users, pl.max_pushes,
                   pl.max_ws_connections
            FROM subscriptions s
            JOIN plans pl ON pl.code = s.plan_code
            WHERE s.project_id = $1 AND s.status = 'active'
            "#,
            project.id,
        )
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("plan".into()))?;

        // Compteurs de la période courante — zéros si aucune activité.
        let period = chrono::Utc::now().date_naive();
        let counters = sqlx::query!(
            r#"
            SELECT requests, documents, storage_bytes, pushes, users, ws_peak
            FROM usage_counters
            WHERE project_id = $1 AND period = $2
            "#,
            project.id,
            period,
        )
        .fetch_optional(&state.db)
        .await?;

        let (requests, documents, storage_bytes, pushes, users, ws_peak) = counters
            .map(|c| {
                (
                    c.requests,
                    c.documents,
                    c.storage_bytes,
                    c.pushes,
                    c.users,
                    c.ws_peak,
                )
            })
            .unwrap_or((0, 0, 0, 0, 0, 0));

        Ok(Json(ApiResponse::from(ProjectUsage {
            project_id: project.id,
            period,
            requests,
            documents,
            storage_bytes,
            pushes,
            users,
            ws_peak,
            plan_code: plan.plan_code,
            max_requests: plan.max_requests,
            max_documents: plan.max_documents,
            max_storage_bytes: plan.max_storage_bytes,
            max_users: plan.max_users,
            max_pushes: plan.max_pushes,
            max_ws_connections: plan.max_ws_connections,
        })))
    }
}

/// SSO / SAML (console) — offre Enterprise uniquement.
/// Le module sera implémenté ici ; sans la feature, rien n'est compilé.
#[cfg(feature = "enterprise-sso")]
pub mod sso {
    // POST /console/sso/saml/metadata, /console/sso/saml/acs…
    // Réservé Enterprise cloud + Self-hosted Enterprise (cahier §2.2.1).
}

/// Miroirs de sauvegarde managés — offre Enterprise uniquement.
#[cfg(feature = "managed-backups")]
pub mod backups {
    // POST /console/projects/:id/backups/mirror…
    // Nécessite l'infra Corten : jamais disponible en Community.
}
