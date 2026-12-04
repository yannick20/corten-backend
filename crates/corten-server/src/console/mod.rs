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
pub mod auth;
pub mod documents;
pub mod newsletter;
pub mod profile;
pub mod projects;
pub mod security_rules;
pub mod sessions;
pub mod team;

// Credentials push (APNs/FCM) — cloud uniquement (comme le module push).
#[cfg(not(feature = "self-hosted"))]
pub mod credentials;

pub use auth::{login, logout, refresh, signup, verify_email};
#[cfg(not(feature = "self-hosted"))]
pub use credentials::{get_credentials, set_credentials};
pub use profile::{get_kyc, get_profile, get_profile_avatar, submit_kyc, update_profile};
pub use security_rules::{delete_rule, list_rules, set_rule};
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
    }

    /// GET /console/projects/:id/usage — usage courant + limites du plan.
    /// 404 en édition self-hosted : la route n'y est pas montée.
    pub async fn project_usage(
        State(state): State<AppState>,
        Extension(ctx): Extension<RequireConsole>,
        axum::extract::Path(project_id): axum::extract::Path<uuid::Uuid>,
    ) -> Result<Json<ApiResponse<ProjectUsage>>, ApiError> {
        // Isolation : un développeur ne voit que SES projets — vérifié dans
        // la jointure (developer_id).
        let usage = sqlx::query_as!(
            ProjectUsage,
            r#"
            SELECT u.project_id, u.period, u.requests, u.documents,
                   u.storage_bytes, u.pushes, u.users, u.ws_peak
            FROM usage_counters u
            JOIN projects p ON p.id = u.project_id
            WHERE u.project_id = $1 AND p.developer_id = $2
            ORDER BY u.period DESC
            LIMIT 1
            "#,
            project_id,
            ctx.0.developer_id(),
        )
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::NotFound("usage".into()))?;

        Ok(Json(ApiResponse::from(usage)))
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
