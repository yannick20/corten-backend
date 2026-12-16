//! Types partagés du backend Corten.
//!
//! Contrats entre les modules de corten-server et base du futur SDK Rust.
//! Règle d'or multi-tenant : toute entité du domaine porte un `project_id`
//! et toute lecture/écriture est filtrée par ce rattachement (cf. mcd.md).

pub mod error;

pub use error::{ApiError, ApiResponse};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Contexte d'authentification injecté par la gateway dans chaque requête.
#[derive(Debug, Clone)]
pub struct RequestContext {
    pub project_id: Uuid,
    /// Utilisateur final authentifié (JWT) — absent si auth api_key (serveur à serveur).
    pub user_id: Option<Uuid>,
    /// Plan courant du projet (chargé par le middleware quotas).
    pub plan_code: Option<String>,
}

/// Contexte CONSOLE (niveau 1 : compte développeur).
/// Injecté par le middleware console_auth — distinct du RequestContext
/// niveau 2 : un développeur console n'est JAMAIS un utilisateur final.
#[derive(Debug, Clone)]
pub struct ConsoleContext {
    pub developer_id: Uuid,
}

impl ConsoleContext {
    pub fn developer_id(&self) -> Uuid {
        self.developer_id
    }
}

// ---------------------------------------------------------------------------
// DTOs des modules
// ---------------------------------------------------------------------------

/// Module AUTH : inscription / connexion.
pub mod auth {
    use super::*;

    #[derive(Debug, Deserialize)]
    pub struct SignupRequest {
        pub email: String,
        pub password: String,
    }

    #[derive(Debug, Deserialize)]
    pub struct LoginRequest {
        pub email: String,
        pub password: String,
        #[serde(flatten)]
        pub device: DeviceMetadata,
    }

    /// Métadonnées d'appareil optionnelles au login/refresh — alimentent
    /// la liste des sessions (cahier §2.2).
    #[derive(Debug, Default, Deserialize)]
    pub struct DeviceMetadata {
        #[serde(default)]
        pub device_name: Option<String>,
        #[serde(default)]
        pub platform: Option<String>,
    }

    /// Changement de mot de passe : exige l'ancien (vérification Argon2),
    /// révoque toutes les AUTRES sessions après succès.
    #[derive(Debug, Deserialize)]
    pub struct ChangePasswordRequest {
        pub current_password: String,
        pub new_password: String,
    }

    /// Demande de réinitialisation : l'e-mail suffit. Toujours 204, même
    /// si l'e-mail n'existe pas (pas d'énumération de comptes).
    #[derive(Debug, Deserialize)]
    pub struct ForgotPasswordRequest {
        pub email: String,
        #[serde(default)]
        pub turnstile_token: Option<String>,
    }

    /// Réinitialisation via le token reçu par e-mail (usage unique, 30 min).
    #[derive(Debug, Deserialize)]
    pub struct ResetPasswordRequest {
        pub token: String,
        pub new_password: String,
        #[serde(default)]
        pub turnstile_token: Option<String>,
    }

    /// Connexion OAuth : le client envoie l'ID token signé par le
    /// fournisseur (Google Sign-In / Sign in with Apple côté app) —
    /// ou un `code` d'autorisation pour GitHub (échange serveur).
    #[derive(Debug, Deserialize)]
    pub struct OAuthLoginRequest {
        /// JWT du fournisseur (pas un token Corten).
        /// Optionnel : GitHub utilise `code` à la place.
        #[serde(default)]
        pub id_token: Option<String>,
        /// Code d'autorisation GitHub (flow Authorization Code).
        #[serde(default)]
        pub code: Option<String>,
        #[serde(flatten)]
        pub device: DeviceMetadata,
    }

    #[derive(Debug, Deserialize)]
    pub struct RefreshRequest {
        pub refresh_token: String,
        #[serde(flatten)]
        pub device: DeviceMetadata,
    }

    /// Logout : révoque le refresh token courant (rotation complète).
    /// L'access token reste valide jusqu'à expiration (stateless, ~15 min)
    /// — c'est la limitation connue des JWT.
    #[derive(Debug, Deserialize)]
    pub struct LogoutRequest {
        pub refresh_token: String,
    }

    #[derive(Debug, Serialize)]
    pub struct TokenPair {
        pub access_token: String,
        pub refresh_token: String,
        /// Durée de vie de l'access token en secondes (15 min).
        pub expires_in: i64,
        pub user_id: Uuid,
    }

    /// Une session active (pour GET /v1/auth/sessions).
    #[derive(Debug, Serialize, sqlx::FromRow)]
    pub struct SessionDto {
        pub id: Uuid,
        pub device_name: Option<String>,
        pub platform: Option<String>,
        pub created_at: chrono::DateTime<chrono::Utc>,
        pub last_used_at: Option<chrono::DateTime<chrono::Utc>>,
    }
}

/// Module DATA : CRUD de documents JSON.
pub mod data {
    use super::*;

    #[derive(Debug, Serialize, sqlx::FromRow)]
    pub struct DocumentDto {
        pub id: Uuid,
        pub collection: String,
        pub data: serde_json::Value,
        pub owner_id: Option<Uuid>,
        pub created_at: chrono::DateTime<chrono::Utc>,
        pub updated_at: chrono::DateTime<chrono::Utc>,
    }

    #[derive(Debug, Deserialize)]
    pub struct CreateDocument {
        pub collection: String,
        pub data: serde_json::Value,
    }

    #[derive(Debug, Deserialize)]
    pub struct UpdateDocument {
        pub data: serde_json::Value,
    }

    /// Opérateurs de filtrage supportés (cahier §2.3).
    #[derive(Debug, Deserialize)]
    pub struct DocQuery {
        pub collection: String,
        /// Champs d'égalité simple : {"status": "active"}
        #[serde(flatten)]
        pub filters: serde_json::Value,
        pub limit: Option<i64>,
        pub offset: Option<i64>,
    }
}

/// Module REALTIME : messages WebSocket.
pub mod realtime {
    use super::*;

    /// Message client → serveur.
    #[derive(Debug, Deserialize)]
    #[serde(tag = "type", rename_all = "snake_case")]
    pub enum ClientMessage {
        Subscribe { collection: String },
        Unsubscribe { collection: String },
    }

    /// Message serveur → client.
    #[derive(Debug, Serialize)]
    #[serde(tag = "type", rename_all = "snake_case")]
    pub enum ServerMessage {
        Subscribed {
            collection: String,
        },
        Unsubscribed {
            collection: String,
        },
        /// Diffusion d'un changement de document.
        Event {
            collection: String,
            op: String,
            doc: serde_json::Value,
        },
        /// Présence d'un utilisateur du projet (en ligne / hors ligne).
        Presence {
            user_id: Uuid,
            online: bool,
        },
    }
}

/// Module PUSH.
pub mod push {
    use super::*;

    #[derive(Debug, Deserialize)]
    pub struct SendPushRequest {
        pub user_ids: Vec<Uuid>,
        pub title: String,
        pub body: String,
        #[serde(default)]
        pub data: serde_json::Value,
    }

    /// Enregistrement d'un appareil push (JWT utilisateur requis).
    #[derive(Debug, Deserialize)]
    pub struct RegisterDevice {
        pub platform: String,                // ios | android | web
        pub token: Option<String>,           // APNs / FCM (absent si web)
        pub endpoint: Option<String>,        // Web Push push service URL
        pub keys: Option<serde_json::Value>, // {p256dh, auth}
        pub app_id: Option<String>,          // bundle id / origin
    }

    /// Déclencheur de push par règle (console développeur).
    #[derive(Debug, Deserialize)]
    pub struct UpsertPushTrigger {
        pub collection: String,
        /// created | updated | any
        pub event: String,
        /// Variables : {{champ}} (données du doc), {{doc_id}}, {{collection}}.
        pub title_template: String,
        pub body_template: String,
    }
}

/// Module CONSOLE AUTH (niveau 1 : compte développeur).
pub mod console_auth {
    use super::*;

    #[derive(Debug, Deserialize)]
    pub struct ConsoleSignupRequest {
        pub email: String,
        pub password: String,
        pub name: Option<String>,
        /// Pays de résidence (code ISO ou libellé — formulaire console).
        #[serde(default)]
        pub country: Option<String>,
        /// Ville de résidence.
        #[serde(default)]
        pub city: Option<String>,
        #[serde(default)]
        pub turnstile_token: Option<String>,
    }

    #[derive(Debug, Deserialize)]
    pub struct ConsoleLoginRequest {
        pub email: String,
        pub password: String,
        #[serde(default)]
        pub turnstile_token: Option<String>,
        #[serde(flatten)]
        pub device: crate::auth::DeviceMetadata,
    }

    #[derive(Debug, Deserialize)]
    pub struct ConsoleRefreshRequest {
        pub refresh_token: String,
        #[serde(flatten)]
        pub device: crate::auth::DeviceMetadata,
    }

    #[derive(Debug, Serialize)]
    pub struct ConsoleTokenPair {
        pub access_token: String,
        pub refresh_token: String,
        pub expires_in: i64,
        pub developer_id: Uuid,
    }

    // -------------------------------------------------------------------
    // Profil développeur (profil_developers)
    // -------------------------------------------------------------------

    #[derive(Debug, Serialize, Default)]
    pub struct ProfileDto {
        /// Rôle exclusif : true = compte ADMIN (équipe Corten) — accès
        /// développeur bloqué côté backend ; false = compte développeur.
        pub is_admin: bool,
        pub full_name: Option<String>,
        pub company: Option<String>,
        pub country: Option<String>,
        pub city: Option<String>,
        pub phone: Option<String>,
        pub avatar_url: Option<String>,
        pub bio: Option<String>,
        pub website: Option<String>,
        pub timezone: Option<String>,
        pub updated_at: Option<chrono::DateTime<chrono::Utc>>,
    }

    /// Mise à jour du profil : champs optionnels — un champ absent est
    /// inchangé, un champ explicite à null est effacé.
    #[derive(Debug, Deserialize)]
    pub struct UpdateProfile {
        pub full_name: Option<String>,
        pub company: Option<String>,
        pub country: Option<String>,
        pub city: Option<String>,
        pub phone: Option<String>,
        pub avatar_url: Option<String>,
        /// Photo de profil : file_id du document console uploadé (chiffré).
        pub avatar_file_id: Option<Uuid>,
        pub bio: Option<String>,
        pub website: Option<String>,
        pub timezone: Option<String>,
    }

    // -------------------------------------------------------------------
    // KYC développeur (kyc_developers)
    // -------------------------------------------------------------------

    #[derive(Debug, Serialize)]
    pub struct KycDto {
        pub id: Uuid,
        pub status: String, // pending | in_review | verified | rejected
        pub account_type: String,
        pub rejection_reason: Option<String>,
        pub submitted_at: chrono::DateTime<chrono::Utc>,
        pub reviewed_at: Option<chrono::DateTime<chrono::Utc>>,
        pub company_name: Option<String>,
        // Champs non sensibles (jamais de file_id ni de numéro de document) :
        pub full_name: Option<String>,
        pub phone: Option<String>,
        pub company_nui_number: Option<String>,
        pub company_scien_sciet_number: Option<String>,
        pub company_email: Option<String>,
        pub responsible_name: Option<String>,
        pub responsible_phone: Option<String>,
        pub address_line1: Option<String>,
        pub city: Option<String>,
        pub postal_code: Option<String>,
        pub country: Option<String>,
    }

    /// Soumission KYC. Les pièces (recto/verso) sont des `file_id` du
    /// STORAGE (chiffrés) — jamais des octets inline.
    #[derive(Debug, Deserialize)]
    pub struct SubmitKyc {
        #[serde(default = "default_individual")]
        pub account_type: String,
        pub document_type: Option<String>, // passport | id_card | driver_license
        pub document_front_id: Option<Uuid>,
        pub document_back_id: Option<Uuid>,
        // Particulier : identité complète
        pub full_name: Option<String>,
        pub phone: Option<String>,
        /// Numéro de la pièce d'identité.
        pub id_number: Option<String>,
        /// Selfie tenant la pièce d'identité (file_id STORAGE).
        pub selfie_file_id: Option<Uuid>,
        // Entreprise (si account_type = company)
        pub company_name: Option<String>,
        pub company_reg_number: Option<String>,
        pub company_vat_number: Option<String>,
        /// Numéro NUI (entreprise).
        pub company_nui_number: Option<String>,
        /// Numéro SCIEN/SCIET (entreprise).
        pub company_scien_sciet_number: Option<String>,
        /// E-mail de l'entreprise.
        pub company_email: Option<String>,
        /// Nom et prénom du responsable (entreprise).
        pub responsible_name: Option<String>,
        /// Téléphone du responsable (entreprise).
        pub responsible_phone: Option<String>,
        /// Document RCCM uploadé (file_id STORAGE).
        pub company_rccm_doc_id: Option<Uuid>,
        /// Document NUI uploadé (file_id STORAGE).
        pub company_nui_doc_id: Option<Uuid>,
        /// Document SCIEN/SCIET uploadé (file_id STORAGE).
        pub company_scien_sciet_doc_id: Option<Uuid>,
        // Adresse
        pub address_line1: Option<String>,
        pub address_line2: Option<String>,
        pub city: Option<String>,
        pub postal_code: Option<String>,
        pub country: Option<String>,
    }

    fn default_individual() -> String {
        "individual".into()
    }

    /// Credentials APNs (fichier .p8 complet).
    #[derive(Debug, Deserialize)]
    pub struct ApnsCredentials {
        pub p8_content: String,
        pub key_id: String,
        pub team_id: String,
        #[serde(default)]
        pub sandbox: bool,
    }

    /// Credentials FCM (JSON service account complet de Firebase).
    #[derive(Debug, Deserialize)]
    pub struct FcmCredentials {
        pub service_account_json: serde_json::Value,
    }

    /// PUT /console/push/credentials — un ou les deux providers.
    #[derive(Debug, Deserialize)]
    pub struct SetPushCredentials {
        pub apns: Option<ApnsCredentials>,
        pub fcm: Option<FcmCredentials>,
    }

    // -------------------------------------------------------------------
    // Sessions console + change password + revue KYC admin
    // -------------------------------------------------------------------

    /// Changement de mot de passe console (mêmes règles que niveau 2).
    #[derive(Debug, Deserialize)]
    pub struct ConsoleChangePasswordRequest {
        pub current_password: String,
        pub new_password: String,
    }

    /// Session développeur (pour GET /console/auth/sessions).
    #[derive(Debug, Serialize, sqlx::FromRow)]
    pub struct ConsoleSessionDto {
        pub id: Uuid,
        pub device_name: Option<String>,
        pub platform: Option<String>,
        pub created_at: chrono::DateTime<chrono::Utc>,
    }

    /// Décision de revue KYC (admin console).
    #[derive(Debug, Deserialize)]
    #[serde(tag = "decision", rename_all = "snake_case")]
    pub enum KycReview {
        Verified,
        Rejected { reason: String },
    }

    #[derive(Debug, Deserialize)]
    pub struct KycReviewRequest {
        #[serde(flatten)]
        pub review: KycReview,
    }

    /// Dossier KYC complet pour la revue admin (avec pièces et adresse,
    /// contrairement au KycDto côté développeur).
    #[derive(Debug, Serialize, sqlx::FromRow)]
    pub struct AdminKycDto {
        pub id: Uuid,
        pub developer_id: Uuid,
        pub email: String,
        pub developer_name: Option<String>,
        pub status: String,
        pub rejection_reason: Option<String>,
        pub account_type: String,
        pub document_type: Option<String>,
        pub document_front_id: Option<Uuid>,
        pub document_back_id: Option<Uuid>,
        pub selfie_file_id: Option<Uuid>,
        pub company_rccm_doc_id: Option<Uuid>,
        pub company_nui_doc_id: Option<Uuid>,
        pub company_scien_sciet_doc_id: Option<Uuid>,
        pub company_name: Option<String>,
        pub company_reg_number: Option<String>,
        pub company_vat_number: Option<String>,
        pub address_line1: Option<String>,
        pub city: Option<String>,
        pub postal_code: Option<String>,
        pub country: Option<String>,
        pub submitted_at: chrono::DateTime<chrono::Utc>,
    }
}

/// Module CRON JOBS & SCHEDULED TASKS (Community + Cloud).
pub mod cron {
    use super::*;
    use std::collections::HashMap;

    #[derive(Debug, Deserialize)]
    pub struct CreateCronJobRequest {
        pub name: String,
        /// Expression cron standard 5 champs (UTC) : "*/5 * * * *", "0 9 * * 1-5"
        pub schedule: String,
        /// "http" (webhook) ou "function" (Edge Function — Cloud uniquement)
        #[serde(default = "default_target_type")]
        pub target_type: String,
        pub target_url: Option<String>,
        pub target_function: Option<String>,
        #[serde(default = "default_http_method")]
        pub http_method: String,
        /// En-têtes HTTP optionnels (scellés AES-256-GCM par projet, jamais relus).
        pub headers: Option<HashMap<String, String>>,
        #[serde(default)]
        pub payload: serde_json::Value,
        #[serde(default = "default_timeout_ms")]
        pub timeout_ms: i32,
        #[serde(default = "default_max_retries")]
        pub max_retries: i32,
        #[serde(default = "default_enabled")]
        pub enabled: bool,
    }

    #[derive(Debug, Deserialize)]
    pub struct UpdateCronJobRequest {
        pub schedule: Option<String>,
        pub target_type: Option<String>,
        pub target_url: Option<String>,
        pub target_function: Option<String>,
        pub http_method: Option<String>,
        pub headers: Option<HashMap<String, String>>,
        pub payload: Option<serde_json::Value>,
        pub timeout_ms: Option<i32>,
        pub max_retries: Option<i32>,
        pub enabled: Option<bool>,
    }

    #[derive(Debug, Serialize)]
    pub struct CronJobDto {
        pub id: Uuid,
        pub name: String,
        pub schedule: String,
        pub target_type: String,
        pub target_url: Option<String>,
        pub target_function: Option<String>,
        pub http_method: String,
        pub has_headers: bool,
        pub payload: serde_json::Value,
        pub timeout_ms: i32,
        pub max_retries: i32,
        pub enabled: bool,
        pub next_run_at: chrono::DateTime<chrono::Utc>,
        pub last_run_at: Option<chrono::DateTime<chrono::Utc>>,
        pub last_status: Option<String>,
        pub created_at: chrono::DateTime<chrono::Utc>,
        pub updated_at: chrono::DateTime<chrono::Utc>,
    }

    #[derive(Debug, Serialize)]
    pub struct CronRunDto {
        pub id: Uuid,
        pub job_id: Uuid,
        pub status: String,
        pub attempt: i32,
        pub http_status: Option<i32>,
        pub duration_ms: Option<i32>,
        pub response_preview: Option<String>,
        pub error_message: Option<String>,
        pub started_at: chrono::DateTime<chrono::Utc>,
        pub finished_at: Option<chrono::DateTime<chrono::Utc>>,
    }

    fn default_target_type() -> String {
        "http".into()
    }
    fn default_http_method() -> String {
        "POST".into()
    }
    fn default_timeout_ms() -> i32 {
        10_000
    }
    fn default_max_retries() -> i32 {
        3
    }
    fn default_enabled() -> bool {
        true
    }
}

/// Module EDGE FUNCTIONS (Cloud / Enterprise uniquement).
pub mod functions {
    use super::*;
    use std::collections::HashMap;

    #[derive(Debug, Deserialize)]
    pub struct DeployFunctionRequest {
        /// Code source JavaScript exposant `function handler(req, ctx) { ... }`
        pub code: String,
        #[serde(default = "default_verify_jwt")]
        pub verify_jwt: bool,
        #[serde(default = "default_fn_timeout_ms")]
        pub timeout_ms: i32,
        #[serde(default = "default_fn_enabled")]
        pub enabled: bool,
    }

    #[derive(Debug, Deserialize)]
    pub struct SetFunctionSecretsRequest {
        pub secrets: HashMap<String, String>,
    }

    #[derive(Debug, Serialize)]
    pub struct EdgeFunctionDto {
        pub id: Uuid,
        pub name: String,
        pub version: i32,
        pub verify_jwt: bool,
        pub timeout_ms: i32,
        pub secret_keys: Vec<String>,
        pub enabled: bool,
        pub created_at: chrono::DateTime<chrono::Utc>,
        pub updated_at: chrono::DateTime<chrono::Utc>,
    }

    #[derive(Debug, Serialize)]
    pub struct InvokeFunctionResponse {
        pub status: i32,
        pub body: serde_json::Value,
        pub duration_ms: i32,
        pub logs: Vec<String>,
    }

    #[derive(Debug, Serialize)]
    pub struct EdgeFunctionLogDto {
        pub id: Uuid,
        pub function_id: Uuid,
        pub status_code: i32,
        pub duration_ms: i32,
        pub logs: Vec<String>,
        pub error_message: Option<String>,
        pub invoked_by: Option<Uuid>,
        pub created_at: chrono::DateTime<chrono::Utc>,
    }

    fn default_verify_jwt() -> bool {
        true
    }
    fn default_fn_timeout_ms() -> i32 {
        5_000
    }
    fn default_fn_enabled() -> bool {
        true
    }
}
