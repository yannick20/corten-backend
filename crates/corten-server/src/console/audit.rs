//! Journal d'audit — append-only (migration 0028 : UPDATE/DELETE neutres
//! au niveau base). `record` est best-effort : une panne du journal ne
//! fait JAMAIS échouer l'action auditée.

use uuid::Uuid;

/// Actions canoniques (préfixe domaine : auth. / admin. / project.).
pub mod actions {
    pub const LOGIN: &str = "auth.login";
    pub const LOGIN_FAILED: &str = "auth.login_failed";
    pub const SIGNUP: &str = "auth.signup";
    pub const CHALLENGE: &str = "auth.mfa_challenge";
    pub const RECOVERY_USED: &str = "auth.recovery_used";
    pub const MFA_EMAIL_TOGGLE: &str = "auth.mfa_email_toggle";
    pub const MFA_TOTP_ENABLED: &str = "auth.mfa_totp_enabled";
    pub const MFA_TOTP_DISABLED: &str = "auth.mfa_totp_disabled";
    pub const RECOVERY_REGEN: &str = "auth.recovery_regenerated";
    pub const PASSWORD_CHANGED: &str = "auth.password_changed";
    pub const DEV_BLOCKED: &str = "admin.developer_blocked";
    pub const DEV_UNBLOCKED: &str = "admin.developer_unblocked";
    pub const PLAN_UPDATED: &str = "admin.plan_updated";
    pub const KYC_REVIEWED: &str = "admin.kyc_reviewed";
    pub const API_KEY_ROTATED: &str = "project.api_key_rotated";
    pub const WEBHOOK_ENDPOINT_CREATED: &str = "project.webhook_created";
    pub const WEBHOOK_SECRET_ROTATED: &str = "project.webhook_secret_rotated";
}

#[allow(clippy::too_many_arguments)]
pub async fn record(
    db: &sqlx::PgPool,
    developer_id: Option<Uuid>,
    project_id: Option<Uuid>,
    action: &str,
    target: &str,
    ip: &str,
    success: bool,
    details: serde_json::Value,
) {
    let r = sqlx::query!(
        r#"
        INSERT INTO audit_logs (id, developer_id, project_id, action, target, ip, success, details)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        "#,
        Uuid::now_v7(),
        developer_id,
        project_id,
        action,
        target,
        ip,
        success,
        details,
    )
    .execute(db)
    .await;
    if let Err(e) = r {
        tracing::error!(action, error = %e, "audit log insert failed");
    }
}
