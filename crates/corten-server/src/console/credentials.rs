//! Gestion des credentials push par projet (APNs .p8, FCM service account).
//!
//! PUT /console/push/credentials — le développeur fournit ses secrets,
//! ils sont chiffrés (AES-256-GCM, clé projet — ADR #4) avant stockage.
//! Le dispatcher les déchiffre à l'envoi.

use crate::gateway::RequireConsole;
use crate::AppState;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::console_auth::SetPushCredentials;
use corten_core::{ApiError, ApiResponse};
use uuid::Uuid;

/// GET /console/push/credentials?project={id} — statut des credentials
/// (présent/absent par provider — jamais les secrets eux-mêmes).
pub async fn get_credentials(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<CredentialsStatus>>, ApiError> {
    let project_id = require_owned_project(&state, &ctx, &params).await?;

    let row = sqlx::query!(
        "SELECT apns_p8_encrypted, fcm_service_account_encrypted
         FROM push_credentials WHERE project_id = $1",
        project_id,
    )
    .fetch_optional(&state.db)
    .await?;

    let status = match row {
        Some(r) => CredentialsStatus {
            apns_configured: r.apns_p8_encrypted.is_some(),
            fcm_configured: r.fcm_service_account_encrypted.is_some(),
        },
        None => CredentialsStatus {
            apns_configured: false,
            fcm_configured: false,
        },
    };

    Ok(Json(ApiResponse::from(status)))
}

#[derive(Debug, serde::Serialize)]
pub struct CredentialsStatus {
    pub apns_configured: bool,
    pub fcm_configured: bool,
}

/// PUT /console/push/credentials?project={id} — chiffre et stocke.
/// Les secrets ne sont jamais renvoyés après (comme l'api_key).
pub async fn set_credentials(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Query(params): Query<std::collections::HashMap<String, String>>,
    Json(body): Json<SetPushCredentials>,
) -> Result<StatusCode, ApiError> {
    let project_id = require_owned_project(&state, &ctx, &params).await?;
    let key = crate::crypto::project_key(&state.config.encryption_master_key, project_id);

    // Chiffrement des secrets fournis.
    let apns_enc = body
        .apns
        .as_ref()
        .map(|a| crate::crypto::seal_bytes(&key, a.p8_content.as_bytes()))
        .transpose()?;
    let fcm_enc = body
        .fcm
        .as_ref()
        .map(|f| {
            let json = serde_json::to_vec(&f.service_account_json)
                .map_err(|e| ApiError::BadRequest(format!("invalid fcm json: {e}")))?;
            crate::crypto::seal_bytes(&key, &json)
        })
        .transpose()?;

    // Validation conditionnelle APNs : si un champ, tous les champs.
    if let Some(a) = &body.apns {
        if a.key_id.is_empty() || a.team_id.is_empty() {
            return Err(ApiError::BadRequest(
                "apns requires key_id and team_id with p8_content".into(),
            ));
        }
    }

    sqlx::query!(
        r#"
        INSERT INTO push_credentials
            (project_id, apns_p8_encrypted, apns_key_id, apns_team_id,
             apns_sandbox, fcm_service_account_encrypted)
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (project_id) DO UPDATE SET
            apns_p8_encrypted = COALESCE(EXCLUDED.apns_p8_encrypted, push_credentials.apns_p8_encrypted),
            apns_key_id = COALESCE(EXCLUDED.apns_key_id, push_credentials.apns_key_id),
            apns_team_id = COALESCE(EXCLUDED.apns_team_id, push_credentials.apns_team_id),
            apns_sandbox = EXCLUDED.apns_sandbox,
            fcm_service_account_encrypted = COALESCE(EXCLUDED.fcm_service_account_encrypted, push_credentials.fcm_service_account_encrypted),
            updated_at = now()
        "#,
        project_id,
        apns_enc,
        body.apns.as_ref().map(|a| a.key_id.clone()),
        body.apns.as_ref().map(|a| a.team_id.clone()),
        body.apns.as_ref().map(|a| a.sandbox).unwrap_or(false),
        fcm_enc,
    )
    .execute(&state.db)
    .await?;

    tracing::info!(project = %project_id, "push credentials updated");

    Ok(StatusCode::NO_CONTENT)
}

/// Vérifie que le développeur possède le projet (isolation console).
async fn require_owned_project(
    state: &AppState,
    ctx: &RequireConsole,
    params: &std::collections::HashMap<String, String>,
) -> Result<Uuid, ApiError> {
    let Some(project_id) = params.get("project").and_then(|v| v.parse::<Uuid>().ok()) else {
        return Err(ApiError::BadRequest("missing `project` parameter".into()));
    };

    let owns = sqlx::query_scalar!(
        "SELECT EXISTS(SELECT 1 FROM projects WHERE id = $1 AND developer_id = $2)",
        project_id,
        ctx.0.developer_id(),
    )
    .fetch_one(&state.db)
    .await?
    .unwrap_or(false);

    if !owns {
        return Err(ApiError::NotFound("project".into()));
    }

    Ok(project_id)
}

// Lectures pour le dispatcher (déchiffrement).
pub mod reader {
    use super::ApiError;
    use uuid::Uuid;

    #[derive(Debug, Clone)]
    pub struct ApnsSecret {
        pub p8_content: String,
        pub key_id: String,
        pub team_id: String,
        pub sandbox: bool,
    }

    #[derive(Debug, Clone)]
    pub struct FcmSecret {
        pub service_account_json: serde_json::Value,
    }

    pub async fn load_apns(
        db: &sqlx::PgPool,
        master_keys: &[String],
        project_id: Uuid,
    ) -> Result<Option<ApnsSecret>, ApiError> {
        let row = sqlx::query!(
            "SELECT apns_p8_encrypted, apns_key_id, apns_team_id, apns_sandbox
             FROM push_credentials WHERE project_id = $1",
            project_id,
        )
        .fetch_optional(db)
        .await?;

        let Some(row) = row else { return Ok(None) };
        let Some(enc) = row.apns_p8_encrypted else {
            return Ok(None);
        };
        let (p8, _) = crate::crypto::open_bytes_rotating(
            master_keys,
            |m| crate::crypto::project_key(m, project_id),
            &enc,
        )?;
        let p8 =
            String::from_utf8(p8).map_err(|e| ApiError::Internal(anyhow::anyhow!("p8: {e}")))?;

        Ok(Some(ApnsSecret {
            p8_content: p8,
            key_id: row.apns_key_id.unwrap_or_default(),
            team_id: row.apns_team_id.unwrap_or_default(),
            sandbox: row.apns_sandbox,
        }))
    }

    pub async fn load_fcm(
        db: &sqlx::PgPool,
        master_keys: &[String],
        project_id: Uuid,
    ) -> Result<Option<FcmSecret>, ApiError> {
        let row = sqlx::query!(
            "SELECT fcm_service_account_encrypted FROM push_credentials WHERE project_id = $1",
            project_id,
        )
        .fetch_optional(db)
        .await?;

        let Some(row) = row else { return Ok(None) };
        let Some(enc) = row.fcm_service_account_encrypted else {
            return Ok(None);
        };
        let (json, _) = crate::crypto::open_bytes_rotating(
            master_keys,
            |m| crate::crypto::project_key(m, project_id),
            &enc,
        )?;
        let value = serde_json::from_slice(&json)
            .map_err(|e| ApiError::Internal(anyhow::anyhow!("fcm json: {e}")))?;

        Ok(Some(FcmSecret {
            service_account_json: value,
        }))
    }
}
