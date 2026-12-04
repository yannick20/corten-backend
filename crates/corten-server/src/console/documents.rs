//! Upload de documents console (niveau développeur) — pour les dossiers KYC.
//!
//! `POST /console/documents/upload` (JWT console requis, multipart) :
//!   - chiffrement AES-256-GCM (clé dérivée par développeur via HKDF)
//!   - écriture S3/MinIO (metadata-only sans config S3, mode dev)
//!   - retourne le `file_id` à passer à \`POST /console/kyc\`

use crate::gateway::RequireConsole;
use crate::AppState;
use axum::extract::{Multipart, State};
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::{ApiError, ApiResponse};
use hkdf::Hkdf;
use serde::Serialize;
use sha2::Sha256;
use uuid::Uuid;

/// Clé de chiffrement dérivée par développeur (HKDF-SHA256, ADR #4).
pub(crate) fn developer_key(master_key: &str, developer_id: uuid::Uuid) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(b"corten-developer-key-v1"), master_key.as_bytes());
    let mut out = [0u8; 32];
    let info = format!("developer:{developer_id}");
    hk.expand(info.as_bytes(), &mut out)
        .expect("32 bytes valid");
    out
}

/// POST /console/documents/upload — upload multipart (JWT console requis).
pub async fn upload_document(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    mut multipart: Multipart,
) -> Result<(StatusCode, Json<ApiResponse<UploadResult>>), ApiError> {
    let developer_id = ctx.0.developer_id();

    let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::BadRequest(format!("multipart: {e}")))?
    else {
        return Err(ApiError::BadRequest("missing file field".into()));
    };

    let name = field
        .file_name()
        .map(str::to_owned)
        .unwrap_or_else(|| "document".into());
    let mime = field
        .content_type()
        .map(str::to_owned)
        .unwrap_or_else(|| "application/octet-stream".into());

    // Limite mémoire V1 : 20 Mo par document KYC.
    let bytes = field
        .bytes()
        .await
        .map_err(|e| ApiError::BadRequest(format!("read body: {e}")))?;
    if bytes.len() > 20 * 1024 * 1024 {
        return Err(ApiError::BadRequest("document exceeds 20 MB".into()));
    }
    if bytes.is_empty() {
        return Err(ApiError::BadRequest("empty file".into()));
    }

    // Chiffrement AES-256-GCM avec la clé dérivée du développeur.
    let key = developer_key(&state.config.encryption_master_key, developer_id);
    let sealed = crate::crypto::seal_bytes(&key, &bytes)?;

    let file_id = Uuid::now_v7();
    let s3_key = format!("console/{developer_id}/{file_id}/{name}.enc");

    if let Some(cfg) = &state.s3 {
        crate::storage::s3::put(cfg, &s3_key, sealed).await?;
    } else {
        tracing::warn!(
            developer = %developer_id,
            "CORTEN_S3_* absent — upload metadata-only (octets non persistés)"
        );
    }

    sqlx::query!(
        r#"
        INSERT INTO console_documents (id, developer_id, name, size_bytes, mime_type, s3_key)
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
        file_id,
        developer_id,
        name,
        bytes.len() as i64,
        mime,
        s3_key,
    )
    .execute(&state.db)
    .await?;

    tracing::info!(
        developer = %developer_id,
        file = %file_id,
        size = bytes.len(),
        "console document stored (encrypted)"
    );

    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::from(UploadResult {
            file_id,
            name,
            size_bytes: bytes.len() as i64,
        })),
    ))
}

#[derive(Debug, Serialize)]
pub struct UploadResult {
    pub file_id: Uuid,
    pub name: String,
    pub size_bytes: i64,
}
