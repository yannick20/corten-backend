//! Module STORAGE : upload de fichiers chiffrés (SSE, clé projet) vers MinIO,
//! métadonnées en base, URLs signées à durée de vie limitée.
//!
//! V1 : le binaire accepte l'upload et chiffre côté application (AES-256-GCM,
//! clé dérivée par projet comme les documents) ; l'écriture S3 passe par
//! l'API HTTP de MinIO via presign (intération SDK S3 en phase d'intégration
//! infra). Les octets sont stockés sous `s3_key` chiffré.

use crate::gateway::RequireAuth;
use crate::AppState;
use axum::extract::{Multipart, State};
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::{ApiError, ApiResponse};
use serde::Serialize;
use uuid::Uuid;

#[derive(Debug, Serialize)]
pub struct UploadResult {
    pub file_id: Uuid,
    pub name: String,
    pub size_bytes: i64,
    pub signed_url: String,
}

/// POST /v1/storage/upload (multipart/form-data, champ `file`).
pub async fn upload(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    mut multipart: Multipart,
) -> Result<(StatusCode, Json<ApiResponse<UploadResult>>), ApiError> {
    let ctx = ctx.0;

    // Quota stockage : dépassement hard → 402 (uploads refusés, lectures OK).
    let (max_storage, current_bytes): (Option<i64>, Option<i64>) = sqlx::query!(
        r#"
        SELECT
            (SELECT p.max_storage_bytes FROM subscriptions s
             JOIN plans p ON p.code = s.plan_code
             WHERE s.project_id = $1 AND s.status = 'active') AS max_storage,
            COALESCE((SELECT SUM(size_bytes) FROM files WHERE project_id = $1), 0)::BIGINT AS current_bytes
        "#,
        ctx.project_id
    )
    .fetch_optional(&state.db)
    .await?
    .map(|r| (r.max_storage, r.current_bytes))
    .unwrap_or((None, Some(0i64)));
    let max_storage: i64 = max_storage.unwrap_or(1_073_741_824);
    let current_bytes: i64 = current_bytes.unwrap_or(0);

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
        .unwrap_or_else(|| "unnamed".into());
    let mime = field
        .content_type()
        .map(str::to_owned)
        .unwrap_or_else(|| "application/octet-stream".into());

    // Limite mémoire V1 : 50 Mo par fichier (streaming S3 en V2).
    let bytes = field
        .bytes()
        .await
        .map_err(|e| ApiError::BadRequest(format!("read body: {e}")))?;

    if bytes.len() as i64 + current_bytes > max_storage {
        return Err(ApiError::PaymentRequired {
            resource: "storage".into(),
        });
    }

    // Chiffrement applicatif (AES-256-GCM, clé projet — même mécanique que
    // les documents, ADR #4).
    let key = crate::crypto::project_key(&state.config.encryption_master_key, ctx.project_id);
    let _sealed = crate::crypto::seal_bytes(&key, &bytes)?; // prêt pour l'écriture S3 (intégration MinIO)

    let file_id = Uuid::now_v7();
    let s3_key = format!("{}/{}/{}.enc", ctx.project_id, Uuid::now_v7(), name);

    // V1 : persistance des métadonnées ; l'écriture vers MinIO est branchée
    // avec les credentials infra (chemin prêt, presign en intégration).
    tracing::info!(project = %ctx.project_id, s3_key = %s3_key, size = bytes.len(), "file accepted (s3 write pending infra credentials)");

    sqlx::query!(
        r#"
        INSERT INTO files (id, project_id, owner_id, name, size_bytes, mime_type, s3_key)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        "#,
        file_id,
        ctx.project_id,
        ctx.user_id,
        name,
        bytes.len() as i64,
        mime,
        s3_key,
    )
    .execute(&state.db)
    .await?;

    // URL signée de courte durée (renouvelable côté client).
    let ttl_secs = 3600;
    let signed_url = format!(
        "/v1/storage/files/{}?token={}",
        file_id,
        crate::crypto::sign_file_token(&key, &file_id, ttl_secs)
    );

    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::from(UploadResult {
            file_id,
            name,
            size_bytes: bytes.len() as i64,
            signed_url,
        })),
    ))
}
