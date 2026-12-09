//! Fichiers du STORAGE — vue console (niveau développeur).
//!
//! Les fichiers sont chiffrés AES-256-GCM (clé projet, ADR #4) ; la
//! console peut lister, télécharger (déchiffré) et supprimer les fichiers
//! de SES projets. L'upload reste côté `/v1/storage/upload` (clé API).

use crate::crypto;
use crate::gateway::RequireConsole;
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Extension;
use axum::Json;
use corten_core::{ApiError, ApiResponse};
use serde::Serialize;
use uuid::Uuid;

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct FileDto {
    pub id: Uuid,
    pub name: String,
    pub size_bytes: i64,
    pub mime_type: String,
    pub is_public: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Serialize)]
pub struct FilesSummary {
    pub total_bytes: i64,
    pub files: Vec<FileDto>,
}

/// GET /console/files?project={id} — liste des fichiers du projet
/// (les projets de l'appelant uniquement).
pub async fn list_files(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<FilesSummary>>, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    let files = sqlx::query_as!(
        FileDto,
        r#"
        SELECT id, name, size_bytes, mime_type, is_public, created_at
        FROM files
        WHERE project_id = $1
        ORDER BY created_at DESC
        "#,
        project_id,
    )
    .fetch_all(state.project_db(project_id))
    .await?;

    let total_bytes = files.iter().map(|f| f.size_bytes).sum();

    Ok(Json(ApiResponse::from(FilesSummary { total_bytes, files })))
}

/// GET /console/files/{id}/download?project={id} — télécharge le fichier
/// déchiffré (console auth ; isolation par développeur).
pub async fn download_file(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(id): Path<Uuid>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<impl IntoResponse, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    let file = sqlx::query!(
        "SELECT name, mime_type, s3_key FROM files WHERE id = $1 AND project_id = $2",
        id,
        project_id,
    )
    .fetch_optional(state.project_db(project_id))
    .await?
    .ok_or(ApiError::NotFound("file".into()))?;

    let sealed = match &state.s3 {
        Some(cfg) => crate::storage::s3::get(cfg, &file.s3_key).await?,
        None => return Err(ApiError::NotFound("file content (no S3 configured)".into())),
    };
    let (bytes, _) = crypto::open_bytes_rotating(
        &state.config.encryption_master_keys,
        |m| crypto::project_key(m, project_id),
        &sealed,
    )?;

    let mime = axum::http::HeaderValue::from_str(&file.mime_type)
        .map_err(|_| ApiError::BadRequest("invalid stored mime type".into()))?;

    Ok((
        StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, mime),
            (
                axum::http::header::CONTENT_DISPOSITION,
                axum::http::HeaderValue::from_str(&format!(
                    "attachment; filename=\"{}\"",
                    file.name.replace('"', "")
                ))
                .map_err(|_| ApiError::BadRequest("invalid file name".into()))?,
            ),
        ],
        bytes,
    ))
}

/// DELETE /console/files/{id}?project={id} — supprime un fichier (S3 + ligne).
pub async fn delete_file(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(id): Path<Uuid>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<StatusCode, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    let file = sqlx::query!(
        "SELECT s3_key FROM files WHERE id = $1 AND project_id = $2",
        id,
        project_id,
    )
    .fetch_optional(state.project_db(project_id))
    .await?
    .ok_or(ApiError::NotFound("file".into()))?;

    if let Some(cfg) = &state.s3 {
        crate::storage::s3::delete(cfg, &file.s3_key).await?;
    }

    let result = sqlx::query!(
        "DELETE FROM files WHERE id = $1 AND project_id = $2",
        id,
        project_id,
    )
    .execute(state.project_db(project_id))
    .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound("file".into()));
    }

    tracing::info!(project = %project_id, file = %id, "file deleted (console)");
    Ok(StatusCode::NO_CONTENT)
}

/// Upload console : POST /console/files/upload?project={id} (multipart).
/// Réutilise la même logique de chiffrement/quota que /v1/storage/upload.
pub async fn upload_file(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Query(params): Query<std::collections::HashMap<String, String>>,
    mut multipart: axum::extract::Multipart,
) -> Result<(StatusCode, Json<ApiResponse<crate::storage::UploadResult>>), ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    // Quota stockage (identique à /v1/storage/upload).
    let (max_storage, current_bytes): (Option<i64>, Option<i64>) = sqlx::query!(
        r#"
        SELECT
            (SELECT p.max_storage_bytes FROM subscriptions s
             JOIN plans p ON p.code = s.plan_code
             WHERE s.project_id = $1 AND s.status = 'active') AS max_storage,
            COALESCE((SELECT SUM(size_bytes) FROM files WHERE project_id = $1), 0)::BIGINT AS current_bytes
        "#,
        project_id
    )
    .fetch_optional(state.project_db(project_id))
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

    let bytes = field
        .bytes()
        .await
        .map_err(|e| ApiError::BadRequest(format!("read body: {e}")))?;

    if bytes.len() as i64 + current_bytes > max_storage {
        return Err(ApiError::PaymentRequired {
            resource: "storage".into(),
        });
    }

    let key = crypto::project_key(&state.config.encryption_master_key, project_id);
    let sealed = crypto::seal_bytes(&key, &bytes)?;

    let file_id = Uuid::now_v7();
    let s3_key = format!("{}/{}/{}.enc", project_id, Uuid::now_v7(), name);

    if let Some(cfg) = &state.s3 {
        crate::storage::s3::put(cfg, &s3_key, sealed).await?;
    } else {
        tracing::warn!(project = %project_id, "CORTEN_S3_* absent — upload metadata-only (octets non persistés)");
    }

    sqlx::query!(
        r#"
        INSERT INTO files (id, project_id, owner_id, name, size_bytes, mime_type, s3_key)
        VALUES ($1, $2, NULL, $3, $4, $5, $6)
        "#,
        file_id,
        project_id,
        name,
        bytes.len() as i64,
        mime,
        s3_key,
    )
    .execute(state.project_db(project_id))
    .await?;

    let ttl_secs = 3600;
    let signed_url = format!(
        "/v1/storage/files/{file_id}?token={}",
        crypto::sign_file_token(&key, &file_id, ttl_secs)
    );

    tracing::info!(project = %project_id, file = %file_id, size = bytes.len(), "file stored via console");

    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::from(crate::storage::UploadResult {
            file_id,
            name,
            size_bytes: bytes.len() as i64,
            signed_url,
        })),
    ))
}
