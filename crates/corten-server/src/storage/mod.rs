//! Module STORAGE : fichiers chiffrés (AES-256-GCM, clé projet) stockés
//! dans MinIO (S3), métadonnées en base, lecture via URL signée HMAC,
//! suppression S3 + base.
//!
//! Chiffrement applicatif (ADR #4) : les octets sont scellés avant de
//! quitter le serveur — MinIO ne voit jamais de clair. La clé de
//! dérivation est par projet (HKDF), la même que les documents chiffrés.

pub mod s3;

use crate::gateway::RequireAuth;
use crate::AppState;
use axum::body::Body;
use axum::extract::{Multipart, Path, State};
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
/// Écrit les octets chiffrés dans MinIO + métadonnées en base.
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
    .fetch_optional(state.project_db(ctx.project_id))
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

    // Chiffrement applicatif (AES-256-GCM, clé projet — ADR #4).
    let key = crate::crypto::project_key(&state.config.encryption_master_key, ctx.project_id);
    let sealed = crate::crypto::seal_bytes(&key, &bytes)?;

    let file_id = Uuid::now_v7();
    let s3_key = format!("{}/{}/{}.enc", ctx.project_id, Uuid::now_v7(), name);

    // Écriture MinIO : sans config S3, le fichier reste en base seulement
    // (mode dev metadata-only, loggé clairement).
    if let Some(cfg) = &state.s3 {
        s3::put(cfg, &s3_key, sealed).await?;
    } else {
        tracing::warn!(project = %ctx.project_id, "CORTEN_S3_* absent — upload metadata-only (octets non persistés)");
    }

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
    .execute(state.project_db(ctx.project_id))
    .await?;

    // URL signée de courte durée (renouvelable côté client).
    let ttl_secs = 3600;
    let signed_url = format!(
        "/v1/storage/files/{file_id}?token={}",
        crate::crypto::sign_file_token(&key, &file_id, ttl_secs)
    );

    tracing::info!(project = %ctx.project_id, file = %file_id, size = bytes.len(), "file stored (encrypted)");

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

/// GET /v1/storage/files/{id}?token=… — lecture du fichier via URL signée.
///
/// Deux chemins d'accès acceptés (utile pour les clients et les tests) :
///   1. token HMAC valide (URL signée — pas de Bearer requis) ;
///   2. JWT/api_key du projet propriétaire (Authorization standard).
///
/// Isolation : un token signé par la clé du projet A ne fonctionne pas
/// sur un fichier du projet B — le HMAC est dérivé par projet.
pub async fn download(
    State(state): State<AppState>,
    Path(file_id): Path<Uuid>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
    request_headers: axum::http::HeaderMap,
) -> Result<axum::response::Response, ApiError> {
    // Résoudre le fichier + son projet (cross-shard : le projet est inconnu
    // avant lecture — global puis chaque shard).
    let mut file = None;
    for pool in state.lookup_pools() {
        if let Some(row) = sqlx::query!(
            "SELECT project_id, name, mime_type, s3_key FROM files WHERE id = $1",
            file_id,
        )
        .fetch_optional(pool)
        .await?
        {
            file = Some(row);
            break;
        }
    }
    let file = file.ok_or(ApiError::NotFound("file".into()))?;

    let key = crate::crypto::project_key(&state.config.encryption_master_key, file.project_id);

    // 1. Token HMAC de l'URL signée ?
    let token_ok = params
        .get("token")
        .map(|t| crate::crypto::verify_file_token(&key, &file_id, t))
        .unwrap_or(false);

    // 2. Sinon : auth standard (JWT utilisateur final ou api_key projet),
    //    le propriétaire uniquement.
    if !token_ok {
        let Some(auth) = request_headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::to_owned)
        else {
            return Err(ApiError::Unauthorized);
        };
        let authorized = match crate::auth::verify_access_token(&state, &auth) {
            Ok(claims) => claims.project_id == file.project_id,
            Err(_) => {
                // api_key ? hash SHA-256 comparé en base, même projet.
                let hash: String = {
                    use sha2::{Digest, Sha256};
                    Sha256::digest(auth.as_bytes())
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect()
                };
                sqlx::query_scalar!(
                    "SELECT EXISTS(SELECT 1 FROM projects WHERE id = $1 AND api_key_hash = $2)",
                    file.project_id,
                    hash,
                )
                .fetch_optional(&state.db)
                .await?
                .flatten()
                .unwrap_or(false)
            }
        };
        if !authorized {
            return Err(ApiError::NotFound("file".into())); // pas 403 : ne pas révéler l'existence
        }
    }

    // Octets chiffrés depuis MinIO (ou erreur si mode metadata-only).
    let Some(cfg) = &state.s3 else {
        return Err(ApiError::Internal(anyhow::anyhow!(
            "storage backend not configured (CORTEN_S3_*)"
        )));
    };
    let sealed = s3::get(cfg, &file.s3_key).await?;
    let (plain, _) = crate::crypto::open_bytes_rotating(
        &state.config.encryption_master_keys,
        |m| crate::crypto::project_key(m, file.project_id),
        &sealed,
    )?;

    Ok((
        StatusCode::OK,
        [
            ("content-type", file.mime_type),
            (
                "content-disposition",
                format!("attachment; filename=\"{}\"", file.name.replace('"', "")),
            ),
        ],
        Body::from(plain),
    )
        .into_response())
}

/// Suppression : DELETE /v1/storage/files/{id} — JWT/api_key requis.
/// S3 puis base ; un échec S3 n'empêche pas la suppression base (objet
/// orphelin acceptable : sans ligne, plus aucun accès possible).
pub async fn delete_file(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    Path(file_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let ctx = ctx.0;

    let file = sqlx::query!(
        "DELETE FROM files WHERE id = $1 AND project_id = $2 RETURNING s3_key",
        file_id,
        ctx.project_id,
    )
    .fetch_optional(state.project_db(ctx.project_id))
    .await?
    .ok_or(ApiError::NotFound("file".into()))?;

    if let Some(cfg) = &state.s3 {
        if let Err(e) = s3::delete(cfg, &file.s3_key).await {
            tracing::warn!(error = ?e, s3_key = %file.s3_key, "s3 delete failed (row removed anyway)");
        }
    }

    Ok(StatusCode::NO_CONTENT)
}

use axum::response::IntoResponse;
