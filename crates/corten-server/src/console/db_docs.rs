//! Documents JSONB — vue console (niveau développeur, propriétaire du
//! projet) : liste avec déchiffrement, création, mise à jour, suppression.
//!
//! Le développeur console est le PROPRIÉTAIRE du projet : il voit tous les
//! documents de ses collections, chiffrés ou non (les règles de sécurité ne
//! s'appliquent qu'aux requêtes `/v1/*` des utilisateurs finaux).

use crate::gateway::RequireConsole;
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::{ApiError, ApiResponse};
use serde::Deserialize;
use serde::Serialize;
use uuid::Uuid;

/// Déchiffre `data` si la collection est marquée `rules.encrypted`
/// (miroir de `data::maybe_encrypt`, côté console).
async fn console_decrypt(
    state: &AppState,
    project_id: Uuid,
    collection: &str,
    data: serde_json::Value,
) -> Result<serde_json::Value, ApiError> {
    #[cfg(feature = "self-hosted")]
    {
        let _ = (state, project_id, collection);
        // No-op : chiffrement réservé au cloud (docs en clair JSONB).
        #[allow(clippy::needless_return)]
        return Ok(data);
    }

    #[cfg(not(feature = "self-hosted"))]
    {
        let encrypted: bool = sqlx::query_scalar!(
            "SELECT encrypted FROM rules WHERE project_id = $1 AND collection = $2",
            project_id,
            collection
        )
        .fetch_optional(state.project_db(project_id))
        .await?
        .unwrap_or(false);

        if encrypted {
            if let Some(ciphertext) = data.get("_enc").and_then(|v| v.as_str()) {
                return crate::crypto::open_json_rotating(
                    &state.config.encryption_master_keys,
                    |m| crate::crypto::project_key(m, project_id),
                    ciphertext,
                )
                .map(|(v, _)| v);
            }
        }
        Ok(data)
    }
}

#[derive(Debug, Serialize)]
pub struct ConsoleDocumentDto {
    pub id: Uuid,
    pub owner_id: Option<Uuid>,
    pub data: serde_json::Value,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// GET /console/documents?project={id}&collection={name}&limit={n}
/// — liste des documents d'une collection, déchiffrés.
pub async fn list_console_documents(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<Vec<ConsoleDocumentDto>>>, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    let Some(collection) = params.get("collection") else {
        return Err(ApiError::BadRequest(
            "missing `collection` parameter".into(),
        ));
    };
    let limit = params
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(50)
        .clamp(1, 200);

    let rows = sqlx::query!(
        r#"
        SELECT id, owner_id, data, created_at, updated_at
        FROM documents
        WHERE project_id = $1 AND collection = $2
        ORDER BY updated_at DESC
        LIMIT $3
        "#,
        project_id,
        collection,
        limit,
    )
    .fetch_all(state.project_db(project_id))
    .await?;

    let mut docs = Vec::with_capacity(rows.len());
    for r in rows {
        let data = console_decrypt(&state, project_id, collection, r.data).await?;
        docs.push(ConsoleDocumentDto {
            id: r.id,
            owner_id: r.owner_id,
            data,
            created_at: r.created_at,
            updated_at: r.updated_at,
        });
    }

    Ok(Json(ApiResponse::from(docs)))
}

/// POST /console/documents?project={id} — crée un document dans la
/// collection demandée (chiffrement appliqué si la collection l'exige).
#[derive(Debug, Deserialize)]
pub struct CreateConsoleDocument {
    pub collection: String,
    pub data: serde_json::Value,
}

pub async fn create_console_document(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Query(params): Query<std::collections::HashMap<String, String>>,
    Json(body): Json<CreateConsoleDocument>,
) -> Result<(StatusCode, Json<ApiResponse<ConsoleDocumentDto>>), ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    if body.collection.is_empty() {
        return Err(ApiError::BadRequest("missing `collection`".into()));
    }

    let data =
        crate::data::maybe_encrypt(&state, project_id, &body.collection, body.data.clone()).await?;

    let id = Uuid::now_v7();
    let row = sqlx::query!(
        r#"
        INSERT INTO documents (id, project_id, collection, data)
        VALUES ($1, $2, $3, $4)
        RETURNING id, created_at, updated_at
        "#,
        id,
        project_id,
        body.collection,
        data,
    )
    .fetch_one(state.project_db(project_id))
    .await?;

    tracing::info!(project = %project_id, collection = %body.collection, doc = %id, "document created (console)");

    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::from(ConsoleDocumentDto {
            id: row.id,
            owner_id: None,
            data: body.data,
            created_at: row.created_at,
            updated_at: row.updated_at,
        })),
    ))
}

/// PUT /console/documents/{id}?project={id} — met à jour le contenu d'un
/// document (déchiffre au rendu, chiffre au stockage selon la collection).
#[derive(Debug, Deserialize)]
pub struct UpdateConsoleDocument {
    pub data: serde_json::Value,
}

pub async fn update_console_document(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(id): Path<Uuid>,
    Query(params): Query<std::collections::HashMap<String, String>>,
    Json(body): Json<UpdateConsoleDocument>,
) -> Result<StatusCode, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    let collection: String = sqlx::query_scalar!(
        "SELECT collection FROM documents WHERE id = $1 AND project_id = $2",
        id,
        project_id,
    )
    .fetch_optional(state.project_db(project_id))
    .await?
    .ok_or(ApiError::NotFound("document".into()))?;

    let data = crate::data::maybe_encrypt(&state, project_id, &collection, body.data).await?;

    let result = sqlx::query!(
        "UPDATE documents SET data = $1, updated_at = now() WHERE id = $2 AND project_id = $3",
        data,
        id,
        project_id,
    )
    .execute(state.project_db(project_id))
    .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound("document".into()));
    }

    tracing::info!(project = %project_id, doc = %id, "document updated (console)");
    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /console/documents/{id}?project={id} — supprime un document.
pub async fn delete_console_document(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(id): Path<Uuid>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<StatusCode, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    let result = sqlx::query!(
        "DELETE FROM documents WHERE id = $1 AND project_id = $2",
        id,
        project_id,
    )
    .execute(state.project_db(project_id))
    .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound("document".into()));
    }

    tracing::info!(project = %project_id, doc = %id, "document deleted (console)");
    Ok(StatusCode::NO_CONTENT)
}
