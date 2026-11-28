//! Module DATA : CRUD de documents JSONB (style Firestore), filtrage par
//! tenant garanti par la DAL (ADR #3), chiffrement par collection optionnel,
//! et NOTIFICATION PostgreSQL `doc_change` pour le hub temps réel.

use crate::gateway::RequireAuth;
use crate::AppState;
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::data::{CreateDocument, DocumentDto, UpdateDocument};
use corten_core::{ApiError, ApiResponse};
use uuid::Uuid;

/// Chiffre/déchiffre `data` si la collection est marquée `rules.encrypted`.
/// V1 : chiffrement au niveau application avec clé dérivée par projet (HKDF).
async fn maybe_encrypt(
    state: &AppState,
    project_id: Uuid,
    collection: &str,
    data: serde_json::Value,
) -> Result<serde_json::Value, ApiError> {
    let encrypted: bool = sqlx::query_scalar!(
        "SELECT encrypted FROM rules WHERE project_id = $1 AND collection = $2",
        project_id,
        collection
    )
    .fetch_optional(&state.db)
    .await?
    .unwrap_or(false);

    if encrypted {
        // Représentation compacte : {"_enc": base64( AES-256-GCM(data) )}
        let key = crate::crypto::project_key(&state.config.encryption_master_key, project_id);
        let ciphertext = crate::crypto::seal(&key, &data)?;
        Ok(serde_json::json!({ "_enc": ciphertext }))
    } else {
        Ok(data)
    }
}

async fn maybe_decrypt(
    state: &AppState,
    project_id: Uuid,
    data: &serde_json::Value,
) -> Result<serde_json::Value, ApiError> {
    if let Some(enc) = data.get("_enc").and_then(|v| v.as_str()) {
        let key = crate::crypto::project_key(&state.config.encryption_master_key, project_id);
        crate::crypto::open(&key, enc)
    } else {
        Ok(data.clone())
    }
}

/// NOTIFY PostgreSQL pour le hub temps réel (flux central, architecture §3.2).
async fn notify_change(
    db: &sqlx::PgPool,
    project_id: Uuid,
    collection: &str,
    op: &str,
    doc: &DocumentDto,
) -> Result<(), ApiError> {
    let payload = serde_json::json!({
        "project_id": project_id,
        "collection": collection,
        "op": op,
        "doc": doc,
    });
    sqlx::query!("SELECT pg_notify('doc_change', $1)", payload.to_string())
        .execute(db)
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// POST /v1/docs — création.
pub async fn create(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    Json(body): Json<CreateDocument>,
) -> Result<(StatusCode, Json<ApiResponse<DocumentDto>>), ApiError> {
    let ctx = ctx.0;

    // Taille max du document : dépend du plan (256 Ko Free, 1 Mo Pro).
    let serialized = serde_json::to_vec(&body.data)
        .map_err(|e| ApiError::BadRequest(format!("invalid json: {e}")))?;
    let doc_bytes = serialized.len() as i64;

    let max_doc_bytes: i64 = sqlx::query_scalar!(
        r#"
        SELECT p.max_doc_bytes
        FROM subscriptions s JOIN plans p ON p.code = s.plan_code
        WHERE s.project_id = $1 AND s.status = 'active'
        "#,
        ctx.project_id
    )
    .fetch_optional(&state.db)
    .await?
    .unwrap_or(262_144) as i64; // défaut : Free
    if doc_bytes > max_doc_bytes {
        return Err(ApiError::PaymentRequired {
            resource: "document size".into(),
        });
    }

    let data = maybe_encrypt(&state, ctx.project_id, &body.collection, body.data).await?;
    let id = Uuid::now_v7();

    let row = sqlx::query!(
        r#"
        INSERT INTO documents (id, project_id, collection, data, owner_id)
        VALUES ($1, $2, $3, $4, $5)
        RETURNING id, collection, data, owner_id, created_at, updated_at
        "#,
        id,
        ctx.project_id,
        body.collection,
        data,
        ctx.user_id,
    )
    .fetch_one(&state.db)
    .await?;

    let dto = DocumentDto {
        id: row.id,
        collection: row.collection,
        data: maybe_decrypt(&state, ctx.project_id, &row.data).await?,
        owner_id: row.owner_id,
        created_at: row.created_at,
        updated_at: row.updated_at,
    };

    notify_change(&state.db, ctx.project_id, &body.collection, "created", &dto).await?;
    Ok((StatusCode::CREATED, Json(ApiResponse::from(dto))))
}

/// GET /v1/docs?collection=...&limit=...&offset=... — lister une collection
/// (filtres d'égalité passés par les query params `f.<champ>=<valeur>`).
pub async fn list(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    raw_query: RawQuery,
) -> Result<Json<ApiResponse<Vec<DocumentDto>>>, ApiError> {
    let ctx = ctx.0;
    let params = parse_query(raw_query.0.as_deref().unwrap_or(""));

    let collection = params
        .iter()
        .find(|(k, _)| k == "collection")
        .map(|(_, v)| v.clone())
        .ok_or_else(|| ApiError::BadRequest("missing `collection` parameter".into()))?;
    let limit: i64 = params
        .iter()
        .find(|(k, _)| k == "limit")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(100)
        .clamp(1, 1000);
    let offset: i64 = params
        .iter()
        .find(|(k, _)| k == "offset")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);

    // Filtrage d'égalité (opérateur == du cahier §2.3) : f.<champ>=<valeur>.
    // Champs validés alphanumériques ; valeurs bindées ($n), jamais concaténées.
    let mut where_clause = String::from("project_id = $1 AND collection = $2");
    let mut binds: Vec<String> = Vec::new();
    let mut param_no = 3;
    for (k, v) in &params {
        if let Some(field) = k.strip_prefix("f.") {
            if !field.chars().all(|c| c.is_alphanumeric() || c == '_') || field.is_empty() {
                return Err(ApiError::BadRequest("invalid filter field".into()));
            }
            binds.push(v.clone());
            // `field` est garanti alphanumérique : impossible d'injecter via
            // l'opérateur ->> (pas de quote possible).
            where_clause.push_str(&format!(" AND data->>'{field}' = ${param_no}"));
            param_no += 1;
        }
    }

    // limit/offset sont des entiers clampés : interpolation sûre.
    let query = format!(
        "SELECT id, collection, data, owner_id, created_at, updated_at
         FROM documents WHERE {where_clause} ORDER BY updated_at DESC LIMIT {limit} OFFSET {offset}"
    );

    let mut q = sqlx::query_as::<
        _,
        (
            Uuid,
            String,
            serde_json::Value,
            Option<Uuid>,
            chrono::DateTime<chrono::Utc>,
            chrono::DateTime<chrono::Utc>,
        ),
    >(&query);
    q = q.bind(ctx.project_id).bind(&collection);
    for b in &binds {
        q = q.bind(b);
    }

    let rows = q.fetch_all(&state.db).await?;
    let mut docs = Vec::with_capacity(rows.len());
    for (id, col, data, owner, created, updated) in rows {
        docs.push(DocumentDto {
            id,
            collection: col,
            data: maybe_decrypt(&state, ctx.project_id, &data).await?,
            owner_id: owner,
            created_at: created,
            updated_at: updated,
        });
    }

    Ok(Json(ApiResponse::from(docs)))
}

/// GET /v1/docs/:id
pub async fn get_one(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    Path(id): Path<Uuid>,
) -> Result<Json<ApiResponse<DocumentDto>>, ApiError> {
    let ctx = ctx.0;
    let row = sqlx::query!(
        "SELECT id, collection, data, owner_id, created_at, updated_at
         FROM documents WHERE id = $1 AND project_id = $2",
        id,
        ctx.project_id
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("document".into()))?;

    Ok(Json(ApiResponse::from(DocumentDto {
        id: row.id,
        collection: row.collection,
        data: maybe_decrypt(&state, ctx.project_id, &row.data).await?,
        owner_id: row.owner_id,
        created_at: row.created_at,
        updated_at: row.updated_at,
    })))
}

/// PUT /v1/docs/:id — remplacement complet.
pub async fn update(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateDocument>,
) -> Result<Json<ApiResponse<DocumentDto>>, ApiError> {
    let ctx = ctx.0;

    let existing = sqlx::query_scalar!(
        "SELECT collection FROM documents WHERE id = $1 AND project_id = $2",
        id,
        ctx.project_id
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("document".into()))?;

    let data = maybe_encrypt(&state, ctx.project_id, &existing, body.data).await?;

    let row = sqlx::query!(
        r#"
        UPDATE documents SET data = $3, updated_at = now()
        WHERE id = $1 AND project_id = $2
        RETURNING id, collection, data, owner_id, created_at, updated_at
        "#,
        id,
        ctx.project_id,
        data
    )
    .fetch_one(&state.db)
    .await?;

    let dto = DocumentDto {
        id: row.id,
        collection: row.collection,
        data: maybe_decrypt(&state, ctx.project_id, &row.data).await?,
        owner_id: row.owner_id,
        created_at: row.created_at,
        updated_at: row.updated_at,
    };
    notify_change(&state.db, ctx.project_id, &existing, "updated", &dto).await?;
    Ok(Json(ApiResponse::from(dto)))
}

/// DELETE /v1/docs/:id
pub async fn delete(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let ctx = ctx.0;
    let existing = sqlx::query_scalar!(
        "SELECT collection FROM documents WHERE id = $1 AND project_id = $2",
        id,
        ctx.project_id
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("document".into()))?;

    sqlx::query!(
        "DELETE FROM documents WHERE id = $1 AND project_id = $2",
        id,
        ctx.project_id
    )
    .execute(&state.db)
    .await?;

    let dto = DocumentDto {
        id,
        collection: existing,
        data: serde_json::json!({}),
        owner_id: None,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };
    notify_change(&state.db, ctx.project_id, &dto.collection, "deleted", &dto).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Utilitaires
// ---------------------------------------------------------------------------

fn parse_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|s| !s.is_empty())
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            Some((urldecode(k), urldecode(v)))
        })
        .collect()
}

fn urldecode(s: &str) -> String {
    s.replace("%20", " ").replace('+', " ")
}
