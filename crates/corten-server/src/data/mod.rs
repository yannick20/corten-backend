//! Module DATA : CRUD de documents JSONB (style Firestore), filtrage par
//! tenant garanti par la DAL (ADR #3), chiffrement par collection optionnel,
//! et NOTIFICATION PostgreSQL `doc_change` pour le hub temps réel.

pub mod query;
pub mod rules;

use crate::gateway::RequireAuth;
use crate::AppState;
use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::data::{CreateDocument, DocumentDto, UpdateDocument};
use corten_core::{ApiError, ApiResponse};
use uuid::Uuid;

/// Chiffre `data` si la collection est marquée `rules.encrypted`.
/// CLOUD UNIQUEMENT : le chiffrement par collection est réservé au
/// cloud/Enterprise — en self-hosted, no-op (docs en clair JSONB).
pub(crate) async fn maybe_encrypt(
    state: &AppState,
    project_id: Uuid,
    collection: &str,
    data: serde_json::Value,
) -> Result<serde_json::Value, ApiError> {
    #[cfg(feature = "self-hosted")]
    {
        let _ = (state, project_id, collection);
        // No-op : chiffrement réservé au cloud (les docs restent en clair).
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
            // Représentation compacte : {"_enc": base64( AES-256-GCM(data) )}
            let key = crate::crypto::project_key(&state.config.encryption_master_key, project_id);
            let ciphertext = crate::crypto::seal(&key, &data)?;
            Ok(serde_json::json!({ "_enc": ciphertext }))
        } else {
            Ok(data)
        }
    }
}

async fn maybe_decrypt(
    state: &AppState,
    project_id: Uuid,
    data: &serde_json::Value,
) -> Result<serde_json::Value, ApiError> {
    if let Some(enc) = data.get("_enc").and_then(|v| v.as_str()) {
        crate::crypto::open_json_rotating(
            &state.config.encryption_master_keys,
            |m| crate::crypto::project_key(m, project_id),
            enc,
        )
        .map(|(v, _)| v)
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

    // Règle de sécurité : allow write sur cette collection ?
    let rule = rules::load_rule(
        state.project_db(ctx.project_id),
        ctx.project_id,
        &body.collection,
    )
    .await?;
    if !rules::evaluate(rule.write, ctx.user_id, ctx.user_id) {
        return Err(ApiError::Forbidden);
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
    .fetch_one(state.project_db(ctx.project_id))
    .await?;

    let dto = DocumentDto {
        id: row.id,
        collection: row.collection,
        data: maybe_decrypt(&state, ctx.project_id, &row.data).await?,
        owner_id: row.owner_id,
        created_at: row.created_at,
        updated_at: row.updated_at,
    };

    notify_change(
        state.project_db(ctx.project_id),
        ctx.project_id,
        &body.collection,
        "created",
        &dto,
    )
    .await?;

    crate::webhooks::fire_for_doc(
        state.project_db(ctx.project_id),
        ctx.project_id,
        &dto.collection,
        "created",
        &serde_json::to_value(&dto).map_err(|e| ApiError::Internal(anyhow::anyhow!("{e}")))?,
    )
    .await;
    crate::inapp::fire_for_doc(
        state.project_db(ctx.project_id),
        ctx.project_id,
        &dto.collection,
        "created",
        ctx.user_id,
    )
    .await;
    // Déclencheur de push par règle (source='rule', best-effort) — cloud.
    #[cfg(not(feature = "self-hosted"))]
    crate::push::triggers::fire_for_doc(
        &state.db,
        ctx.project_id,
        &body.collection,
        "created",
        dto.owner_id,
        dto.id,
        &dto.data,
    )
    .await;
    Ok((StatusCode::CREATED, Json(ApiResponse::from(dto))))
}

/// GET /v1/docs — lister une collection avec filtres et tri.
///
/// Opérateurs (cahier §2.3) :
///   `f.<champ>=v` (==), `f.<champ>.in=a,b`, `f.<champ>.lt/gt/lte/gte=<n>`,
///   `f.<champ>.contains=<texte>`, `sort=<champ>[:asc|desc]`.
/// Champs validés alphanumériques, valeurs bindées ($n).
pub async fn list(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    raw_query: RawQuery,
) -> Result<Json<ApiResponse<Vec<DocumentDto>>>, ApiError> {
    let ctx = ctx.0;
    let params = parse_query(raw_query.0.as_deref().unwrap_or(""));

    let parsed = query::parse_query_params(&params)?;
    let (filters, sort, limit, offset, collection) = (
        parsed.filters,
        parsed.sort,
        parsed.limit,
        parsed.offset,
        parsed.collection,
    );

    // Règle de sécurité : allow read sur la collection.
    let rule = rules::load_rule(
        state.project_db(ctx.project_id),
        ctx.project_id,
        &collection,
    )
    .await?;

    // owner == auth.uid en LIST : filtrer sur owner_id = self directement
    // dans le WHERE (l'utilisateur ne voit que SES documents).
    let mut owner_filter = String::new();
    if rule.read == rules::Condition::OwnerEqAuth {
        match ctx.user_id {
            Some(uid) => owner_filter = format!(" AND owner_id = '{}'", uid),
            None => return Err(ApiError::Forbidden), // api_key : pas de scope owner
        }
    } else if !rules::evaluate(rule.read, ctx.user_id, None) {
        return Err(ApiError::Forbidden);
    }

    // Clause WHERE : isolation tenant TOUJOURS en tête, puis les filtres.
    let (filter_clause, binds) = query::compile_filters(&filters, 3);
    let where_clause = if filter_clause.is_empty() {
        format!("project_id = $1 AND collection = $2{owner_filter}")
    } else {
        format!("project_id = $1 AND collection = $2 AND {filter_clause}{owner_filter}")
    };
    let order_clause = query::compile_order(&sort);

    // limit/offset clampés en amont : interpolation sûre.
    let sql = format!(
        "SELECT id, collection, data, owner_id, created_at, updated_at
         FROM documents WHERE {where_clause} {order_clause} LIMIT {limit} OFFSET {offset}"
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
    >(&sql);
    q = q.bind(ctx.project_id).bind(&collection);
    for b in &binds {
        match b {
            query::Bind::Text(t) => q = q.bind(t),
            query::Bind::Number(n) => q = q.bind(n),
            query::Bind::Texts(ts) => {
                for t in ts {
                    q = q.bind(t);
                }
            }
        }
    }

    let rows = q.fetch_all(state.project_db(ctx.project_id)).await?;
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
    .fetch_optional(state.project_db(ctx.project_id))
    .await?
    .ok_or(ApiError::NotFound("document".into()))?;

    // Règle de sécurité : allow read, condition owner == auth.uid.
    let rule = rules::load_rule(
        state.project_db(ctx.project_id),
        ctx.project_id,
        &row.collection,
    )
    .await?;
    if !rules::evaluate(rule.read, ctx.user_id, row.owner_id) {
        return Err(ApiError::Forbidden);
    }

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

    let existing = sqlx::query!(
        "SELECT collection, owner_id FROM documents WHERE id = $1 AND project_id = $2",
        id,
        ctx.project_id
    )
    .fetch_optional(state.project_db(ctx.project_id))
    .await?
    .ok_or(ApiError::NotFound("document".into()))?;

    // Règle de sécurité : allow write sur la collection du doc.
    let rule = rules::load_rule(
        state.project_db(ctx.project_id),
        ctx.project_id,
        &existing.collection,
    )
    .await?;
    if !rules::evaluate(rule.write, ctx.user_id, existing.owner_id) {
        return Err(ApiError::Forbidden);
    }

    let data = maybe_encrypt(&state, ctx.project_id, &existing.collection, body.data).await?;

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
    .fetch_one(state.project_db(ctx.project_id))
    .await?;

    let dto = DocumentDto {
        id: row.id,
        collection: row.collection,
        data: maybe_decrypt(&state, ctx.project_id, &row.data).await?,
        owner_id: row.owner_id,
        created_at: row.created_at,
        updated_at: row.updated_at,
    };
    notify_change(
        state.project_db(ctx.project_id),
        ctx.project_id,
        &existing.collection,
        "updated",
        &dto,
    )
    .await?;

    crate::webhooks::fire_for_doc(
        state.project_db(ctx.project_id),
        ctx.project_id,
        &dto.collection,
        "updated",
        &serde_json::to_value(&dto).map_err(|e| ApiError::Internal(anyhow::anyhow!("{e}")))?,
    )
    .await;
    crate::inapp::fire_for_doc(
        state.project_db(ctx.project_id),
        ctx.project_id,
        &dto.collection,
        "updated",
        ctx.user_id,
    )
    .await;
    // Déclencheur de push par règle (source='rule', best-effort) — cloud.
    #[cfg(not(feature = "self-hosted"))]
    crate::push::triggers::fire_for_doc(
        &state.db,
        ctx.project_id,
        &existing.collection,
        "updated",
        dto.owner_id,
        dto.id,
        &dto.data,
    )
    .await;
    Ok(Json(ApiResponse::from(dto)))
}

/// DELETE /v1/docs/:id
pub async fn delete(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    Path(id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let ctx = ctx.0;
    let existing = sqlx::query!(
        "SELECT collection, owner_id FROM documents WHERE id = $1 AND project_id = $2",
        id,
        ctx.project_id
    )
    .fetch_optional(state.project_db(ctx.project_id))
    .await?
    .ok_or(ApiError::NotFound("document".into()))?;

    // Règle de sécurité : allow write sur la collection du document.
    let rule = rules::load_rule(
        state.project_db(ctx.project_id),
        ctx.project_id,
        &existing.collection,
    )
    .await?;
    if !rules::evaluate(rule.write, ctx.user_id, existing.owner_id) {
        return Err(ApiError::Forbidden);
    }

    sqlx::query!(
        "DELETE FROM documents WHERE id = $1 AND project_id = $2",
        id,
        ctx.project_id
    )
    .execute(state.project_db(ctx.project_id))
    .await?;

    let dto = DocumentDto {
        id,
        collection: existing.collection,
        data: serde_json::json!({}),
        owner_id: None,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };
    notify_change(
        state.project_db(ctx.project_id),
        ctx.project_id,
        &dto.collection,
        "deleted",
        &dto,
    )
    .await?;

    crate::webhooks::fire_for_doc(
        state.project_db(ctx.project_id),
        ctx.project_id,
        &dto.collection,
        "deleted",
        &serde_json::to_value(&dto).map_err(|e| ApiError::Internal(anyhow::anyhow!("{e}")))?,
    )
    .await;
    crate::inapp::fire_for_doc(
        state.project_db(ctx.project_id),
        ctx.project_id,
        &dto.collection,
        "deleted",
        ctx.user_id,
    )
    .await;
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
