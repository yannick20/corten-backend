//! Gestion des règles de sécurité (console développeur).
//!
//! Une règle par collection (PK = project_id + collection). La règle est
//! validée au PUT — une règle invalide ne peut jamais atteindre la base.

use crate::gateway::RequireConsole;
use crate::AppState;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::{ApiError, ApiResponse};
use serde::Serialize;
use uuid::Uuid;

#[derive(Debug, Serialize)]
pub struct RuleDto {
    pub collection: String,
    pub rule_text: String,
    pub encrypted: bool,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, serde::Deserialize)]
pub struct SetRule {
    pub collection: String,
    pub rule_text: String,
}

/// GET /console/rules?project={id} — toutes les règles du projet.
pub async fn list_rules(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<Vec<RuleDto>>>, ApiError> {
    let project_id = owned_project(&state, &ctx, &params).await?;

    let rules = sqlx::query!(
        "SELECT collection, rule_text, encrypted, updated_at
         FROM rules WHERE project_id = $1 ORDER BY collection",
        project_id,
    )
    .fetch_all(&state.db)
    .await?
    .into_iter()
    .map(|r| RuleDto {
        collection: r.collection,
        rule_text: r.rule_text,
        encrypted: r.encrypted,
        updated_at: r.updated_at,
    })
    .collect::<Vec<RuleDto>>();

    Ok(Json(ApiResponse::<Vec<RuleDto>>::from(rules)))
}

/// PUT /console/rules?project={id} — crée ou remplace la règle d'une
/// collection. Validée avec le parseur V1 avant stockage.
pub async fn set_rule(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Query(params): Query<std::collections::HashMap<String, String>>,
    Json(body): Json<SetRule>,
) -> Result<StatusCode, ApiError> {
    let project_id = owned_project(&state, &ctx, &params).await?;

    // Valider le nom de collection (alphanumérique + _ + -).
    if body.collection.is_empty()
        || !body
            .collection
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ApiError::BadRequest("invalid collection name".into()));
    }

    // Valider la règle avec le parseur (échec = 400 avec la raison exacte).
    crate::data::rules::parse(&body.rule_text)?;

    sqlx::query!(
        r#"
        INSERT INTO rules (project_id, collection, rule_text, encrypted)
        VALUES ($1, $2, $3, false)
        ON CONFLICT (project_id, collection) DO UPDATE SET
            rule_text = EXCLUDED.rule_text,
            updated_at = now()
        "#,
        project_id,
        body.collection,
        body.rule_text,
    )
    .execute(&state.db)
    .await?;

    tracing::info!(project = %project_id, collection = %body.collection, "rule updated");

    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /console/rules?project={id}&collection={name} — supprime la
/// règle → la collection retombe sur le défaut (auth + owner).
pub async fn delete_rule(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<StatusCode, ApiError> {
    let project_id = owned_project(&state, &ctx, &params).await?;

    let Some(collection) = params.get("collection") else {
        return Err(ApiError::BadRequest(
            "missing `collection` parameter".into(),
        ));
    };

    let result = sqlx::query!(
        "DELETE FROM rules WHERE project_id = $1 AND collection = $2",
        project_id,
        collection,
    )
    .execute(&state.db)
    .await?;

    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound("rule".into()));
    }

    Ok(StatusCode::NO_CONTENT)
}

/// Isolation console : le développeur doit posséder le projet.
/// (Partagé avec les autres endpoints console — push triggers, etc.)
pub(crate) async fn owned_project(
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

/// GET /console/collections?project={id} — les collections RÉELLES du
/// projet (DISTINCT collection dans `documents`, avec leur nombre de
/// documents). C'est la source de vérité : les collections existent
/// dès qu'un document est créé, avec ou sans règle.
pub async fn list_collections(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<Vec<CollectionInfo>>>, ApiError> {
    let project_id = owned_project(&state, &ctx, &params).await?;

    let rows = sqlx::query!(
        r#"
        SELECT collection, COUNT(*)::BIGINT AS documents
        FROM documents
        WHERE project_id = $1
        GROUP BY collection
        ORDER BY collection
        "#,
        project_id,
    )
    .fetch_all(&state.db)
    .await?;

    let infos: Vec<CollectionInfo> = rows
        .into_iter()
        .map(|r| CollectionInfo {
            collection: r.collection,
            documents: r.documents.unwrap_or(0),
        })
        .collect();

    Ok(Json(ApiResponse::from(infos)))
}

#[derive(Debug, Serialize)]
pub struct CollectionInfo {
    pub collection: String,
    pub documents: i64,
}
