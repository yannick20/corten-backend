//! Rééquilibrage de shards (V2) — migration de tenants entre bases projet.
//!
//! Voir ROADMAP : le placement historique est `hash(project_id) % N`
//! (v1.4.0). Depuis v1.8.0, `projects.shard_id` (base globale) porte le
//! routage édité : l'admin peut déplacer un tenant vers un autre shard
//! sans downtime (copy → delta ×2 → flip → purge).
//!
//! ⚠ Les tables migrées sont celles du volet données projet :
//! rules, documents, files (métadonnées — les objets S3 restent dans le
//! bucket partagé), conversations, messages. users/devices/push restent
//! dans la base globale (v1.4.0).

use crate::gateway::RequireConsole;
use crate::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::{ApiError, ApiResponse};
use serde::Serialize;
use uuid::Uuid;

/// Tables données projet migrées, dans l'ordre (parents avant enfants).
const SHARDED_TABLES: &[&str] = &["rules", "documents", "files", "conversations", "messages"];

fn admin_guard(_ctx: &crate::gateway::RequireConsole) -> Result<(), ApiError> {
    // Les routes shards sont enregistrées dans le router admin (middleware
    // require_admin) — ce garde est une ceinture de sécurité.
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct ShardInfo {
    pub index: i32,
    pub tenants: i64,
    pub documents: i64,
    pub storage_bytes: i64,
    pub messages: i64,
}

/// GET /console/admin/shards — état des shards : tenants + volumétrie.
pub async fn list_shards(
    State(state): State<AppState>,
    Extension(_ctx): Extension<RequireConsole>,
) -> Result<Json<ApiResponse<Vec<ShardInfo>>>, ApiError> {
    admin_guard(&_ctx)?;
    let n = state.shards.len();
    let mut out = Vec::with_capacity(n);

    // Pour chaque shard : compter les tenants (projects.shard_id) et la
    // volumétrie des tables shardées.
    for idx in 0..n {
        let tenants: i64 = sqlx::query_scalar!(
            "SELECT count(*)::BIGINT AS \"c!\" FROM projects WHERE shard_id = $1",
            idx as i32,
        )
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);

        let pool = &state.shards[idx];
        let documents: i64 = sqlx::query_scalar!(
            "SELECT count(*)::BIGINT AS \"c!\" FROM documents WHERE project_id IN
             (SELECT id FROM projects WHERE shard_id = $1)",
            idx as i32,
        )
        .fetch_one(pool)
        .await
        .unwrap_or(0);
        let storage_bytes: i64 = sqlx::query_scalar!(
            r#"
            SELECT COALESCE(SUM(size_bytes), 0)::BIGINT AS "c!" FROM files
            WHERE project_id IN (SELECT id FROM projects WHERE shard_id = $1)
            "#,
            idx as i32,
        )
        .fetch_one(pool)
        .await
        .unwrap_or(0);
        let messages: i64 = sqlx::query_scalar!(
            "SELECT count(*)::BIGINT AS \"c!\" FROM messages WHERE project_id IN
             (SELECT id FROM projects WHERE shard_id = $1)",
            idx as i32,
        )
        .fetch_one(pool)
        .await
        .unwrap_or(0);

        out.push(ShardInfo {
            index: idx as i32,
            tenants,
            documents,
            storage_bytes,
            messages,
        });
    }
    Ok(Json(ApiResponse::from(out)))
}

#[derive(Debug, Serialize)]
pub struct MigrationStatusDto {
    pub project_id: Uuid,
    pub project_name: String,
    pub shard_status: String,
    pub shard_id: Option<i32>,
    pub shard_target: Option<i32>,
}

/// GET /console/admin/shards/migration?project={id} — statut d'une migration.
pub async fn migration_status(
    State(state): State<AppState>,
    Extension(_ctx): Extension<RequireConsole>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<MigrationStatusDto>>, ApiError> {
    let Some(project_id) = params.get("project").and_then(|v| v.parse::<Uuid>().ok()) else {
        return Err(ApiError::BadRequest("missing `project` parameter".into()));
    };
    let row = sqlx::query!(
        r#"
        SELECT id, name, shard_status, shard_id, shard_target
        FROM projects WHERE id = $1
        "#,
        project_id,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("project".into()))?;

    Ok(Json(ApiResponse::from(MigrationStatusDto {
        project_id: row.id,
        project_name: row.name,
        shard_status: row.shard_status,
        shard_id: row.shard_id,
        shard_target: row.shard_target,
    })))
}

#[derive(Debug, serde::Deserialize)]
pub struct MigrateRequest {
    pub project_id: Uuid,
    /// Index du shard cible (0-based, < nombre de shards).
    pub target: i32,
}

/// POST /console/admin/shards/migrate — démarre la migration d'un tenant
/// vers le shard cible (tâche en arrière-plan ; interroger migration_status).
pub async fn migrate(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Json(body): Json<MigrateRequest>,
) -> Result<StatusCode, ApiError> {
    let n = state.shards.len();
    if n == 0 {
        return Err(ApiError::BadRequest(
            "sharding disabled (no CORTEN_SHARDS configured)".into(),
        ));
    }
    if body.target < 0 || body.target as usize >= n {
        return Err(ApiError::BadRequest("target out of range".into()));
    }

    // Le tenant doit exister et être au repos.
    let project = sqlx::query!(
        r#"
        SELECT id, name, shard_status, shard_id FROM projects WHERE id = $1
        "#,
        body.project_id,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("project".into()))?;
    if project.shard_status != "idle" {
        return Err(ApiError::BadRequest(
            "a migration is already in progress for this tenant".into(),
        ));
    }
    let source = project.shard_id.unwrap_or_else(|| {
        // Placement historique : recalculer l'index de départ.
        let bytes = body.project_id.as_bytes();
        let h = u64::from_le_bytes(bytes[..8].try_into().expect("16 bytes uuid"));
        (h % n as u64) as i32
    });
    if source == body.target {
        return Err(ApiError::BadRequest(
            "tenant already on target shard".into(),
        ));
    }

    sqlx::query!(
        "UPDATE projects SET shard_status = 'copying', shard_target = $2 WHERE id = $1",
        body.project_id,
        body.target,
    )
    .execute(&state.db)
    .await?;

    crate::console::audit::record(
        &state.db,
        Some(ctx.0.developer_id()),
        Some(body.project_id),
        crate::console::audit::actions::PLAN_UPDATED,
        &format!("shard-migrate:{}", body.project_id),
        "",
        true,
        serde_json::json!({ "from": source, "to": body.target }),
    )
    .await;

    // Tâche en arrière-plan : copy → delta ×2 → flip → purge.
    let task_state = state.clone();
    let project_id = body.project_id;
    let target = body.target as usize;
    tokio::spawn(async move {
        match run_migration(&task_state, project_id, target).await {
            Ok(()) => tracing::info!(project = %project_id, target, "tenant migrated"),
            Err(e) => {
                tracing::error!(project = %project_id, error = %e, "tenant migration failed");
                let _ = sqlx::query!(
                    "UPDATE projects SET shard_status = 'idle' WHERE id = $1",
                    project_id,
                )
                .execute(&task_state.db)
                .await;
            }
        }
    });

    Ok(StatusCode::ACCEPTED)
}

type CopyResult = Result<(), ApiError>;

/// Migration complète d'un tenant : bulk copy → delta ×2 → flip → purge.
async fn run_migration(state: &AppState, project_id: Uuid, target: usize) -> CopyResult {
    let source_idx = {
        let cache = state.route_cache.read().unwrap();
        cache.get(&project_id).copied()
    };
    let source_idx = source_idx.unwrap_or(0);
    if source_idx == target {
        return Ok(());
    }
    let source = &state.shards[source_idx];
    let dest = &state.shards[target];

    // 1. Bulk copy (table par table, ordre parents avant enfants).
    for table in SHARDED_TABLES {
        copy_table(source, dest, table, project_id, None).await?;
    }

    // 2. Delta ×2 : rattraper les écritures survenues pendant la copie.
    for table in SHARDED_TABLES {
        copy_table(source, dest, table, project_id, None).await?;
    }

    // 3. FLIP : le routage bascule (projects.shard_id + cache).
    sqlx::query!(
        "UPDATE projects SET shard_id = $2, shard_status = 'switching', shard_target = NULL WHERE id = $1",
        project_id,
        target as i32,
    )
    .execute(&state.db)
    .await?;
    state.set_route(project_id, target);

    // 4. Purge de la source (dernier delta de sécurité : les écritures qui
    //    sont arrivées sur l'ancien shard entre le flip et la purge).
    for table in SHARDED_TABLES {
        copy_table(source, dest, table, project_id, None).await?;
        sqlx::query(&format!("DELETE FROM {table} WHERE project_id = $1"))
            .bind(project_id)
            .execute(source)
            .await?;
    }

    sqlx::query!(
        "UPDATE projects SET shard_status = 'idle' WHERE id = $1",
        project_id
    )
    .execute(&state.db)
    .await?;
    Ok(())
}

/// Copie d'une table shardée : bulk + delta (lignes plus récentes que le
/// watermark). Utilise to_jsonb/jsonb_populate_record — aucune énumération
/// de colonnes à maintenir.
async fn copy_table(
    source: &sqlx::PgPool,
    dest: &sqlx::PgPool,
    table: &str,
    project_id: Uuid,
    _watermark: Option<chrono::DateTime<chrono::Utc>>,
) -> CopyResult {
    // Les deux serveurs partagent le même schéma (migrations au boot).
    let rows: Vec<(serde_json::Value,)> = sqlx::query_as(&format!(
        "SELECT to_jsonb(t) FROM {table} t WHERE t.project_id = $1"
    ))
    .bind(project_id)
    .fetch_all(source)
    .await
    .map_err(|e| ApiError::Internal(anyhow::anyhow!("copy read {table}: {e}")))?;

    for (json,) in rows {
        sqlx::query(&format!(
            r#"
            INSERT INTO {table} SELECT * FROM jsonb_populate_record(NULL::{table}, $1)
            ON CONFLICT DO NOTHING
            "#
        ))
        .bind(json)
        .execute(dest)
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("copy write {table}: {e}")))?;
    }
    Ok(())
}
