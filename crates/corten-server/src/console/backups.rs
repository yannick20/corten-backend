//! Sauvegardes managées (édition Enterprise, feature `managed-backups`).
//!
//! Chaque projet actif est exporté en JSONL (toutes les collections du
//! volet données projet : documents) vers le bucket de sauvegarde
//! (`CORTEN_BACKUP_BUCKET`, ou le bucket principal sous `backups/`).
//! Planification : worker quotidien à ~02:00 UTC + trigger manuel console.
//! Restore : ré-insertion idempotente des documents (ON CONFLICT DO NOTHING).

use crate::gateway::RequireConsole;
use crate::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use corten_core::{ApiError, ApiResponse};
use serde::Serialize;
use uuid::Uuid;

const INTERVAL_SECS: u64 = 3600; // tick horaire : déclenche à ~02:00 UTC

/// Démarre le worker de sauvegarde quotidienne (cloud Enterprise).
pub fn spawn_backup_worker(state: &AppState) {
    let db = state.db.clone();
    let app = state.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(INTERVAL_SECS)).await;
            let hour = chrono::Timelike::hour(&chrono::Utc::now());
            if hour != 2 {
                continue; // fenêtre nocturne uniquement
            }
            let already = sqlx::query_scalar!(
                r#"
                SELECT EXISTS(
                    SELECT 1 FROM backup_runs
                    WHERE started_at::date = CURRENT_DATE
                ) AS "done!"
                "#,
            )
            .fetch_one(&db)
            .await
            .unwrap_or(false);
            if already {
                continue;
            }
            if let Err(e) = backup_all(&app).await {
                tracing::error!(error = %e, "daily backup failed");
            }
        }
    });
    tracing::info!("managed backups worker started (daily ~02:00 UTC)");
}

fn backup_cfg(state: &AppState) -> Option<crate::storage::s3::S3Config> {
    let base = state.s3.clone()?;
    let bucket = std::env::var("CORTEN_BACKUP_BUCKET").unwrap_or_else(|_| base.bucket.clone());
    Some(crate::storage::s3::S3Config {
        endpoint: base.endpoint,
        bucket,
        access_key: base.access_key,
        secret_key: base.secret_key,
    })
}

/// Sauvegarde tous les projets actifs.
pub async fn backup_all(state: &AppState) -> anyhow::Result<()> {
    let projects: Vec<(uuid::Uuid,)> =
        sqlx::query_as("SELECT id FROM projects WHERE status = 'active'")
            .fetch_all(&state.db)
            .await?;
    for (project_id,) in projects {
        if let Err(e) = backup_project(state, project_id).await {
            tracing::error!(project = %project_id, error = %e, "project backup failed");
        }
    }
    Ok(())
}

/// Sauvegarde d'un projet : documents du shard → JSONL → bucket.
pub async fn backup_project(state: &AppState, project_id: Uuid) -> anyhow::Result<Uuid> {
    let run_id = Uuid::now_v7();
    sqlx::query!(
        "INSERT INTO backup_runs (id, project_id, location) VALUES ($1, $2, $3)",
        run_id,
        project_id,
        format!("pending:{run_id}"),
    )
    .execute(&state.db)
    .await?;

    let result = backup_project_inner(state, project_id, run_id).await;
    match result {
        Ok((docs, size)) => {
            sqlx::query!(
                r#"
                UPDATE backup_runs SET status = 'succeeded', finished_at = now(),
                    documents = $2, size_bytes = $3
                WHERE id = $1
                "#,
                run_id,
                docs,
                size,
            )
            .execute(&state.db)
            .await?;
            tracing::info!(project = %project_id, documents = docs, size, "backup succeeded");
        }
        Err(e) => {
            sqlx::query!(
                r#"
                UPDATE backup_runs SET status = 'failed', finished_at = now(), last_error = $2
                WHERE id = $1
                "#,
                run_id,
                e.to_string(),
            )
            .execute(&state.db)
            .await?;
            tracing::error!(project = %project_id, error = %e, "backup failed");
        }
    }
    Ok(run_id)
}

async fn backup_project_inner(
    state: &AppState,
    project_id: Uuid,
    run_id: Uuid,
) -> anyhow::Result<(i64, i64)> {
    let Some(cfg) = backup_cfg(state) else {
        anyhow::bail!("no S3/backup bucket configured");
    };
    let shard = state.project_db(project_id).clone();
    let rows: Vec<(serde_json::Value,)> = sqlx::query_as(
        "SELECT to_jsonb(t) FROM documents t WHERE t.project_id = $1 ORDER BY updated_at ASC",
    )
    .bind(project_id)
    .fetch_all(&shard)
    .await?;

    let mut body = String::new();
    for (json,) in &rows {
        body.push_str(&json.to_string());
        body.push('\n');
    }
    let size = body.len() as i64;
    let key = format!(
        "backups/{project_id}/{}.jsonl",
        chrono::Utc::now().date_naive()
    );
    crate::storage::s3::put(&cfg, &key, body.into_bytes()).await?;

    sqlx::query!(
        "UPDATE backup_runs SET location = $2 WHERE id = $1",
        run_id,
        key
    )
    .execute(&state.db)
    .await?;
    Ok((rows.len() as i64, size))
}

// ---------------------------------------------------------------------------
// Console endpoints (Owner du projet)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct BackupRunDto {
    pub id: Uuid,
    pub project_id: Uuid,
    pub started_at: chrono::DateTime<chrono::Utc>,
    pub finished_at: Option<chrono::DateTime<chrono::Utc>>,
    pub status: String,
    pub documents: i64,
    pub size_bytes: i64,
    pub location: String,
    pub last_error: Option<String>,
}

/// GET /console/backups — historique des sauvegardes des projets de l'appelant.
pub async fn list_backups(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
) -> Result<Json<ApiResponse<Vec<BackupRunDto>>>, ApiError> {
    let rows = sqlx::query!(
        r#"
        SELECT b.id, b.project_id, b.started_at, b.finished_at, b.status,
               b.documents, b.size_bytes, b.location, b.last_error
        FROM backup_runs b
        JOIN projects p ON p.id = b.project_id
        WHERE p.developer_id = $1
        ORDER BY b.started_at DESC
        LIMIT 50
        "#,
        ctx.0.developer_id(),
    )
    .fetch_all(&state.db)
    .await?;
    Ok(Json(ApiResponse::from(
        rows.into_iter()
            .map(|r| BackupRunDto {
                id: r.id,
                project_id: r.project_id,
                started_at: r.started_at,
                finished_at: r.finished_at,
                status: r.status,
                documents: r.documents,
                size_bytes: r.size_bytes,
                location: r.location,
                last_error: r.last_error,
            })
            .collect::<Vec<BackupRunDto>>(),
    )))
}

/// POST /console/backups/run {project_id} — déclenche une sauvegarde
/// immédiate (tâche en arrière-plan, 202).
pub async fn run_backup(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Json(body): Json<serde_json::Value>,
) -> Result<StatusCode, ApiError> {
    let project_id = body
        .get("project_id")
        .and_then(|v| v.as_str())
        .and_then(|v| Uuid::parse_str(v).ok())
        .ok_or(ApiError::BadRequest("missing project_id".into()))?;
    let owns = sqlx::query_scalar!(
        "SELECT EXISTS(SELECT 1 FROM projects WHERE id = $1 AND developer_id = $2) AS \"owns!\"",
        project_id,
        ctx.0.developer_id(),
    )
    .fetch_one(&state.db)
    .await?;
    if !owns {
        return Err(ApiError::NotFound("project".into()));
    }
    let app = state.clone();
    tokio::spawn(async move {
        if let Err(e) = backup_project(&app, project_id).await {
            tracing::error!(project = %project_id, error = %e, "manual backup failed");
        }
    });
    Ok(StatusCode::ACCEPTED)
}

/// POST /console/backups/{id}/restore — ré-insère les documents de la
/// sauvegarde dans le shard (idempotent : les documents existants sont
/// conservés).
pub async fn restore_backup(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> Result<Json<ApiResponse<serde_json::Value>>, ApiError> {
    let run = sqlx::query!(
        r#"
        SELECT b.id, b.location, p.developer_id FROM backup_runs b
        JOIN projects p ON p.id = b.project_id
        WHERE b.id = $1 AND b.status = 'succeeded'
        "#,
        id,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("backup run".into()))?;
    if run.developer_id != ctx.0.developer_id() {
        return Err(ApiError::Forbidden);
    }
    let Some(cfg) = backup_cfg(&state) else {
        return Err(ApiError::BadRequest("no backup bucket configured".into()));
    };
    let data = crate::storage::s3::get(&cfg, &run.location).await?;
    let shard = sqlx::query_scalar!("SELECT project_id FROM backup_runs WHERE id = $1", id,)
        .fetch_one(&state.db)
        .await?;
    let pool = state.project_db(shard).clone();

    let mut restored = 0i64;
    for line in String::from_utf8_lossy(&data).lines() {
        if line.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value = serde_json::from_str(line)
            .map_err(|e| ApiError::BadRequest(format!("corrupt backup line: {e}")))?;
        let res = sqlx::query(&format!(
            r#"
            INSERT INTO documents SELECT * FROM jsonb_populate_record(NULL::documents, $1)
            ON CONFLICT DO NOTHING
            "#
        ))
        .bind(v)
        .execute(&pool)
        .await?;
        restored += res.rows_affected() as i64;
    }
    Ok(Json(ApiResponse::from(serde_json::json!({
        "restored": restored,
    }))))
}
