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
use serde::{Deserialize, Serialize};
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
            // Archive externe (Drive) — best-effort, un échec n'invalide
            // pas la sauvegarde locale.
            upload_external(state, project_id, run_id).await;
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
    pub external_status: Option<String>,
    pub external_location: Option<String>,
}

/// GET /console/backups — historique des sauvegardes des projets de l'appelant.
pub async fn list_backups(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
) -> Result<Json<ApiResponse<Vec<BackupRunDto>>>, ApiError> {
    let rows = sqlx::query!(
        r#"
        SELECT b.id, b.project_id, b.started_at, b.finished_at, b.status,
               b.documents, b.size_bytes, b.location, b.last_error,
               b.external_status, b.external_location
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
                external_status: r.external_status,
                external_location: r.external_location,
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

// ---------------------------------------------------------------------------
// Destinations externes (Google Drive) — admin uniquement
// ---------------------------------------------------------------------------

fn master() -> String {
    std::env::var("CORTEN_ENCRYPTION_MASTER_KEY")
        .unwrap_or_else(|_| "dev-insecure-master-key".into())
}

fn seal_admin(value: &str) -> Result<String, ApiError> {
    let key = crate::crypto::project_key(&master(), uuid::Uuid::nil());
    crate::crypto::seal(&key, &serde_json::json!(value))
}

fn open_admin(sealed: &str) -> Result<String, ApiError> {
    let key = crate::crypto::project_key(&master(), uuid::Uuid::nil());
    let v = crate::crypto::open(&key, sealed)?;
    Ok(v.as_str().unwrap_or_default().to_string())
}

#[derive(Debug, Serialize)]
pub struct DestinationDto {
    pub id: Uuid,
    pub kind: String,
    pub name: String,
    pub client_id: Option<String>,
    pub folder_id: Option<String>,
    pub enabled: bool,
    pub connected: bool, // refresh_token présent
}

/// GET /console/admin/backups/destinations
pub async fn list_destinations(
    State(state): State<AppState>,
    Extension(_ctx): Extension<RequireConsole>,
) -> Result<Json<ApiResponse<Vec<DestinationDto>>>, ApiError> {
    let rows = sqlx::query!(
        "SELECT id, kind, name, client_id, client_secret_enc, refresh_token_enc, folder_id, enabled
         FROM backup_destinations ORDER BY created_at DESC"
    )
    .fetch_all(&state.db)
    .await?;
    Ok(Json(ApiResponse::from(
        rows.into_iter()
            .map(|r| DestinationDto {
                connected: r.refresh_token_enc.is_some(),
                id: r.id,
                kind: r.kind,
                name: r.name,
                client_id: r.client_id,
                folder_id: r.folder_id,
                enabled: r.enabled,
            })
            .collect::<Vec<DestinationDto>>(),
    )))
}

#[derive(Debug, Deserialize)]
pub struct PutDestination {
    pub kind: String, // 'gdrive'
    pub name: String,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub folder_id: Option<String>,
}

/// PUT /console/admin/backups/destinations — crée/remplace la destination.
pub async fn put_destination(
    State(state): State<AppState>,
    Extension(_ctx): Extension<RequireConsole>,
    Json(body): Json<PutDestination>,
) -> Result<Json<ApiResponse<DestinationDto>>, ApiError> {
    if body.kind != "gdrive" {
        return Err(ApiError::BadRequest("unsupported destination kind".into()));
    }
    let id = Uuid::now_v7();
    let secret_enc = body
        .client_secret
        .as_deref()
        .map(|s| seal_admin(s))
        .transpose()?;
    sqlx::query!(
        r#"
        INSERT INTO backup_destinations (id, kind, name, client_id, client_secret_enc, folder_id)
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
        id,
        body.kind,
        body.name,
        body.client_id,
        secret_enc,
        body.folder_id,
    )
    .execute(&state.db)
    .await?;
    Ok(Json(ApiResponse::from(DestinationDto {
        connected: false,
        id,
        kind: body.kind,
        name: body.name,
        client_id: body.client_id,
        folder_id: body.folder_id,
        enabled: true,
    })))
}

/// DELETE /console/admin/backups/destinations/{id}
pub async fn delete_destination(
    State(state): State<AppState>,
    Extension(_ctx): Extension<RequireConsole>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    sqlx::query!("DELETE FROM backup_destinations WHERE id = $1", id)
        .execute(&state.db)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// GET /console/admin/backups/destinations/{id}/auth-url — URL de consentement
/// Google (scope drive.file, offline). Le redirect_uri est le callback Corten.
pub async fn drive_auth_url(
    State(state): State<AppState>,
    Extension(_ctx): Extension<RequireConsole>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> Result<Json<ApiResponse<serde_json::Value>>, ApiError> {
    let dest = sqlx::query!(
        "SELECT id, client_id, client_secret_enc, folder_id FROM backup_destinations WHERE id = $1",
        id,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("destination".into()))?;
    let client_id = dest
        .client_id
        .ok_or(ApiError::BadRequest("destination has no client_id".into()))?;
    let base = std::env::var("CORTEN_PUBLIC_API_URL").unwrap_or_default();
    let redirect_uri = format!("{base}/v1/admin/backups/gdrive/callback");
    // state = destination scellée (anti-CSRF).
    let key = crate::crypto::project_key(&master(), uuid::Uuid::nil());
    let st = crate::crypto::seal(&key, &serde_json::json!({ "dest": dest.id }))?;
    let url = format!(
        "https://accounts.google.com/o/oauth2/v2/auth?response_type=code&client_id={}&redirect_uri={}&scope=https://www.googleapis.com/auth/drive.file&access_type=offline&prompt=consent&state={st}&include_granted_scopes=true",
        crate::console::sso::urlencode(&client_id),
        crate::console::sso::urlencode(&redirect_uri),
    );
    Ok(Json(ApiResponse::from(serde_json::json!({ "url": url }))))
}

/// GET /v1/admin/backups/gdrive/callback?code=&state= — échange le code
/// contre un refresh_token (scellé en base) et affiche une page de succès.
pub async fn drive_callback(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<axum::response::Html<String>, ApiError> {
    let code = params
        .get("code")
        .ok_or(ApiError::BadRequest("missing code".into()))?;
    let st = params
        .get("state")
        .ok_or(ApiError::BadRequest("missing state".into()))?;
    let key = crate::crypto::project_key(&master(), uuid::Uuid::nil());
    let v = crate::crypto::open(&key, st).map_err(|_| ApiError::Unauthorized)?;
    let dest_id: Uuid = v
        .get("dest")
        .and_then(|d| d.as_str())
        .and_then(|d| Uuid::parse_str(d).ok())
        .ok_or(ApiError::Unauthorized)?;

    let dest = sqlx::query!(
        "SELECT client_id, client_secret_enc FROM backup_destinations WHERE id = $1",
        dest_id,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("destination".into()))?;
    let client_id = dest
        .client_id
        .ok_or(ApiError::BadRequest("destination has no client_id".into()))?;
    let sealed_secret = dest.client_secret_enc.ok_or(ApiError::BadRequest(
        "destination has no client_secret".into(),
    ))?;
    let client_secret = open_admin(&sealed_secret)?;

    let base = std::env::var("CORTEN_PUBLIC_API_URL").unwrap_or_default();
    let redirect_uri = format!("{base}/v1/admin/backups/gdrive/callback");
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("http: {e}")))?;
    let tokens: serde_json::Value = client
        .post("https://oauth2.googleapis.com/token")
        .form(&[
            ("code", code.to_string()),
            ("client_id", client_id.clone()),
            ("client_secret", client_secret.clone()),
            ("redirect_uri", redirect_uri.clone()),
            ("grant_type", "authorization_code".to_string()),
        ])
        .send()
        .await
        .map_err(|e| ApiError::BadRequest(format!("google token: {e}")))?
        .error_for_status()
        .map_err(|e| ApiError::BadRequest(format!("google token: {e}")))?
        .json()
        .await
        .map_err(|e| ApiError::BadRequest(format!("google token json: {e}")))?;
    let refresh = tokens
        .get("refresh_token")
        .and_then(|v| v.as_str())
        .ok_or(ApiError::BadRequest(
            "no refresh_token (revoke and retry with prompt=consent)".into(),
        ))?
        .to_string();

    sqlx::query!(
        "UPDATE backup_destinations SET refresh_token_enc = $2 WHERE id = $1",
        dest_id,
        seal_admin(&refresh)?,
    )
    .execute(&state.db)
    .await?;

    Ok(axum::response::Html(
        "<html><body style='font-family:sans-serif;text-align:center;padding:64px'>         <h1>✅ Google Drive connecté</h1>         <p>Vous pouvez fermer cette fenêtre et retourner dans la console Corten.</p>         </body></html>"
            .into(),
    ))
}

/// Upload d'un fichier vers Drive (destination connectée) — multipart.
/// Retourne le nom du fichier créé.
async fn drive_upload(
    db: &sqlx::PgPool,
    dest_id: Uuid,
    name: &str,
    body: Vec<u8>,
) -> Result<String, ApiError> {
    let d = sqlx::query!(
        r#"
        SELECT client_id, client_secret_enc, refresh_token_enc, folder_id
        FROM backup_destinations WHERE id = $1 AND enabled = true
        "#,
        dest_id,
    )
    .fetch_optional(db)
    .await?
    .ok_or(ApiError::BadRequest(
        "destination not found or disabled".into(),
    ))?;
    let refresh = d
        .refresh_token_enc
        .as_deref()
        .map(open_admin)
        .transpose()?
        .ok_or(ApiError::BadRequest(
            "destination not connected (no refresh token)".into(),
        ))?;
    let client_id = d
        .client_id
        .ok_or(ApiError::BadRequest("destination has no client_id".into()))?;
    let client_secret = d
        .client_secret_enc
        .as_deref()
        .map(open_admin)
        .transpose()?
        .ok_or(ApiError::BadRequest(
            "destination has no client_secret".into(),
        ))?;

    // 1. Refresh → access token.
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("http: {e}")))?;
    let tokens: serde_json::Value = client
        .post("https://oauth2.googleapis.com/token")
        .form(&[
            ("refresh_token", refresh.clone()),
            ("client_id", client_id.clone()),
            ("client_secret", client_secret.clone()),
            ("grant_type", "refresh_token".to_string()),
        ])
        .send()
        .await
        .map_err(|e| ApiError::BadRequest(format!("google refresh: {e}")))?
        .error_for_status()
        .map_err(|e| ApiError::BadRequest(format!("google refresh: {e}")))?
        .json()
        .await
        .map_err(|e| ApiError::BadRequest(format!("google refresh json: {e}")))?;
    let access = tokens
        .get("access_token")
        .and_then(|v| v.as_str())
        .ok_or(ApiError::BadRequest("no access_token from google".into()))?;

    // 2. Upload multipart (métadonnées + contenu).
    let metadata = serde_json::json!({
        "name": name,
        "mimeType": "application/json",
        "parents": d.folder_id.iter().collect::<Vec<_>>(),
    });
    let boundary = "corten-backup-boundary";
    let mut mp = Vec::new();
    mp.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{metadata}\r\n"
        )
        .as_bytes(),
    );
    mp.extend_from_slice(
        format!("--{boundary}\r\nContent-Type: application/json\r\n\r\n").as_bytes(),
    );
    mp.extend_from_slice(&body);
    mp.extend_from_slice(format!("\r\n--{boundary}--").as_bytes());

    let res = client
        .post("https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&supportsAllDrives=true")
        .bearer_auth(access)
        .header(
            "Content-Type",
            format!("multipart/related; boundary={boundary}"),
        )
        .body(mp)
        .send()
        .await
        .map_err(|e| ApiError::BadRequest(format!("drive upload: {e}")))?;
    if !res.status().is_success() {
        let status = res.status();
        let body = res.text().await.unwrap_or_default();
        return Err(ApiError::BadRequest(format!(
            "drive upload failed ({status}): {}",
            &body.chars().take(200).collect::<String>()
        )));
    }
    Ok(name.to_string())
}

/// Archive DB : tables globales critiques en JSONL (developers sans hash,
/// projects, plans, subscriptions, billing_payments).
async fn db_archive(state: &AppState) -> anyhow::Result<Vec<u8>> {
    let mut out = String::new();
    let dump = |out: &mut String, label: &str, rows: Vec<serde_json::Value>| {
        out.push_str(&format!("-- ==== {label} ====\n"));
        for r in rows {
            // password_hash / secrets exclus côté requête.
            out.push_str(&r.to_string());
            out.push('\n');
        }
    };
    let devs: Vec<(serde_json::Value,)> =
        sqlx::query_as("SELECT to_jsonb(t) - 'password_hash' FROM developers t")
            .fetch_all(&state.db)
            .await?;
    dump(
        &mut out,
        "developers",
        devs.into_iter().map(|(v,)| v).collect(),
    );
    let projects: Vec<(serde_json::Value,)> =
        sqlx::query_as("SELECT to_jsonb(t) - 'api_key_hash' FROM projects t")
            .fetch_all(&state.db)
            .await?;
    dump(
        &mut out,
        "projects",
        projects.into_iter().map(|(v,)| v).collect(),
    );
    let plans: Vec<(serde_json::Value,)> = sqlx::query_as("SELECT to_jsonb(t) FROM plans t")
        .fetch_all(&state.db)
        .await?;
    dump(&mut out, "plans", plans.into_iter().map(|(v,)| v).collect());
    let subs: Vec<(serde_json::Value,)> = sqlx::query_as("SELECT to_jsonb(t) FROM subscriptions t")
        .fetch_all(&state.db)
        .await?;
    dump(
        &mut out,
        "subscriptions",
        subs.into_iter().map(|(v,)| v).collect(),
    );
    let payments: Vec<(serde_json::Value,)> =
        sqlx::query_as("SELECT to_jsonb(t) FROM billing_payments t")
            .fetch_all(&state.db)
            .await?;
    dump(
        &mut out,
        "billing_payments",
        payments.into_iter().map(|(v,)| v).collect(),
    );

    Ok(out.into_bytes())
}

/// Upload externe d'un run réussi vers toutes les destinations connectées.
async fn upload_external(state: &AppState, project_id: Uuid, run_id: Uuid) {
    let Ok(local) = sqlx::query!(
        "SELECT location, size_bytes FROM backup_runs WHERE id = $1 AND status = 'succeeded'",
        run_id,
    )
    .fetch_optional(&state.db)
    .await
    else {
        return;
    };
    let Some(local) = local else { return };
    #[derive(sqlx::FromRow)]
    struct DestRow {
        id: Uuid,
    }
    let destinations: Vec<DestRow> = sqlx::query_as!(
        DestRow,
        "SELECT id FROM backup_destinations WHERE enabled = true AND refresh_token_enc IS NOT NULL"
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    if destinations.is_empty() {
        return;
    }

    // Archive complète : DB globale + documents du projet.
    let mut body = db_archive(state).await.unwrap_or_default();
    if let Some(cfg) = backup_cfg(state) {
        if let Ok(data) = crate::storage::s3::get(&cfg, &local.location).await {
            body.push(b'\n');
            body.extend_from_slice(&data);
        }
    }
    let date = chrono::Utc::now().date_naive();
    let name = format!("corten-backup-{date}-{run_id}.jsonl");

    for dest in destinations {
        let dest_id = dest.id;
        let status = match drive_upload(&state.db, dest_id, &name, body.clone()).await {
            Ok(_) => "uploaded",
            Err(e) => {
                tracing::error!(destination = %dest_id, error = %e, "external upload failed");
                "failed"
            }
        };
        let _ = sqlx::query!(
            r#"
            UPDATE backup_runs SET external_status = $2, external_location = $3,
                destination_id = $4
            WHERE id = $1
            "#,
            run_id,
            status,
            name,
            dest_id,
        )
        .execute(&state.db)
        .await;
    }
    let _ = project_id;
}
