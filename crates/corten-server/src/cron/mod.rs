//! Module CRON JOBS & SCHEDULED TASKS (Community + Cloud).
//!
//! Planification d'appels HTTP (webhooks) ou d'Edge Functions (Cloud)
//! via des expressions cron standard 5 champs (UTC).
//! Le worker interne consomme les jobs dus avec `SELECT ... FOR UPDATE SKIP LOCKED`
//! et enregistre chaque exécution dans `cron_runs`.

use crate::crypto;
use crate::gateway::{RequireAuth, RequireConsole};
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use corten_core::cron::{CreateCronJobRequest, CronJobDto, CronRunDto, UpdateCronJobRequest};
use corten_core::{ApiError, ApiResponse};
use std::collections::HashMap;
use std::str::FromStr;
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, sqlx::FromRow)]
struct CronJobRow {
    id: Uuid,
    project_id: Uuid,
    name: String,
    schedule: String,
    target_type: String,
    target_url: Option<String>,
    target_function: Option<String>,
    http_method: String,
    headers_sealed: Option<String>,
    payload: serde_json::Value,
    timeout_ms: i32,
    max_retries: i32,
    enabled: bool,
    next_run_at: DateTime<Utc>,
    last_run_at: Option<DateTime<Utc>>,
    last_status: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<CronJobRow> for CronJobDto {
    fn from(r: CronJobRow) -> Self {
        Self {
            id: r.id,
            name: r.name,
            schedule: r.schedule,
            target_type: r.target_type,
            target_url: r.target_url,
            target_function: r.target_function,
            http_method: r.http_method,
            has_headers: r.headers_sealed.is_some(),
            payload: r.payload,
            timeout_ms: r.timeout_ms,
            max_retries: r.max_retries,
            enabled: r.enabled,
            next_run_at: r.next_run_at,
            last_run_at: r.last_run_at,
            last_status: r.last_status,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(Debug, sqlx::FromRow)]
struct CronRunRow {
    id: Uuid,
    job_id: Uuid,
    status: String,
    attempt: i32,
    http_status: Option<i32>,
    duration_ms: Option<i32>,
    response_preview: Option<String>,
    error_message: Option<String>,
    started_at: DateTime<Utc>,
    finished_at: Option<DateTime<Utc>>,
}

impl From<CronRunRow> for CronRunDto {
    fn from(r: CronRunRow) -> Self {
        Self {
            id: r.id,
            job_id: r.job_id,
            status: r.status,
            attempt: r.attempt,
            http_status: r.http_status,
            duration_ms: r.duration_ms,
            response_preview: r.response_preview,
            error_message: r.error_message,
            started_at: r.started_at,
            finished_at: r.finished_at,
        }
    }
}

/// Valide un nom de cron job : slug `[a-z0-9_-]{1,64}`.
fn validate_slug(name: &str) -> Result<(), ApiError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        return Err(ApiError::BadRequest(
            "name must be 1..64 lowercase alphanumeric characters, '-' or '_'".into(),
        ));
    }
    Ok(())
}

/// Parse une expression cron 5 champs (standard UNIX UTC) ou 6 champs (avec secondes)
/// et calcule la prochaine occurrence UTC.
pub fn parse_next_run(expr: &str, from: DateTime<Utc>) -> Result<DateTime<Utc>, ApiError> {
    let trimmed = expr.trim();
    let fields: Vec<&str> = trimmed.split_whitespace().collect();
    let normalized = match fields.len() {
        5 => format!("0 {trimmed}"),
        6 => trimmed.to_string(),
        _ => {
            return Err(ApiError::BadRequest(
                "invalid cron schedule: expected 5 fields (min hour dom month dow)".into(),
            ))
        }
    };

    let schedule = ::cron::Schedule::from_str(&normalized)
        .map_err(|e| ApiError::BadRequest(format!("invalid cron schedule: {e}")))?;

    schedule
        .after(&from)
        .next()
        .ok_or_else(|| ApiError::BadRequest("cron schedule has no upcoming occurrence".into()))
}

fn validate_target(
    target_type: &str,
    target_url: Option<&str>,
    target_function: Option<&str>,
    http_method: &str,
    timeout_ms: i32,
    max_retries: i32,
) -> Result<(), ApiError> {
    if !(500..=30_000).contains(&timeout_ms) {
        return Err(ApiError::BadRequest(
            "timeout_ms must be between 500 and 30000".into(),
        ));
    }
    if !(0..=5).contains(&max_retries) {
        return Err(ApiError::BadRequest(
            "max_retries must be between 0 and 5".into(),
        ));
    }
    let method_upper = http_method.to_ascii_uppercase();
    if !matches!(
        method_upper.as_str(),
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
    ) {
        return Err(ApiError::BadRequest(
            "http_method must be GET, POST, PUT, PATCH or DELETE".into(),
        ));
    }

    #[cfg(feature = "self-hosted")]
    let _ = target_function; // Edge Functions absents de l'édition Community
    match target_type {
        "http" => {
            let url = target_url
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .ok_or_else(|| {
                    ApiError::BadRequest("target_url is required when target_type is http".into())
                })?;
            if !(url.starts_with("https://") || url.starts_with("http://")) {
                return Err(ApiError::BadRequest(
                    "target_url must start with http:// or https://".into(),
                ));
            }
        }
        "function" => {
            #[cfg(feature = "self-hosted")]
            {
                return Err(ApiError::BadRequest(
                    "target_type 'function' requires Cloud/Enterprise edition".into(),
                ));
            }
            #[cfg(not(feature = "self-hosted"))]
            {
                let fn_name = target_function
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ApiError::BadRequest(
                            "target_function is required when target_type is function".into(),
                        )
                    })?;
                validate_slug(fn_name)?;
            }
        }
        _ => {
            return Err(ApiError::BadRequest(
                "target_type must be 'http' or 'function'".into(),
            ))
        }
    }

    Ok(())
}

fn seal_headers(
    state: &AppState,
    project_id: Uuid,
    headers: Option<&HashMap<String, String>>,
) -> Result<Option<String>, ApiError> {
    match headers {
        Some(map) if !map.is_empty() => {
            let key = crypto::project_key(&state.config.encryption_master_key, project_id);
            let val = serde_json::to_value(map)
                .map_err(|e| ApiError::Internal(anyhow::anyhow!("headers json: {e}")))?;
            Ok(Some(crypto::seal(&key, &val)?))
        }
        _ => Ok(None),
    }
}

fn open_headers(
    state: &AppState,
    project_id: Uuid,
    sealed: Option<&str>,
) -> Result<HashMap<String, String>, ApiError> {
    let Some(raw) = sealed else {
        return Ok(HashMap::new());
    };
    let (val, _) = crypto::open_json_rotating(
        &state.config.encryption_master_keys,
        |m| crypto::project_key(m, project_id),
        raw,
    )?;
    serde_json::from_value(val)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("headers decode: {e}")))
}

// ---------------------------------------------------------------------------
// CONSOLE ENDPOINTS (Bearer <console_jwt> + ?project={uuid})
// ---------------------------------------------------------------------------

/// GET /console/cron?project={id} — liste des cron jobs du projet.
pub async fn list_jobs(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<ApiResponse<Vec<CronJobDto>>>, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    let rows = sqlx::query_as::<_, CronJobRow>(
        r#"
        SELECT id, project_id, name, schedule, target_type, target_url, target_function,
               http_method, headers_sealed, payload, timeout_ms, max_retries, enabled,
               next_run_at, last_run_at, last_status, created_at, updated_at
        FROM cron_jobs
        WHERE project_id = $1
        ORDER BY created_at DESC
        "#,
    )
    .bind(project_id)
    .fetch_all(&state.db)
    .await?;

    let dtos: Vec<CronJobDto> = rows.into_iter().map(Into::into).collect();
    Ok(Json(ApiResponse::from(dtos)))
}

/// POST /console/cron?project={id} — crée un nouveau cron job.
pub async fn create_job(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Query(params): Query<HashMap<String, String>>,
    Json(body): Json<CreateCronJobRequest>,
) -> Result<(StatusCode, Json<ApiResponse<CronJobDto>>), ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    validate_slug(&body.name)?;
    let next_run = parse_next_run(&body.schedule, Utc::now())?;
    let method = body.http_method.to_ascii_uppercase();
    validate_target(
        &body.target_type,
        body.target_url.as_deref(),
        body.target_function.as_deref(),
        &method,
        body.timeout_ms,
        body.max_retries,
    )?;

    let headers_sealed = seal_headers(&state, project_id, body.headers.as_ref())?;
    let payload = if body.payload.is_null() {
        serde_json::json!({})
    } else {
        body.payload
    };

    let row = sqlx::query_as::<_, CronJobRow>(
        r#"
        INSERT INTO cron_jobs (
            id, project_id, name, schedule, target_type, target_url, target_function,
            http_method, headers_sealed, payload, timeout_ms, max_retries, enabled, next_run_at
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
        RETURNING id, project_id, name, schedule, target_type, target_url, target_function,
                  http_method, headers_sealed, payload, timeout_ms, max_retries, enabled,
                  next_run_at, last_run_at, last_status, created_at, updated_at
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(project_id)
    .bind(&body.name)
    .bind(body.schedule.trim())
    .bind(&body.target_type)
    .bind(body.target_url.as_deref())
    .bind(body.target_function.as_deref())
    .bind(&method)
    .bind(headers_sealed)
    .bind(payload)
    .bind(body.timeout_ms)
    .bind(body.max_retries)
    .bind(body.enabled)
    .bind(next_run)
    .fetch_one(&state.db)
    .await
    .map_err(|e| match e {
        sqlx::Error::Database(ref db_err) if db_err.code().as_deref() == Some("23505") => {
            ApiError::Conflict("a cron job with this name already exists in this project".into())
        }
        other => ApiError::from(other),
    })?;

    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::from(CronJobDto::from(row))),
    ))
}

/// PUT /console/cron/{id}?project={id} — met à jour un cron job existant.
pub async fn update_job(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(job_id): Path<Uuid>,
    Query(params): Query<HashMap<String, String>>,
    Json(body): Json<UpdateCronJobRequest>,
) -> Result<Json<ApiResponse<CronJobDto>>, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    let existing = sqlx::query_as::<_, CronJobRow>(
        r#"
        SELECT id, project_id, name, schedule, target_type, target_url, target_function,
               http_method, headers_sealed, payload, timeout_ms, max_retries, enabled,
               next_run_at, last_run_at, last_status, created_at, updated_at
        FROM cron_jobs
        WHERE id = $1 AND project_id = $2
        "#,
    )
    .bind(job_id)
    .bind(project_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("cron job not found".into()))?;

    let schedule = body
        .schedule
        .as_deref()
        .map(str::trim)
        .unwrap_or(&existing.schedule)
        .to_string();
    let next_run = if body.schedule.is_some() {
        parse_next_run(&schedule, Utc::now())?
    } else {
        existing.next_run_at
    };

    let target_type = body.target_type.unwrap_or(existing.target_type);
    let target_url = body.target_url.or(existing.target_url);
    let target_function = body.target_function.or(existing.target_function);
    let http_method = body
        .http_method
        .unwrap_or(existing.http_method)
        .to_ascii_uppercase();
    let timeout_ms = body.timeout_ms.unwrap_or(existing.timeout_ms);
    let max_retries = body.max_retries.unwrap_or(existing.max_retries);
    let enabled = body.enabled.unwrap_or(existing.enabled);
    let payload = body.payload.unwrap_or(existing.payload);

    validate_target(
        &target_type,
        target_url.as_deref(),
        target_function.as_deref(),
        &http_method,
        timeout_ms,
        max_retries,
    )?;

    let headers_sealed = match body.headers {
        Some(ref map) => seal_headers(&state, project_id, Some(map))?,
        None => existing.headers_sealed,
    };

    let updated = sqlx::query_as::<_, CronJobRow>(
        r#"
        UPDATE cron_jobs
        SET schedule = $1,
            target_type = $2,
            target_url = $3,
            target_function = $4,
            http_method = $5,
            headers_sealed = $6,
            payload = $7,
            timeout_ms = $8,
            max_retries = $9,
            enabled = $10,
            next_run_at = $11,
            updated_at = now()
        WHERE id = $12 AND project_id = $13
        RETURNING id, project_id, name, schedule, target_type, target_url, target_function,
                  http_method, headers_sealed, payload, timeout_ms, max_retries, enabled,
                  next_run_at, last_run_at, last_status, created_at, updated_at
        "#,
    )
    .bind(&schedule)
    .bind(&target_type)
    .bind(target_url.as_deref())
    .bind(target_function.as_deref())
    .bind(&http_method)
    .bind(headers_sealed)
    .bind(payload)
    .bind(timeout_ms)
    .bind(max_retries)
    .bind(enabled)
    .bind(next_run)
    .bind(job_id)
    .bind(project_id)
    .fetch_one(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(CronJobDto::from(updated))))
}

/// DELETE /console/cron/{id}?project={id} — supprime un cron job et son historique.
pub async fn delete_job(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(job_id): Path<Uuid>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<StatusCode, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    let res = sqlx::query("DELETE FROM cron_jobs WHERE id = $1 AND project_id = $2")
        .bind(job_id)
        .bind(project_id)
        .execute(&state.db)
        .await?;

    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound("cron job not found".into()));
    }

    Ok(StatusCode::NO_CONTENT)
}

/// POST /console/cron/{id}/trigger?project={id} — exécution manuelle immédiate.
pub async fn trigger_job_console(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(job_id): Path<Uuid>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<ApiResponse<CronRunDto>>, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    let job = sqlx::query_as::<_, CronJobRow>(
        r#"
        SELECT id, project_id, name, schedule, target_type, target_url, target_function,
               http_method, headers_sealed, payload, timeout_ms, max_retries, enabled,
               next_run_at, last_run_at, last_status, created_at, updated_at
        FROM cron_jobs
        WHERE id = $1 AND project_id = $2
        "#,
    )
    .bind(job_id)
    .bind(project_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("cron job not found".into()))?;

    let run = execute_job(&state, &job).await?;
    Ok(Json(ApiResponse::from(run)))
}

/// GET /console/cron/{id}/runs?project={id}&limit=20 — historique des exécutions.
pub async fn list_runs(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(job_id): Path<Uuid>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<ApiResponse<Vec<CronRunDto>>>, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;
    let limit = params
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(20)
        .clamp(1, 100);

    // Vérifier que le job appartient au projet
    let exists: Option<(Uuid,)> =
        sqlx::query_as("SELECT id FROM cron_jobs WHERE id = $1 AND project_id = $2")
            .bind(job_id)
            .bind(project_id)
            .fetch_optional(&state.db)
            .await?;

    if exists.is_none() {
        return Err(ApiError::NotFound("cron job not found".into()));
    }

    let rows = sqlx::query_as::<_, CronRunRow>(
        r#"
        SELECT id, job_id, status, attempt, http_status, duration_ms,
               response_preview, error_message, started_at, finished_at
        FROM cron_runs
        WHERE job_id = $1 AND project_id = $2
        ORDER BY started_at DESC
        LIMIT $3
        "#,
    )
    .bind(job_id)
    .bind(project_id)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;

    let dtos: Vec<CronRunDto> = rows.into_iter().map(Into::into).collect();
    Ok(Json(ApiResponse::from(dtos)))
}

// ---------------------------------------------------------------------------
// DATA PLANE ENDPOINTS (Bearer corten_<api_key> uniquement — serveur à serveur)
// ---------------------------------------------------------------------------

/// GET /v1/cron — liste les cron jobs du projet (clé serveur requise).
pub async fn v1_list_jobs(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
) -> Result<Json<ApiResponse<Vec<CronJobDto>>>, ApiError> {
    let ctx = ctx.0;
    if ctx.user_id.is_some() {
        return Err(ApiError::Forbidden);
    }

    let rows = sqlx::query_as::<_, CronJobRow>(
        r#"
        SELECT id, project_id, name, schedule, target_type, target_url, target_function,
               http_method, headers_sealed, payload, timeout_ms, max_retries, enabled,
               next_run_at, last_run_at, last_status, created_at, updated_at
        FROM cron_jobs
        WHERE project_id = $1
        ORDER BY created_at DESC
        "#,
    )
    .bind(ctx.project_id)
    .fetch_all(&state.db)
    .await?;

    let dtos: Vec<CronJobDto> = rows.into_iter().map(Into::into).collect();
    Ok(Json(ApiResponse::from(dtos)))
}

/// POST /v1/cron/{name}/trigger — déclenche immédiatement un cron job par son nom.
pub async fn v1_trigger_job(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    Path(name): Path<String>,
) -> Result<Json<ApiResponse<CronRunDto>>, ApiError> {
    let ctx = ctx.0;
    if ctx.user_id.is_some() {
        return Err(ApiError::Forbidden);
    }

    let job = sqlx::query_as::<_, CronJobRow>(
        r#"
        SELECT id, project_id, name, schedule, target_type, target_url, target_function,
               http_method, headers_sealed, payload, timeout_ms, max_retries, enabled,
               next_run_at, last_run_at, last_status, created_at, updated_at
        FROM cron_jobs
        WHERE project_id = $1 AND name = $2
        "#,
    )
    .bind(ctx.project_id)
    .bind(&name)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("cron job not found".into()))?;

    let run = execute_job(&state, &job).await?;
    Ok(Json(ApiResponse::from(run)))
}

// ---------------------------------------------------------------------------
// EXÉCUTION & WORKER SKIP LOCKED
// ---------------------------------------------------------------------------

async fn execute_job(state: &AppState, job: &CronJobRow) -> Result<CronRunDto, ApiError> {
    let run_id = Uuid::now_v7();
    let started_at = Utc::now();
    let start_instant = Instant::now();

    sqlx::query(
        r#"
        INSERT INTO cron_runs (id, job_id, project_id, status, attempt, started_at)
        VALUES ($1, $2, $3, 'running', 1, $4)
        "#,
    )
    .bind(run_id)
    .bind(job.id)
    .bind(job.project_id)
    .bind(started_at)
    .execute(&state.db)
    .await?;

    let max_attempts = (job.max_retries + 1).max(1);
    let mut final_status = "failed";
    let mut final_attempt = 1;
    let mut final_http_status: Option<i32> = None;
    let mut final_preview: Option<String> = None;
    let mut final_error: Option<String> = None;

    for attempt in 1..=max_attempts {
        final_attempt = attempt;
        let outcome = match job.target_type.as_str() {
            "http" => run_http_target(state, job).await,
            "function" => run_function_target(state, job).await,
            other => Err(format!("unsupported target_type: {other}")),
        };

        match outcome {
            Ok((code, preview)) => {
                final_http_status = Some(code);
                final_preview = Some(preview);
                if (200..300).contains(&code) {
                    final_status = "success";
                    final_error = None;
                    break;
                } else {
                    final_error = Some(format!("target returned HTTP {code}"));
                }
            }
            Err(err) => {
                final_error = Some(err);
            }
        }

        if attempt < max_attempts {
            let backoff_ms = 200u64.saturating_mul(1u64 << (attempt - 1).min(4));
            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        }
    }

    let duration_ms = start_instant.elapsed().as_millis().min(i32::MAX as u128) as i32;
    let finished_at = Utc::now();

    sqlx::query(
        r#"
        UPDATE cron_runs
        SET status = $1,
            attempt = $2,
            http_status = $3,
            duration_ms = $4,
            response_preview = $5,
            error_message = $6,
            finished_at = $7
        WHERE id = $8
        "#,
    )
    .bind(final_status)
    .bind(final_attempt)
    .bind(final_http_status)
    .bind(duration_ms)
    .bind(final_preview.as_deref())
    .bind(final_error.as_deref())
    .bind(finished_at)
    .bind(run_id)
    .execute(&state.db)
    .await?;

    sqlx::query(
        r#"
        UPDATE cron_jobs
        SET last_run_at = $1, last_status = $2, updated_at = now()
        WHERE id = $3
        "#,
    )
    .bind(finished_at)
    .bind(final_status)
    .bind(job.id)
    .execute(&state.db)
    .await?;

    Ok(CronRunDto {
        id: run_id,
        job_id: job.id,
        status: final_status.to_string(),
        attempt: final_attempt,
        http_status: final_http_status,
        duration_ms: Some(duration_ms),
        response_preview: final_preview,
        error_message: final_error,
        started_at,
        finished_at: Some(finished_at),
    })
}

async fn run_http_target(state: &AppState, job: &CronJobRow) -> Result<(i32, String), String> {
    let url = job
        .target_url
        .as_deref()
        .ok_or_else(|| "missing target_url".to_string())?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(job.timeout_ms as u64))
        .build()
        .map_err(|e| format!("http client: {e}"))?;

    let method = reqwest::Method::from_bytes(job.http_method.as_bytes())
        .map_err(|e| format!("invalid http method: {e}"))?;

    let mut req = client
        .request(method.clone(), url)
        .header("X-Corten-Cron-Job", &job.name)
        .header("X-Corten-Project-Id", job.project_id.to_string());

    if let Ok(headers) = open_headers(state, job.project_id, job.headers_sealed.as_deref()) {
        for (k, v) in headers {
            req = req.header(k, v);
        }
    }

    if method != reqwest::Method::GET && method != reqwest::Method::HEAD {
        req = req.json(&job.payload);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("request failed: {e}"))?;
    let status = resp.status().as_u16() as i32;
    let body = resp.text().await.unwrap_or_default();
    let preview: String = body.chars().take(2048).collect();
    Ok((status, preview))
}

async fn run_function_target(state: &AppState, job: &CronJobRow) -> Result<(i32, String), String> {
    #[cfg(feature = "self-hosted")]
    {
        let _ = (state, job);
        Err("edge functions are not compiled in self-hosted edition".into())
    }
    #[cfg(not(feature = "self-hosted"))]
    {
        let fn_name = job
            .target_function
            .as_deref()
            .ok_or_else(|| "missing target_function".to_string())?;
        let res = crate::functions::invoke_internal(
            state,
            job.project_id,
            fn_name,
            "POST",
            job.payload.clone(),
            HashMap::new(),
            None,
        )
        .await
        .map_err(|e| format!("function invoke failed: {e:?}"))?;
        let preview: String = serde_json::to_string(&res.body)
            .unwrap_or_default()
            .chars()
            .take(2048)
            .collect();
        Ok((res.status, preview))
    }
}

/// Démarre le worker interne Cron (Community + Cloud) : poll toutes les 5 s.
pub async fn spawn_worker(state: &AppState) -> anyhow::Result<()> {
    let state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        loop {
            interval.tick().await;
            if let Err(e) = poll_and_dispatch(&state).await {
                tracing::error!(error = ?e, "cron worker poll failed");
            }
        }
    });
    tracing::info!("cron scheduler worker started (5s tick, SKIP LOCKED)");
    Ok(())
}

async fn poll_and_dispatch(state: &AppState) -> anyhow::Result<()> {
    let mut tx = state.db.begin().await?;
    let now = Utc::now();

    let due_jobs = sqlx::query_as::<_, CronJobRow>(
        r#"
        SELECT id, project_id, name, schedule, target_type, target_url, target_function,
               http_method, headers_sealed, payload, timeout_ms, max_retries, enabled,
               next_run_at, last_run_at, last_status, created_at, updated_at
        FROM cron_jobs
        WHERE enabled = true AND next_run_at <= $1
        ORDER BY next_run_at ASC
        LIMIT 20
        FOR UPDATE SKIP LOCKED
        "#,
    )
    .bind(now)
    .fetch_all(&mut *tx)
    .await?;

    for job in &due_jobs {
        let next = parse_next_run(&job.schedule, now)
            .unwrap_or_else(|_| now + chrono::Duration::minutes(1));
        sqlx::query("UPDATE cron_jobs SET next_run_at = $1, updated_at = now() WHERE id = $2")
            .bind(next)
            .bind(job.id)
            .execute(&mut *tx)
            .await?;
    }

    tx.commit().await?;

    for job in due_jobs {
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = execute_job(&state, &job).await {
                tracing::warn!(job_id = %job.id, error = ?e, "cron job execution error");
            }
        });
    }

    Ok(())
}
