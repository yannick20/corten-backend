//! Module EDGE FUNCTIONS (Cloud / Enterprise uniquement).
//!
//! Exécution JavaScript sandboxée directement dans le binaire `corten-server`
//! via le moteur pur Rust `boa_engine` :
//!   - `Context` neuf et isolé à chaque invocation (aucun état partagé entre projets)
//!   - Limites CPU (itérations de boucle + profondeur de récursion) + timeout strict
//!   - Secrets par fonction chiffrés AES-256-GCM (HKDF-SHA256 par projet), jamais relus
//!   - Capture de `console.log` / `console.warn` / `console.error` dans `edge_function_logs`
//!
//! Contrat du code utilisateur :
//! ```js
//! function handler(req, ctx) {
//!   console.log("hello", ctx.projectId);
//!   return { status: 200, body: { ok: true, input: req.body } };
//! }
//! ```

use crate::crypto;
use crate::gateway::{RequireAuth, RequireConsole};
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::http::{Method, StatusCode};
use axum::{Extension, Json};
use boa_engine::{Context, Source};
use chrono::{DateTime, Utc};
use corten_core::functions::{
    DeployFunctionRequest, EdgeFunctionDto, EdgeFunctionLogDto, InvokeFunctionResponse,
    SetFunctionSecretsRequest,
};
use corten_core::{ApiError, ApiResponse};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use uuid::Uuid;

const MAX_CODE_BYTES: usize = 256 * 1024; // 256 KiB

#[derive(Debug, sqlx::FromRow)]
struct EdgeFunctionRow {
    id: Uuid,
    project_id: Uuid,
    name: String,
    code: String,
    version: i32,
    verify_jwt: bool,
    timeout_ms: i32,
    secrets_sealed: Option<String>,
    secret_keys: Vec<String>,
    enabled: bool,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl From<EdgeFunctionRow> for EdgeFunctionDto {
    fn from(r: EdgeFunctionRow) -> Self {
        Self {
            id: r.id,
            name: r.name,
            version: r.version,
            verify_jwt: r.verify_jwt,
            timeout_ms: r.timeout_ms,
            secret_keys: r.secret_keys,
            enabled: r.enabled,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(Debug, sqlx::FromRow)]
struct EdgeFunctionLogRow {
    id: Uuid,
    function_id: Uuid,
    status_code: i32,
    duration_ms: i32,
    logs: serde_json::Value,
    error_message: Option<String>,
    invoked_by: Option<Uuid>,
    created_at: DateTime<Utc>,
}

impl From<EdgeFunctionLogRow> for EdgeFunctionLogDto {
    fn from(r: EdgeFunctionLogRow) -> Self {
        let logs: Vec<String> = serde_json::from_value(r.logs).unwrap_or_default();
        Self {
            id: r.id,
            function_id: r.function_id,
            status_code: r.status_code,
            duration_ms: r.duration_ms,
            logs,
            error_message: r.error_message,
            invoked_by: r.invoked_by,
            created_at: r.created_at,
        }
    }
}

fn validate_slug(name: &str) -> Result<(), ApiError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        return Err(ApiError::BadRequest(
            "function name must be 1..64 lowercase alphanumeric characters, '-' or '_'".into(),
        ));
    }
    Ok(())
}

/// Vérifie au déploiement que le source JS compile et définit `handler`.
fn validate_js_source(code: &str) -> Result<(), ApiError> {
    if code.trim().is_empty() {
        return Err(ApiError::BadRequest("function code cannot be empty".into()));
    }
    if code.len() > MAX_CODE_BYTES {
        return Err(ApiError::BadRequest(format!(
            "function code exceeds maximum size of {} bytes",
            MAX_CODE_BYTES
        )));
    }
    let mut ctx = Context::default();
    ctx.runtime_limits_mut().set_loop_iteration_limit(10_000);
    ctx.runtime_limits_mut().set_recursion_limit(128);
    let check_script = format!(
        "{code}\nif (typeof handler !== 'function') {{ throw new Error('missing function handler(req, ctx)'); }}"
    );
    ctx.eval(Source::from_bytes(check_script.as_bytes()))
        .map_err(|e| ApiError::BadRequest(format!("js syntax/definition error: {e}")))?;
    Ok(())
}

/// Exécute la fonction JS dans une sandbox Boa neuve (thread bloquant + timeout).
async fn run_js_sandbox(
    code: String,
    req_json: serde_json::Value,
    ctx_json: serde_json::Value,
    timeout_ms: i32,
) -> Result<(i32, serde_json::Value, Vec<String>), String> {
    let req_serialized = serde_json::to_string(&req_json).map_err(|e| format!("req json: {e}"))?;
    let ctx_serialized = serde_json::to_string(&ctx_json).map_err(|e| format!("ctx json: {e}"))?;

    let handle = tokio::task::spawn_blocking(
        move || -> Result<(i32, serde_json::Value, Vec<String>), String> {
            let mut js_ctx = Context::default();
            js_ctx
                .runtime_limits_mut()
                .set_loop_iteration_limit(200_000);
            js_ctx.runtime_limits_mut().set_recursion_limit(256);

            let harness = format!(
                r#"
const __corten_logs__ = [];
const console = {{
  log: (...args) => __corten_logs__.push(args.map(a => typeof a === 'string' ? a : JSON.stringify(a)).join(' ')),
  warn: (...args) => __corten_logs__.push('[WARN] ' + args.map(a => typeof a === 'string' ? a : JSON.stringify(a)).join(' ')),
  error: (...args) => __corten_logs__.push('[ERROR] ' + args.map(a => typeof a === 'string' ? a : JSON.stringify(a)).join(' ')),
}};
{code}
const __req__ = {req_serialized};
const __ctx__ = {ctx_serialized};
const __res__ = handler(__req__, __ctx__);
let __status__ = 200;
let __body__ = __res__;
if (__res__ && typeof __res__ === 'object' && !Array.isArray(__res__) && ('body' in __res__ || 'status' in __res__)) {{
  if (typeof __res__.status === 'number') __status__ = Math.trunc(__res__.status);
  __body__ = ('body' in __res__) ? __res__.body : null;
}}
JSON.stringify({{ status: __status__, body: __body__ === undefined ? null : __body__, logs: __corten_logs__ }});
"#
            );

            let val = js_ctx
                .eval(Source::from_bytes(harness.as_bytes()))
                .map_err(|e| format!("js runtime error: {e}"))?;

            let raw_json = val
                .to_string(&mut js_ctx)
                .map_err(|e| format!("result stringify error: {e}"))?
                .to_std_string_escaped();

            let parsed: serde_json::Value =
                serde_json::from_str(&raw_json).map_err(|e| format!("result json parse: {e}"))?;

            let status = parsed
                .get("status")
                .and_then(|v| v.as_i64())
                .unwrap_or(200)
                .clamp(100, 599) as i32;
            let body = parsed
                .get("body")
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            let logs: Vec<String> = parsed
                .get("logs")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();

            Ok((status, body, logs))
        },
    );

    match tokio::time::timeout(Duration::from_millis(timeout_ms as u64), handle).await {
        Ok(Ok(res)) => res,
        Ok(Err(join_err)) => Err(format!("sandbox panicked: {join_err}")),
        Err(_) => Err(format!("function timed out after {}ms", timeout_ms)),
    }
}

fn open_secrets(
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
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("secrets decode: {e}")))
}

// ---------------------------------------------------------------------------
// CONSOLE ENDPOINTS (Bearer <console_jwt> + ?project={uuid})
// ---------------------------------------------------------------------------

/// GET /console/functions?project={id} — liste les Edge Functions du projet.
pub async fn list_functions(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<ApiResponse<Vec<EdgeFunctionDto>>>, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    let rows = sqlx::query_as::<_, EdgeFunctionRow>(
        r#"
        SELECT id, project_id, name, code, version, verify_jwt, timeout_ms,
               secrets_sealed, secret_keys, enabled, created_at, updated_at
        FROM edge_functions
        WHERE project_id = $1
        ORDER BY name ASC
        "#,
    )
    .bind(project_id)
    .fetch_all(&state.db)
    .await?;

    let dtos: Vec<EdgeFunctionDto> = rows.into_iter().map(Into::into).collect();
    Ok(Json(ApiResponse::from(dtos)))
}

/// PUT /console/functions/{name}?project={id} — déploie (crée ou met à jour) une fonction.
pub async fn deploy_function(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(name): Path<String>,
    Query(params): Query<HashMap<String, String>>,
    Json(body): Json<DeployFunctionRequest>,
) -> Result<Json<ApiResponse<EdgeFunctionDto>>, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    validate_slug(&name)?;
    if !(100..=15_000).contains(&body.timeout_ms) {
        return Err(ApiError::BadRequest(
            "timeout_ms must be between 100 and 15000".into(),
        ));
    }
    validate_js_source(&body.code)?;

    let row = sqlx::query_as::<_, EdgeFunctionRow>(
        r#"
        INSERT INTO edge_functions (id, project_id, name, code, version, verify_jwt, timeout_ms, enabled)
        VALUES ($1, $2, $3, $4, 1, $5, $6, $7)
        ON CONFLICT (project_id, name) DO UPDATE SET
            code = EXCLUDED.code,
            version = edge_functions.version + 1,
            verify_jwt = EXCLUDED.verify_jwt,
            timeout_ms = EXCLUDED.timeout_ms,
            enabled = EXCLUDED.enabled,
            updated_at = now()
        RETURNING id, project_id, name, code, version, verify_jwt, timeout_ms,
                  secrets_sealed, secret_keys, enabled, created_at, updated_at
        "#,
    )
    .bind(Uuid::now_v7())
    .bind(project_id)
    .bind(&name)
    .bind(&body.code)
    .bind(body.verify_jwt)
    .bind(body.timeout_ms)
    .bind(body.enabled)
    .fetch_one(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(EdgeFunctionDto::from(row))))
}

/// DELETE /console/functions/{name}?project={id} — supprime une Edge Function.
pub async fn delete_function(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(name): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<StatusCode, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    let res = sqlx::query("DELETE FROM edge_functions WHERE project_id = $1 AND name = $2")
        .bind(project_id)
        .bind(&name)
        .execute(&state.db)
        .await?;

    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound("edge function not found".into()));
    }

    Ok(StatusCode::NO_CONTENT)
}

/// PUT /console/functions/{name}/secrets?project={id} — scelle les secrets AES-256-GCM.
pub async fn set_secrets(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(name): Path<String>,
    Query(params): Query<HashMap<String, String>>,
    Json(body): Json<SetFunctionSecretsRequest>,
) -> Result<StatusCode, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    let mut keys: Vec<String> = body.secrets.keys().cloned().collect();
    keys.sort();

    let sealed = if body.secrets.is_empty() {
        None
    } else {
        let key = crypto::project_key(&state.config.encryption_master_key, project_id);
        let val = serde_json::to_value(&body.secrets)
            .map_err(|e| ApiError::Internal(anyhow::anyhow!("secrets json: {e}")))?;
        Some(crypto::seal(&key, &val)?)
    };

    let res = sqlx::query(
        r#"
        UPDATE edge_functions
        SET secrets_sealed = $1, secret_keys = $2, updated_at = now()
        WHERE project_id = $3 AND name = $4
        "#,
    )
    .bind(sealed)
    .bind(&keys)
    .bind(project_id)
    .bind(&name)
    .execute(&state.db)
    .await?;

    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound("edge function not found".into()));
    }

    Ok(StatusCode::NO_CONTENT)
}

/// GET /console/functions/{name}/logs?project={id}&limit=50 — historique d'invocation.
pub async fn list_logs(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(name): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Json<ApiResponse<Vec<EdgeFunctionLogDto>>>, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;
    let limit = params
        .get("limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(50)
        .clamp(1, 200);

    let fn_id: Option<(Uuid,)> =
        sqlx::query_as("SELECT id FROM edge_functions WHERE project_id = $1 AND name = $2")
            .bind(project_id)
            .bind(&name)
            .fetch_optional(&state.db)
            .await?;

    let Some((function_id,)) = fn_id else {
        return Err(ApiError::NotFound("edge function not found".into()));
    };

    let rows = sqlx::query_as::<_, EdgeFunctionLogRow>(
        r#"
        SELECT id, function_id, status_code, duration_ms, logs, error_message, invoked_by, created_at
        FROM edge_function_logs
        WHERE function_id = $1 AND project_id = $2
        ORDER BY created_at DESC
        LIMIT $3
        "#,
    )
    .bind(function_id)
    .bind(project_id)
    .bind(limit)
    .fetch_all(&state.db)
    .await?;

    let dtos: Vec<EdgeFunctionLogDto> = rows.into_iter().map(Into::into).collect();
    Ok(Json(ApiResponse::from(dtos)))
}

// ---------------------------------------------------------------------------
// DATA PLANE INVOCATION (POST / GET /v1/functions/{name})
// ---------------------------------------------------------------------------

/// POST / GET /v1/functions/{name} — invoque l'Edge Function du projet.
pub async fn invoke_http(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    method: Method,
    Path(name): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    body: Option<Json<serde_json::Value>>,
) -> Result<Json<ApiResponse<InvokeFunctionResponse>>, ApiError> {
    let ctx = ctx.0;

    // Charge la fonction et vérifie verify_jwt
    let func = sqlx::query_as::<_, EdgeFunctionRow>(
        r#"
        SELECT id, project_id, name, code, version, verify_jwt, timeout_ms,
               secrets_sealed, secret_keys, enabled, created_at, updated_at
        FROM edge_functions
        WHERE project_id = $1 AND name = $2
        "#,
    )
    .bind(ctx.project_id)
    .bind(&name)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("edge function not found".into()))?;

    if !func.enabled {
        return Err(ApiError::NotFound("edge function is disabled".into()));
    }
    if func.verify_jwt && ctx.user_id.is_none() {
        return Err(ApiError::Unauthorized);
    }

    let payload = body.map(|b| b.0).unwrap_or(serde_json::Value::Null);
    let res = execute_loaded_function(&state, &func, method.as_str(), payload, query, ctx.user_id)
        .await?;
    Ok(Json(ApiResponse::from(res)))
}

/// Invocation interne (utilisée par le module Cron Jobs).
pub async fn invoke_internal(
    state: &AppState,
    project_id: Uuid,
    name: &str,
    method: &str,
    payload: serde_json::Value,
    query: HashMap<String, String>,
    user_id: Option<Uuid>,
) -> Result<InvokeFunctionResponse, ApiError> {
    let func = sqlx::query_as::<_, EdgeFunctionRow>(
        r#"
        SELECT id, project_id, name, code, version, verify_jwt, timeout_ms,
               secrets_sealed, secret_keys, enabled, created_at, updated_at
        FROM edge_functions
        WHERE project_id = $1 AND name = $2 AND enabled = true
        "#,
    )
    .bind(project_id)
    .bind(name)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::NotFound("edge function not found".into()))?;

    execute_loaded_function(state, &func, method, payload, query, user_id).await
}

async fn execute_loaded_function(
    state: &AppState,
    func: &EdgeFunctionRow,
    method: &str,
    payload: serde_json::Value,
    query: HashMap<String, String>,
    user_id: Option<Uuid>,
) -> Result<InvokeFunctionResponse, ApiError> {
    let secrets = open_secrets(state, func.project_id, func.secrets_sealed.as_deref())?;

    let req_json = serde_json::json!({
        "method": method,
        "path": format!("/v1/functions/{}", func.name),
        "query": query,
        "body": payload,
    });
    let ctx_json = serde_json::json!({
        "projectId": func.project_id.to_string(),
        "userId": user_id.map(|u| u.to_string()),
        "version": func.version,
        "env": secrets,
    });

    let start = Instant::now();
    let outcome = run_js_sandbox(func.code.clone(), req_json, ctx_json, func.timeout_ms).await;
    let duration_ms = start.elapsed().as_millis().min(i32::MAX as u128) as i32;

    match outcome {
        Ok((status, body, logs)) => {
            let logs_json = serde_json::to_value(&logs).unwrap_or(serde_json::json!([]));
            let _ = sqlx::query(
                r#"
                INSERT INTO edge_function_logs
                    (id, function_id, project_id, status_code, duration_ms, logs, invoked_by)
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                "#,
            )
            .bind(Uuid::now_v7())
            .bind(func.id)
            .bind(func.project_id)
            .bind(status)
            .bind(duration_ms)
            .bind(logs_json)
            .bind(user_id)
            .execute(&state.db)
            .await;

            Ok(InvokeFunctionResponse {
                status,
                body,
                duration_ms,
                logs,
            })
        }
        Err(err_msg) => {
            let _ = sqlx::query(
                r#"
                INSERT INTO edge_function_logs
                    (id, function_id, project_id, status_code, duration_ms, logs, error_message, invoked_by)
                VALUES ($1, $2, $3, 500, $4, '[]'::jsonb, $5, $6)
                "#,
            )
            .bind(Uuid::now_v7())
            .bind(func.id)
            .bind(func.project_id)
            .bind(duration_ms)
            .bind(&err_msg)
            .bind(user_id)
            .execute(&state.db)
            .await;

            Err(ApiError::Internal(anyhow::anyhow!(err_msg)))
        }
    }
}
