//! Webhooks sortants : POST signés (HMAC-SHA256) vers l'infrastructure du
//! développeur à chaque événement data.
//!
//! - Endpoints configurés en console (URL + événements `collection:event`,
//!   `collection:*` ou `*` ; secret AES-256-GCM, clé projet — affiché UNE fois).
//! - Chaque écriture data dépose une **livraison** dans `webhook_deliveries`
//!   (shardée, comme documents) ; le dispatcher interne la consomme
//!   (SKIP LOCKED — même mécanique que le push V1) sans jamais bloquer
//!   l'écriture à l'origine.
//! - Signature type Stripe : `X-Corten-Signature: t=<unix>,v1=HMAC(secret, "<t>.<body>")`
//!   — protection anti-replay (fenêtre conseillée côté récepteur : 5 min).
//! - Retry : 5 tentatives, backoff exponentiel (30 s × 2^n, max 15 min),
//!   puis `failed` (dead-letter consultable en console). Purge > 7 jours.
//! - SSRF : URL https (http accepté uniquement vers loopback pour le dev),
//!   hôtes privés/interne interdits.

use crate::crypto::project_key;
use crate::gateway::RequireConsole;
use crate::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::{ApiError, ApiResponse};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use sqlx::postgres::PgPoolOptions;
use std::time::Duration;
use uuid::Uuid;

const MAX_ATTEMPTS: i32 = 5;
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_secs(2);
const BATCH_SIZE: i64 = 10;
/// Rétention des livraisons terminées (delivered/failed).
const RETENTION_DAYS: i32 = 7;

// ---------------------------------------------------------------------------
// SSRF guard + signature
// ---------------------------------------------------------------------------

/// URL publique https uniquement. Hôtes privés/interne TOUJOURS interdits
/// (SSRF : metadata cloud 169.254.169.254, réseau interne, etc.). Seule
/// exception : http vers loopback (127.0.0.1/localhost/::1) pour le dev.
pub(crate) fn validate_url(raw: &str) -> Result<url::Url, ApiError> {
    let u = url::Url::parse(raw).map_err(|_| ApiError::BadRequest("invalid url".into()))?;
    if u.username() != "" || u.password().is_some() {
        return Err(ApiError::BadRequest("userinfo not allowed in url".into()));
    }
    let host = u.host_str().unwrap_or_default().to_lowercase();
    let loopback = host == "localhost" || host == "::1" || host.starts_with("127.");
    let private = !loopback
        && (host.starts_with("10.")
            || host.starts_with("192.168.")
            || host.starts_with("169.254.")
            || host.starts_with("172.16.")
            || host.starts_with("172.17.")
            || host.starts_with("172.18.")
            || host.starts_with("172.19.")
            || host.starts_with("172.2")
            || host.starts_with("172.30.")
            || host.starts_with("172.31.")
            || host.ends_with(".internal")
            || host.ends_with(".local")
            || host.starts_with("[fc")
            || host.starts_with("[fd"));
    if private {
        return Err(ApiError::BadRequest(
            "private/internal hosts are not allowed".into(),
        ));
    }
    match u.scheme() {
        "https" => Ok(u),
        "http" if loopback => Ok(u),
        _ => Err(ApiError::BadRequest("url must be https (public)".into())),
    }
}

fn sign(secret: &[u8], timestamp: i64, body: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("hmac accepts any key");
    mac.update(format!("{timestamp}.{body}").as_bytes());
    let sig = mac.finalize().into_bytes();
    format!("t={timestamp},v1={}", hex(&sig))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------------------
// Déclenchement : appelé après chaque écriture data (best-effort)
// ---------------------------------------------------------------------------

/// Dépose une livraison par endpoint correspondant. Jamais bloquant : une
/// panne webhook ne fait JAMAIS échouer l'écriture à l'origine.
pub async fn fire_for_doc(
    db: &sqlx::PgPool,
    project_id: Uuid,
    collection: &str,
    op: &str, // created | updated | deleted
    doc: &serde_json::Value,
) {
    let event = format!("{collection}:{op}");
    let wildcard = format!("{collection}:*");
    let endpoints = sqlx::query!(
        r#"
        SELECT id, url, secret_enc, events
        FROM webhook_endpoints
        WHERE project_id = $1 AND active = true
        "#,
        project_id,
    )
    .fetch_all(db)
    .await;
    let Ok(endpoints) = endpoints else {
        tracing::error!(project = %project_id, "webhook endpoints query failed");
        return;
    };

    let master = std::env::var("CORTEN_ENCRYPTION_MASTER_KEY")
        .unwrap_or_else(|_| "dev-insecure-master-key".into());
    let pk = project_key(&master, project_id);

    for ep in endpoints {
        let events: Vec<String> = ep
            .events
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        if !(events
            .iter()
            .any(|e| e == "*" || e == &event || e == &wildcard))
        {
            continue;
        }
        let Some(secret) = crate::crypto::open_bytes(&pk, &ep.secret_enc).ok() else {
            tracing::error!(endpoint = %ep.id, "webhook secret decrypt failed");
            continue;
        };
        let payload = serde_json::json!({
            "event": event,
            "project_id": project_id,
            "data": doc,
        });
        let delivery_id = Uuid::now_v7();
        let r = sqlx::query!(
            r#"
            INSERT INTO webhook_deliveries (id, project_id, endpoint_id, event, payload)
            VALUES ($1, $2, $3, $4, $5)
            "#,
            delivery_id,
            project_id,
            ep.id,
            event,
            payload,
        )
        .execute(db)
        .await;
        if let Err(e) = r {
            tracing::error!(endpoint = %ep.id, error = %e, "webhook delivery insert failed");
        } else {
            tracing::debug!(delivery = %delivery_id, endpoint = %ep.id, %event, "webhook queued");
        }
        let _ = secret; // la signature est calculée au moment de la livraison
    }
}

// ---------------------------------------------------------------------------
// Dispatcher interne (V1 mono-instance — extraction Redis : comme le push)
// ---------------------------------------------------------------------------

/// Démarré au boot : consomme les livraisons pending.
pub async fn spawn_worker(_state: &AppState) -> anyhow::Result<()> {
    tokio::spawn(async move {
        // Purge horaire sans bloquer le poll : horloge murale, pas un interval.
        let mut last_purge = tokio::time::Instant::now();
        loop {
            tokio::time::sleep(POLL_INTERVAL).await;
            if let Err(e) = process_batch().await {
                tracing::error!(error = %e, "webhook dispatch batch failed");
            }
            if last_purge.elapsed() >= Duration::from_secs(3600) {
                last_purge = tokio::time::Instant::now();
                if let Err(e) = purge_old().await {
                    tracing::error!(error = %e, "webhook purge failed");
                }
            }
        }
    });
    tracing::info!("webhook dispatcher started");
    Ok(())
}

async fn db_pool() -> anyhow::Result<sqlx::PgPool> {
    Ok(PgPoolOptions::new()
        .max_connections(4)
        .acquire_timeout(Duration::from_secs(5))
        .connect(
            &std::env::var("CORTEN_DATABASE_URL")
                .unwrap_or_else(|_| "postgres://corten:corten@localhost:5432/corten".into()),
        )
        .await?)
}

async fn purge_old() -> anyhow::Result<()> {
    let db = db_pool().await?;
    sqlx::query!(
        r#"
        DELETE FROM webhook_deliveries
        WHERE status IN ('delivered', 'failed')
              AND created_at < now() - make_interval(days => $1)
        "#,
        RETENTION_DAYS,
    )
    .execute(&db)
    .await?;
    Ok(())
}

/// SKIP LOCKED : plusieurs instances peuvent tourner sans collision.
async fn process_batch() -> anyhow::Result<()> {
    let db = db_pool().await?;
    let jobs = sqlx::query!(
        r#"
        SELECT d.id, d.project_id, d.event, d.payload, d.attempts, e.url, e.secret_enc, e.active
        FROM webhook_deliveries d
        JOIN webhook_endpoints e ON e.id = d.endpoint_id
        WHERE d.status = 'pending' AND d.next_attempt_at <= now()
        ORDER BY d.next_attempt_at
        LIMIT $1
        FOR UPDATE OF d SKIP LOCKED
        "#,
        BATCH_SIZE,
    )
    .fetch_all(&db)
    .await?;

    let client = reqwest::Client::builder()
        .timeout(DELIVERY_TIMEOUT)
        .build()?;

    for job in jobs {
        if !job.active {
            // Endpoint désactivé : livraison annulée (pas un échec).
            sqlx::query!(
                "UPDATE webhook_deliveries SET status = 'failed', last_error = 'endpoint disabled' WHERE id = $1",
                job.id
            )
            .execute(&db)
            .await?;
            continue;
        }

        let body = serde_json::to_string(&job.payload)?;
        let master = std::env::var("CORTEN_ENCRYPTION_MASTER_KEY")
            .unwrap_or_else(|_| "dev-insecure-master-key".into());
        let pk = project_key(&master, job.project_id);
        let secret = crate::crypto::open_bytes(&pk, &job.secret_enc)?;

        let ts = chrono::Utc::now().timestamp();
        let signature = sign(&secret, ts, &body);
        let result = client
            .post(&job.url)
            .header("content-type", "application/json")
            .header("x-corten-event", &job.event)
            .header("x-corten-delivery", job.id.to_string())
            .header("x-corten-signature", signature)
            .body(body)
            .send()
            .await;

        match result {
            Ok(resp) if resp.status().is_success() => {
                sqlx::query!(
                    r#"
                    UPDATE webhook_deliveries SET status = 'delivered', attempts = attempts + 1,
                           last_status_code = $2, delivered_at = now() WHERE id = $1
                    "#,
                    job.id,
                    resp.status().as_u16() as i32,
                )
                .execute(&db)
                .await?;
                tracing::info!(delivery = %job.id, event = %job.event, "webhook delivered");
            }
            Ok(resp) => {
                mark_retry(
                    &db,
                    job.id,
                    job.attempts,
                    Some(resp.status().as_u16() as i32),
                    None,
                )
                .await;
            }
            Err(e) => {
                mark_retry(&db, job.id, job.attempts, None, Some(e.to_string())).await;
            }
        }
    }
    Ok(())
}

/// Retry avec backoff exponentiel ; au-delà de MAX_ATTEMPTS → `failed`.
async fn mark_retry(
    db: &sqlx::PgPool,
    id: Uuid,
    attempts: i32,
    status_code: Option<i32>,
    error: Option<String>,
) {
    let new_attempts = attempts + 1;
    if new_attempts >= MAX_ATTEMPTS {
        let _ = sqlx::query!(
            r#"
            UPDATE webhook_deliveries SET status = 'failed', attempts = $2,
                   last_status_code = $3, last_error = $4 WHERE id = $1
            "#,
            id,
            new_attempts,
            status_code,
            error,
        )
        .execute(db)
        .await;
        tracing::warn!(delivery = %id, "webhook dead-lettered");
        return;
    }
    // Backoff : 30 s × 2^(n-1), plafonné à 15 min.
    let secs: f64 = ((30f64) * (2u32.pow((new_attempts - 1).clamp(0, 5) as u32)) as f64).min(900.0);
    let _ = sqlx::query!(
        r#"
        UPDATE webhook_deliveries SET attempts = $2,
               next_attempt_at = now() + make_interval(secs => $3),
               last_status_code = $4, last_error = $5 WHERE id = $1
        "#,
        id,
        new_attempts,
        secs,
        status_code,
        error,
    )
    .execute(db)
    .await;
    tracing::warn!(delivery = %id, attempts = new_attempts, retry_in = secs, "webhook retry scheduled");
}

// ---------------------------------------------------------------------------
// Console CRUD
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Serialize)]
pub struct WebhookEndpointDto {
    pub id: Uuid,
    pub url: String,
    pub events: serde_json::Value,
    pub active: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, serde::Serialize)]
pub struct WebhookCreatedDto {
    pub id: Uuid,
    /// Secret HMAC — affiché UNE fois (stocké chiffré).
    pub secret: String,
}

async fn owned(state: &AppState, ctx: &RequireConsole, project: &str) -> Result<Uuid, ApiError> {
    let mut params = std::collections::HashMap::new();
    params.insert("project".to_string(), project.to_string());
    crate::console::security_rules::owned_project(state, ctx, &params).await
}

/// GET /console/webhooks?project={id}
pub async fn list_endpoints(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<Vec<WebhookEndpointDto>>>, ApiError> {
    let project = owned(
        &state,
        &ctx,
        params.get("project").map(String::as_str).unwrap_or(""),
    )
    .await?;
    let db = state.project_db(project);
    let rows = sqlx::query_as!(
        WebhookEndpointDto,
        r#"
        SELECT id, url, events, active, created_at
        FROM webhook_endpoints WHERE project_id = $1
        ORDER BY created_at DESC
        "#,
        project,
    )
    .fetch_all(db)
    .await?;
    Ok(Json(ApiResponse::from(rows)))
}

#[derive(Debug, serde::Deserialize)]
pub struct CreateWebhook {
    pub url: String,
    /// ["notes:created", "orders:*"] ou ["*"]
    pub events: Vec<String>,
}

/// POST /console/webhooks?project={id} — retourne le secret UNE fois.
pub async fn create_endpoint(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
    Json(body): Json<CreateWebhook>,
) -> Result<(StatusCode, Json<ApiResponse<WebhookCreatedDto>>), ApiError> {
    let project = owned(
        &state,
        &ctx,
        params.get("project").map(String::as_str).unwrap_or(""),
    )
    .await?;
    validate_url(&body.url)?;
    if body.events.is_empty() {
        return Err(ApiError::BadRequest("events required".into()));
    }
    let db = state.project_db(project);
    let secret_raw: [u8; 32] = rand::random();
    let secret_hex = hex(&secret_raw);
    let key = project_key(&state.config.encryption_master_key, project);
    let secret_enc = crate::crypto::seal_bytes(&key, &secret_raw)?;

    let id = Uuid::now_v7();
    sqlx::query!(
        r#"
        INSERT INTO webhook_endpoints (id, project_id, url, events, secret_enc)
        VALUES ($1, $2, $3, $4, $5)
        "#,
        id,
        project,
        body.url,
        serde_json::to_value(&body.events)
            .map_err(|e| ApiError::Internal(anyhow::anyhow!("{e}")))?,
        secret_enc,
    )
    .execute(db)
    .await?;

    crate::console::audit::record(
        &state.db,
        Some(ctx.0.developer_id()),
        Some(project),
        crate::console::audit::actions::WEBHOOK_ENDPOINT_CREATED,
        &format!("webhook:{id}"),
        "",
        true,
        serde_json::json!({ "url": body.url, "events": body.events }),
    )
    .await;
    tracing::info!(project = %project, endpoint = %id, "webhook endpoint created");
    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::from(WebhookCreatedDto {
            id,
            secret: secret_hex,
        })),
    ))
}

/// DELETE /console/webhooks/{id}?project={id}
pub async fn delete_endpoint(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<StatusCode, ApiError> {
    let project = owned(
        &state,
        &ctx,
        params.get("project").map(String::as_str).unwrap_or(""),
    )
    .await?;
    let db = state.project_db(project);
    let r = sqlx::query!(
        "DELETE FROM webhook_endpoints WHERE id = $1 AND project_id = $2",
        id,
        project,
    )
    .execute(db)
    .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::NotFound("webhook endpoint".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, serde::Serialize)]
pub struct DeliveryDto {
    pub id: Uuid,
    pub event: String,
    pub status: String,
    pub attempts: i32,
    pub last_status_code: Option<i32>,
    pub last_error: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub delivered_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// GET /console/webhooks/{id}/deliveries?project={id} — 30 dernières livraisons.
pub async fn list_deliveries(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<Vec<DeliveryDto>>>, ApiError> {
    let project = owned(
        &state,
        &ctx,
        params.get("project").map(String::as_str).unwrap_or(""),
    )
    .await?;
    let db = state.project_db(project);
    let rows = sqlx::query_as!(
        DeliveryDto,
        r#"
        SELECT id, event, status, attempts, last_status_code, last_error, created_at, delivered_at
        FROM webhook_deliveries
        WHERE endpoint_id = $1 AND project_id = $2
        ORDER BY created_at DESC
        LIMIT 30
        "#,
        id,
        project,
    )
    .fetch_all(db)
    .await?;
    Ok(Json(ApiResponse::from(rows)))
}

/// POST /console/webhooks/{id}/rotate?project={id} — nouveau secret (renvoyé une fois).
pub async fn rotate_secret(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<WebhookCreatedDto>>, ApiError> {
    let project = owned(
        &state,
        &ctx,
        params.get("project").map(String::as_str).unwrap_or(""),
    )
    .await?;
    let db = state.project_db(project);
    let secret_raw: [u8; 32] = rand::random();
    let secret_hex = hex(&secret_raw);
    let key = project_key(&state.config.encryption_master_key, project);
    let secret_enc = crate::crypto::seal_bytes(&key, &secret_raw)?;
    let r = sqlx::query!(
        "UPDATE webhook_endpoints SET secret_enc = $2 WHERE id = $1 AND project_id = $3",
        id,
        secret_enc,
        project,
    )
    .execute(db)
    .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::NotFound("webhook endpoint".into()));
    }
    crate::console::audit::record(
        &state.db,
        Some(ctx.0.developer_id()),
        Some(project),
        crate::console::audit::actions::WEBHOOK_SECRET_ROTATED,
        &format!("webhook:{id}"),
        "",
        true,
        serde_json::json!({ "action": "secret_rotated" }),
    )
    .await;
    Ok(Json(ApiResponse::from(WebhookCreatedDto {
        id,
        secret: secret_hex,
    })))
}
