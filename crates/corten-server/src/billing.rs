//! Facturation console (V2) : abonnements payés via **Mobile Money**
//! (SoftPay — push USSD sur le téléphone du développeur, devise XOF).
//!
//! Flux :
//! 1. `POST /console/billing/subscribe` — le développeur choisit un plan,
//!    un réseau (mtn_bj…), un pays et son numéro → Corten appelle SoftPay
//!    (push de paiement) et enregistre la commande `pending`.
//! 2. Le développeur valide sur son téléphone.
//! 3. Le webhook fournisseur (`POST /console/billing/webhook`, secret
//!    partagé `CORTEN_SASPAY_WEBHOOK_SECRET`) confirme → paiement
//!    `succeeded` + activation de l'abonnement du projet (plan, période).
//!
//! Config : CORTEN_SASPAY_API_URL (défaut sandbox), CORTEN_SASPAY_API_TOKEN,
//! CORTEN_SASPAY_WEBHOOK_SECRET. Absent en édition self-hosted (le
//! développeur gère sa monétisation lui-même — module cloud).

use crate::gateway::RequireConsole;
use crate::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::{ApiError, ApiResponse};
use serde::Serialize;
use uuid::Uuid;

/// Montant XOF d'un plan : `price_monthly_cents` est en cents USD
/// (référence), converti au taux affiché sur le site (1 USD = 600 XAF).
fn amount_xof(price_monthly_cents: i32) -> f64 {
    (price_monthly_cents as f64 / 100.0) * 600.0
}

fn api_base() -> String {
    std::env::var("CORTEN_SASPAY_API_URL")
        .unwrap_or_else(|_| "https://sandbox-api.saspay.me".into())
}

fn api_token() -> Result<String, ApiError> {
    std::env::var("CORTEN_SASPAY_API_TOKEN").map_err(|_| {
        ApiError::Internal(anyhow::anyhow!(
            "CORTEN_SASPAY_API_TOKEN absent — facturation désactivée"
        ))
    })
}

#[derive(Debug, Serialize)]
pub struct PaymentDto {
    pub id: Uuid,
    pub plan_code: String,
    pub project_id: Option<Uuid>,
    pub amount: f64,
    pub currency: String,
    pub country: String,
    pub network: String,
    pub phone: String,
    pub status: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub paid_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, serde::Deserialize)]
pub struct SubscribeRequest {
    pub plan_code: String,
    /// Projet sur lequel activer le plan une fois payé.
    pub project_id: Uuid,
    /// Code pays du réseau (ex. "BJ", "CI", "TG").
    pub country: String,
    /// Réseau Mobile Money (ex. "mtn_bj", "moov_bj", "orange_ci").
    pub network: String,
    pub phone: String,
    pub first_name: String,
    pub last_name: String,
}

#[derive(Debug, serde::Serialize)]
pub struct SubscribeResult {
    pub payment_id: Uuid,
    pub provider_payment_id: Option<String>,
    pub status: String,
    pub checkout_url: Option<String>,
    pub amount: f64,
    pub currency: String,
}

/// POST /console/billing/subscribe — initie le paiement Mobile Money.
pub async fn subscribe(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Json(body): Json<SubscribeRequest>,
) -> Result<(StatusCode, Json<ApiResponse<SubscribeResult>>), ApiError> {
    let developer_id = ctx.0.developer_id();

    // Prix du plan depuis la base (source de vérité, éditable en admin).
    let price = sqlx::query!(
        "SELECT price_monthly_cents FROM plans WHERE code = $1",
        body.plan_code,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::BadRequest("unknown plan".into()))?
    .price_monthly_cents;
    if price <= 0 {
        return Err(ApiError::BadRequest(
            "plan is free — no payment needed".into(),
        ));
    }
    let amount = amount_xof(price);

    // Le projet doit appartenir au développeur.
    let owns = sqlx::query_scalar!(
        "SELECT EXISTS(SELECT 1 FROM projects WHERE id = $1 AND developer_id = $2) AS \"owns!\"",
        body.project_id,
        developer_id,
    )
    .fetch_one(&state.db)
    .await?;
    if !owns {
        return Err(ApiError::NotFound("project".into()));
    }

    // Email du développeur (client SoftPay).
    let email = sqlx::query_scalar!("SELECT email FROM developers WHERE id = $1", developer_id)
        .fetch_one(&state.db)
        .await?;

    let payment_id = Uuid::now_v7();
    let description = format!("Abonnement Corten {} (mensuel)", body.plan_code);

    // Appel SoftPay (push Mobile Money).
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("http client: {e}")))?;
    let payload = serde_json::json!({
        "amount": format!("{:.2}", amount),
        "currency": "XOF",
        "country": body.country,
        "description": description,
        "customer": {
            "email": email,
            "first_name": body.first_name,
            "last_name": body.last_name,
            "phone": body.phone,
        },
        "network": body.network,
    });
    let resp = client
        .post(format!("{}/api/v1/payments/softpay/", api_base()))
        .bearer_auth(api_token()?)
        .json(&payload)
        .send()
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("saspay: {e}")))?;

    let status_code = resp.status();
    let body_json: serde_json::Value = resp.json().await.unwrap_or(serde_json::json!({}));

    if !status_code.is_success() {
        // 403 scope / 422 réseau inconnu / 5xx : on log + renvoie l'erreur
        // provider au développeur (message clair, pas de commande en base).
        let msg = body_json
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("provider error");
        let code = body_json
            .get("code")
            .and_then(|v| v.as_str())
            .unwrap_or("provider_error");
        tracing::warn!(status = %status_code, code, "saspay subscribe refused");
        return Err(ApiError::BadRequest(format!("{code}: {msg}")));
    }

    let provider_payment_id = body_json
        .get("id")
        .and_then(|v| v.as_str())
        .map(String::from);
    let provider_status = body_json
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("PENDING")
        .to_string();
    let checkout_url = body_json
        .get("checkout_url")
        .and_then(|v| v.as_str())
        .filter(|u| !u.is_empty())
        .map(String::from);

    sqlx::query!(
        r#"
        INSERT INTO billing_payments
            (id, developer_id, project_id, plan_code, amount, country, network,
             phone, description, provider_payment_id)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        "#,
        payment_id,
        developer_id,
        Some(body.project_id),
        body.plan_code,
        amount,
        body.country,
        body.network,
        body.phone,
        description,
        provider_payment_id,
    )
    .execute(&state.db)
    .await?;

    crate::console::audit::record(
        &state.db,
        Some(developer_id),
        Some(body.project_id),
        crate::console::audit::actions::PLAN_UPDATED,
        &format!("billing:{payment_id}"),
        "",
        true,
        serde_json::json!({ "action": "subscribe", "plan": body.plan_code, "amount": amount }),
    )
    .await;

    tracing::info!(dev = %developer_id, plan = %body.plan_code, amount, "mobile money payment initiated");

    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::from(SubscribeResult {
            payment_id,
            provider_payment_id,
            status: provider_status,
            checkout_url,
            amount,
            currency: "XOF".into(),
        })),
    ))
}

/// GET /console/billing/payments — historique des paiements du développeur.
pub async fn list_payments(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
) -> Result<Json<ApiResponse<Vec<PaymentDto>>>, ApiError> {
    let developer_id = ctx.0.developer_id();
    let rows = sqlx::query!(
        r#"
        SELECT id, plan_code, project_id, amount, currency, country, network,
               phone, status, created_at, paid_at
        FROM billing_payments
        WHERE developer_id = $1
        ORDER BY created_at DESC
        LIMIT 50
        "#,
        developer_id,
    )
    .fetch_all(&state.db)
    .await?;
    let items: Vec<PaymentDto> = rows
        .into_iter()
        .map(|r| PaymentDto {
            id: r.id,
            plan_code: r.plan_code,
            project_id: r.project_id,
            amount: r.amount,
            currency: r.currency,
            country: r.country,
            network: r.network,
            phone: r.phone,
            status: r.status,
            created_at: r.created_at,
            paid_at: r.paid_at,
        })
        .collect();
    Ok(Json(ApiResponse::from(items)))
}

#[derive(Debug, serde::Deserialize)]
pub struct ProviderWebhook {
    pub id: String,
    /// "SUCCESSFUL" | "FAILED" | "PENDING"
    pub status: String,
}

/// POST /console/billing/webhook — callback fournisseur (secret partagé
/// `X-Webhook-Secret: CORTEN_SASPAY_WEBHOOK_SECRET`). Sur SUCCESSFUL :
/// paiement `succeeded` + activation de l'abonnement du projet ciblé.
pub async fn provider_webhook(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<ProviderWebhook>,
) -> Result<StatusCode, ApiError> {
    let expected = std::env::var("CORTEN_SASPAY_WEBHOOK_SECRET").unwrap_or_default();
    let got = headers
        .get("x-webhook-secret")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if expected.is_empty() || got != expected {
        return Err(ApiError::Unauthorized);
    }

    let payment = sqlx::query!(
        r#"
        SELECT id, project_id, plan_code, status FROM billing_payments
        WHERE provider_payment_id = $1
        "#,
        body.id,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("payment".into()))?;

    match body.status.to_ascii_uppercase().as_str() {
        "SUCCESSFUL" | "SUCCESS" => {
            if payment.status == "pending" {
                sqlx::query!(
                    r#"
                    UPDATE billing_payments SET status = 'succeeded', paid_at = now()
                    WHERE id = $1
                    "#,
                    payment.id,
                )
                .execute(&state.db)
                .await?;

                // Activer l'abonnement du projet (période mensuelle).
                if let Some(project_id) = payment.project_id {
                    sqlx::query!(
                        r#"
                        UPDATE subscriptions SET status = 'canceled', canceled_at = now()
                        WHERE project_id = $1 AND status = 'active'
                        "#,
                        project_id,
                    )
                    .execute(&state.db)
                    .await?;
                    sqlx::query!(
                        r#"
                        INSERT INTO subscriptions
                            (id, project_id, plan_code, status, period_start, period_end, activated_by)
                        VALUES ($1, $2, $3, 'active', now(), now() + interval '1 month', 'saspay')
                        "#,
                        Uuid::now_v7(),
                        project_id,
                        payment.plan_code,
                    )
                    .execute(&state.db)
                    .await?;
                    tracing::info!(project = %project_id, plan = %payment.plan_code, "subscription activated (mobile money)");
                }
            }
        }
        "FAILED" | "CANCELLED" | "CANCELED" => {
            sqlx::query!(
                r#"
                UPDATE billing_payments SET status = 'failed',
                       last_error = $2 WHERE id = $1 AND status = 'pending'
                "#,
                payment.id,
                body.status,
            )
            .execute(&state.db)
            .await?;
        }
        _ => {} // PENDING : rien à faire
    }

    Ok(StatusCode::NO_CONTENT)
}
