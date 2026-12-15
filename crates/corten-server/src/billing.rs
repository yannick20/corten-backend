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

/// Montant XOF d'un plan : \`price_monthly_cents\` est en cents USD
/// (référence), converti au taux affiché sur le site (1 USD = 600 XAF).
/// Annuel : ×12 mois avec −20%.
fn amount_xof(price_monthly_cents: i32, cycle: &str) -> f64 {
    let monthly = (price_monthly_cents as f64 / 100.0) * 600.0;
    if cycle == "yearly" {
        monthly * 12.0 * 0.8
    } else {
        monthly
    }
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

fn saspay_headers() -> Result<(reqwest::Client, String), ApiError> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("http client: {e}")))?;
    Ok((client, api_token()?))
}

#[allow(non_snake_case)] // nom JS volontaire (contrat d'appel provider)
fn encodeURIComponent(s: &str) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .append_key_only(s)
        .finish()
}

/// Cache en mémoire 1 h pour la liste des pays (peu changeante).
static COUNTRIES_CACHE: tokio::sync::OnceCell<(chrono::DateTime<chrono::Utc>, serde_json::Value)> =
    tokio::sync::OnceCell::const_new();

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
    /// UUID du pays dans le provider (liste /console/billing/countries).
    pub country_id: String,
    /// Code ISO du pays (affichage, ex. "BJ").
    pub country: String,
    /// UUID du réseau dans le provider (liste /console/billing/networks).
    pub network_id: String,
    /// Code du réseau (ex. "mtn_bj", "moov_bj").
    pub network: String,
    pub phone: String,
    pub first_name: String,
    pub last_name: String,
    /// "monthly" (défaut) ou "yearly" (×12 mois, −20%).
    #[serde(default)]
    pub billing_cycle: String,
    /// Anti-doublon : la console génère un UUID et le renvoie en cas de
    /// retry réseau — le serveur renvoie la commande d'origine.
    pub idempotency_key: Option<Uuid>,
}

#[derive(Debug, serde::Serialize)]
pub struct SubscribeResult {
    pub payment_id: Uuid,
    /// À renvoyer en cas de retry réseau.
    pub idempotency_key: Uuid,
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

    // Anti-doublon : en cas de retry réseau avec la même clé, on renvoie
    // la commande d'origine (un timeout n'est pas un échec).
    let idem = body.idempotency_key.unwrap_or_else(Uuid::now_v7);
    if let Some(existing) = sqlx::query!(
        "SELECT id, provider_payment_id, status FROM billing_payments WHERE idempotency_key = $1",
        idem,
    )
    .fetch_optional(&state.db)
    .await?
    {
        tracing::info!(payment = %existing.id, "idempotent retry — returning original payment");
        return Ok((
            StatusCode::CREATED,
            Json(ApiResponse::from(SubscribeResult {
                payment_id: existing.id,
                idempotency_key: idem,
                provider_payment_id: existing.provider_payment_id,
                status: existing.status,
                checkout_url: None,
                amount: 0.0,
                currency: "XOF".into(),
            })),
        ));
    }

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
    let cycle = if body.billing_cycle == "yearly" {
        "yearly"
    } else {
        "monthly"
    };
    let amount = amount_xof(price, cycle);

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
    let description = format!(
        "Abonnement Corten {} ({})",
        body.plan_code,
        if cycle == "yearly" {
            "annuel -20%"
        } else {
            "mensuel"
        }
    );

    // Mode dry-run (CORTEN_SASPAY_DRY_RUN=1) : pas d'appel SoftPay — la
    // commande est enregistrée en PENDING sans push USSD. Sert aux tests
    // d'enregistrement DB + activation d'abonnement sans provider réel.
    let dry_run = std::env::var("CORTEN_SASPAY_DRY_RUN").ok().as_deref() == Some("1");
    let (provider_payment_id, checkout_url) = if dry_run {
        (Some(format!("dryrun-{payment_id}")), None)
    } else {
        // Appel SoftPay (push Mobile Money).
        let (client, token) = saspay_headers()?;
        let payload = serde_json::json!({
            "amount": format!("{:.2}", amount),
            "currency": "XOF",
            "country": body.country_id,
            "description": description,
            "customer": {
                "email": email,
                "first_name": body.first_name,
                "last_name": body.last_name,
                "phone": body.phone,
            },
            "network": body.network_id,
        });
        let resp = client
            .post(format!("{}/api/v1/payments/softpay/", api_base()))
            .bearer_auth(&token)
            .header("Idempotency-Key", idem.to_string())
            .json(&payload)
            .send()
            .await
            .map_err(|e| ApiError::Internal(anyhow::anyhow!("saspay: {e}")))?;

        let status_code = resp.status();
        let body_json: serde_json::Value = resp.json().await.unwrap_or(serde_json::json!({}));

        if !status_code.is_success() {
            // 403 scope / 422 réseau inconnu / 5xx : message provider clair,
            // pas de commande en base.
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

        let pp_id = body_json
            .get("id")
            .and_then(|v| v.as_str())
            .map(String::from);
        let checkout = body_json
            .get("checkout_url")
            .and_then(|v| v.as_str())
            .filter(|u| !u.is_empty())
            .map(String::from);
        (pp_id, checkout)
    };

    sqlx::query!(
        r#"
        INSERT INTO billing_payments
            (id, developer_id, project_id, plan_code, amount, country, country_id,
             network, network_id, phone, description, provider_payment_id,
             idempotency_key, billing_cycle)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
        "#,
        payment_id,
        developer_id,
        Some(body.project_id),
        body.plan_code,
        amount,
        body.country,
        body.country_id,
        body.network,
        body.network_id,
        body.phone,
        description,
        provider_payment_id,
        idem,
        cycle,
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
        serde_json::json!({
            "action": "subscribe",
            "plan": body.plan_code,
            "amount": amount,
            "cycle": cycle
        }),
    )
    .await;

    tracing::info!(dev = %developer_id, plan = %body.plan_code, amount, cycle, "mobile money payment initiated");

    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::from(SubscribeResult {
            payment_id,
            idempotency_key: idem,
            provider_payment_id,
            status: "PENDING".to_string(),
            checkout_url,
            amount,
            currency: "XOF".into(),
        })),
    ))
}

/// GET /console/billing/countries — liste des pays SASPay (cache 1 h).
pub async fn list_countries(
    Extension(_ctx): Extension<RequireConsole>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (client, token) = saspay_headers()?;
    let cached = COUNTRIES_CACHE
        .get_or_try_init(|| async {
            let resp = client
                .get(format!("{}/api/v1/countries/", api_base()))
                .bearer_auth(&token)
                .send()
                .await
                .map_err(|e| ApiError::Internal(anyhow::anyhow!("saspay: {e}")))?;
            let v: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| ApiError::Internal(anyhow::anyhow!("saspay json: {e}")))?;
            Ok::<_, ApiError>((chrono::Utc::now(), v))
        })
        .await?;
    Ok(Json(cached.1.clone()))
}

#[derive(Debug, serde::Deserialize)]
pub struct ListNetworksQuery {
    /// UUID du pays dans le provider (country.id).
    pub country: String,
    pub search: Option<String>,
    pub page: Option<i64>,
}

/// GET /console/billing/networks?country=&search=&page= — réseaux paginés
/// du pays sélectionné (proxy authentifié vers SASPay).
pub async fn list_networks(
    Extension(_ctx): Extension<RequireConsole>,
    axum::extract::Query(q): axum::extract::Query<ListNetworksQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (client, token) = saspay_headers()?;
    let page = q.page.unwrap_or(1).max(1);
    let mut url = format!("{}/api/v1/networks/?page={}&page_size=10", api_base(), page);
    if let Some(search) = q.search.as_deref().filter(|s| !s.is_empty()) {
        url.push_str(&format!("&search={}", encodeURIComponent(search)));
    }
    url.push_str(&format!("&country={}", encodeURIComponent(&q.country)));

    let resp = client
        .get(&url)
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("saspay: {e}")))?;
    let v: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("saspay json: {e}")))?;
    Ok(Json(v))
}

#[derive(Debug, serde::Serialize)]
pub struct SubscriptionDto {
    pub plan_code: String,
    pub status: String,
    pub period_end: chrono::DateTime<chrono::Utc>,
}

/// GET /console/billing/subscription?project={id} — abonnement actif du
/// projet (null si aucun : plan gratuit).
pub async fn get_subscription(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<Option<SubscriptionDto>>>, ApiError> {
    let developer_id = ctx.0.developer_id();
    let Some(project_id) = params
        .get("project")
        .and_then(|v| v.parse::<uuid::Uuid>().ok())
    else {
        return Err(ApiError::BadRequest("missing `project` parameter".into()));
    };
    // Le projet doit appartenir au développeur.
    let owns = sqlx::query_scalar!(
        "SELECT EXISTS(SELECT 1 FROM projects WHERE id = $1 AND developer_id = $2) AS \"owns!\"",
        project_id,
        developer_id,
    )
    .fetch_one(&state.db)
    .await?;
    if !owns {
        return Err(ApiError::NotFound("project".into()));
    }
    let row = sqlx::query!(
        r#"
        SELECT plan_code, status, period_end FROM subscriptions
        WHERE project_id = $1 AND status = 'active'
        "#,
        project_id,
    )
    .fetch_optional(&state.db)
    .await?;
    Ok(Json(ApiResponse::from(row.map(|r| SubscriptionDto {
        plan_code: r.plan_code,
        status: r.status,
        period_end: r.period_end,
    }))))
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

/// POST /console/billing/payments/{id}/verify — interroge le provider
/// (GET /payments/{pid}/verify/), met à jour le paiement local et active
/// l'abonnement si SUCCESS. Renvoie le statut courant.
pub async fn verify_payment(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> Result<Json<ApiResponse<PaymentDto>>, ApiError> {
    let developer_id = ctx.0.developer_id();
    let row = sqlx::query!(
        r#"
        SELECT id, provider_payment_id, status, project_id, plan_code, amount,
               currency, country, network, phone, created_at, paid_at, billing_cycle
        FROM billing_payments
        WHERE id = $1 AND developer_id = $2
        "#,
        id,
        developer_id,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("payment".into()))?;

    // Déjà finalisé : pas d'appel provider.
    if row.status != "pending" {
        return Ok(Json(ApiResponse::from(PaymentDto {
            id: row.id,
            plan_code: row.plan_code,
            project_id: row.project_id,
            amount: row.amount,
            currency: row.currency,
            country: row.country,
            network: row.network,
            phone: row.phone,
            status: row.status,
            created_at: row.created_at,
            paid_at: row.paid_at,
        })));
    }

    let provider_id = row
        .provider_payment_id
        .clone()
        .ok_or(ApiError::BadRequest("no provider payment id".into()))?;
    let (client, token) = saspay_headers()?;
    let resp = client
        .get(format!(
            "{}/api/v1/payments/{}/verify/",
            api_base(),
            provider_id
        ))
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("saspay: {e}")))?;
    let body_json: serde_json::Value = resp.json().await.unwrap_or(serde_json::json!({}));
    let provider_status = body_json
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("PENDING")
        .to_ascii_uppercase();

    match provider_status.as_str() {
        "SUCCESS" | "SUCCESSFUL" => {
            activate_payment(
                &state,
                row.id,
                row.project_id,
                &row.plan_code,
                &row.billing_cycle,
            )
            .await?;
        }
        "FAILED" | "CANCELLED" | "CANCELED" => {
            sqlx::query!(
                "UPDATE billing_payments SET status = 'failed', last_error = $2 WHERE id = $1",
                row.id,
                provider_status,
            )
            .execute(&state.db)
            .await?;
        }
        _ => {}
    }

    // Relire l'état à jour.
    let r2 = sqlx::query!(
        r#"
        SELECT id, plan_code, project_id, amount, currency, country, network,
               phone, status, created_at, paid_at
        FROM billing_payments WHERE id = $1
        "#,
        row.id,
    )
    .fetch_one(&state.db)
    .await?;
    Ok(Json(ApiResponse::from(PaymentDto {
        id: r2.id,
        plan_code: r2.plan_code,
        project_id: r2.project_id,
        amount: r2.amount,
        currency: r2.currency,
        country: r2.country,
        network: r2.network,
        phone: r2.phone,
        status: r2.status,
        created_at: r2.created_at,
        paid_at: r2.paid_at,
    })))
}

/// Active l'abonnement du projet (période selon le cycle) + marque le
/// paiement succeeded. Utilisé par le webhook ET la vérification.
async fn activate_payment(
    state: &AppState,
    payment_id: Uuid,
    project_id: Option<Uuid>,
    plan_code: &str,
    cycle: &str,
) -> Result<(), ApiError> {
    sqlx::query!(
        "UPDATE billing_payments SET status = 'succeeded', paid_at = now() WHERE id = $1",
        payment_id,
    )
    .execute(&state.db)
    .await?;
    if let Some(project_id) = project_id {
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
            VALUES ($1, $2, $3, 'active', now(), now() + make_interval(months => $4), 'saspay')
            "#,
            Uuid::now_v7(),
            project_id,
            plan_code,
            if cycle == "yearly" { 12 } else { 1 },
        )
        .execute(&state.db)
        .await?;
        tracing::info!(project = %project_id, plan = plan_code, cycle, "subscription activated");
    }
    Ok(())
}

#[derive(Debug, serde::Deserialize)]
pub struct ProviderWebhook {
    pub id: String,
    /// "SUCCESSFUL" | "SUCCESS" | "FAILED" | "PENDING"
    pub status: String,
}

/// POST /console/billing/webhook — callback fournisseur (secret partagé
/// \`X-Webhook-Secret: CORTEN_SASPAY_WEBHOOK_SECRET\`). Sur SUCCESS :
/// paiement \`succeeded\` + activation de l'abonnement du projet ciblé.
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
    // Comparaison à temps constant (subtle) — évite les attaques
    // temporelles sur le secret de confirmation de paiement.
    let ok = !expected.is_empty()
        && subtle::ConstantTimeEq::ct_eq(expected.as_bytes(), got.as_bytes()).into();
    if !ok {
        return Err(ApiError::Unauthorized);
    }

    let payment = sqlx::query!(
        r#"
        SELECT id, project_id, plan_code, status, billing_cycle FROM billing_payments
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
                activate_payment(
                    &state,
                    payment.id,
                    payment.project_id,
                    &payment.plan_code,
                    &payment.billing_cycle,
                )
                .await?;
                tracing::info!(project = ?payment.project_id, plan = %payment.plan_code, "subscription activated (mobile money)");
            }
        }
        "FAILED" | "CANCELLED" | "CANCELED" => {
            sqlx::query!(
                r#"
                UPDATE billing_payments SET status = 'failed', last_error = $2 WHERE id = $1 AND status = 'pending'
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
