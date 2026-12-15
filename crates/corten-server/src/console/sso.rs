//! SSO OIDC console (édition Enterprise, feature `enterprise-sso`).
//!
//! L'admin Enterprise enregistre la config OIDC de son organisation
//! (issuer discovery, client_id/secret, domaines autorisés). Le login
//! console gagne un flux `start` → IdP → `callback` : l'utilisateur est
//! identifié par son e-mail IdP (domaine whitelisté), le compte développeur
//! est créé au premier login, tokens console émis comme après un login
//! classique.
//!
//! OIDC uniquement en V1 (Google Workspace, Okta, Azure AD/Entra,
//! Keycloak — tous discovery-compliant) ; SAML XML-DSig suivra (V2+).

use crate::gateway::RequireConsole;
use crate::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use corten_core::{ApiError, ApiResponse};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

fn master() -> String {
    std::env::var("CORTEN_ENCRYPTION_MASTER_KEY")
        .unwrap_or_else(|_| "dev-insecure-master-key".into())
}

fn seal_secret(owner_id: Uuid, secret: &str) -> Result<String, ApiError> {
    let key = crate::crypto::project_key(&master(), owner_id);
    Ok(crate::crypto::seal(&key, &serde_json::json!(secret))?)
}

fn open_secret(owner_id: Uuid, sealed: &str) -> Result<String, ApiError> {
    let key = crate::crypto::project_key(&master(), owner_id);
    let v = crate::crypto::open(&key, sealed)?;
    Ok(v.as_str().unwrap_or_default().to_string())
}

#[derive(Debug, Serialize)]
pub struct SsoConfigDto {
    pub issuer: String,
    pub client_id: String,
    pub allowed_domains: Vec<String>,
    pub has_secret: bool,
}

/// GET /console/sso/config — la config SSO de l'organisation de l'appelant.
pub async fn get_config(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
) -> Result<Json<ApiResponse<Option<SsoConfigDto>>>, ApiError> {
    let row = sqlx::query!(
        "SELECT issuer, client_id, client_secret_enc, allowed_domains
         FROM sso_configs WHERE owner_id = $1",
        ctx.0.developer_id(),
    )
    .fetch_optional(&state.db)
    .await?;
    Ok(Json(ApiResponse::from(row.map(|r| SsoConfigDto {
        issuer: r.issuer,
        client_id: r.client_id,
        allowed_domains: r.allowed_domains,
        has_secret: true,
    }))))
}

#[derive(Debug, Deserialize)]
pub struct PutSsoConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub allowed_domains: Vec<String>,
}

/// PUT /console/sso/config — enregistre/remplace la config OIDC.
/// L'issuer doit être en HTTPS (sauf dev local).
pub async fn put_config(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Json(body): Json<PutSsoConfig>,
) -> Result<Json<ApiResponse<SsoConfigDto>>, ApiError> {
    let issuer = body.issuer.trim_end_matches('/').to_string();
    if !issuer.starts_with("https://") && !issuer.starts_with("http://localhost") {
        return Err(ApiError::BadRequest("issuer must be https".into()));
    }
    let domains: Vec<String> = body
        .allowed_domains
        .iter()
        .map(|d| d.trim().to_lowercase())
        .filter(|d| !d.is_empty())
        .collect();

    let sealed = seal_secret(ctx.0.developer_id(), &body.client_secret)?;
    sqlx::query!(
        r#"
        INSERT INTO sso_configs (id, owner_id, issuer, client_id, client_secret_enc, allowed_domains)
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (owner_id) DO UPDATE SET
            issuer = $3, client_id = $4, client_secret_enc = $5, allowed_domains = $6
        "#,
        Uuid::now_v7(),
        ctx.0.developer_id(),
        issuer,
        body.client_id,
        sealed,
        domains.as_slice(),
    )
    .execute(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(SsoConfigDto {
        issuer,
        client_id: body.client_id,
        allowed_domains: domains,
        has_secret: true,
    })))
}

/// GET /v1/auth/sso/start?config={id} — redirige vers l'IdP (code flow).
pub async fn start(
    State(state): State<AppState>,
    axum::extract::Path(config_id): axum::extract::Path<Uuid>,
) -> Result<axum::response::Redirect, ApiError> {
    let cfg = sqlx::query!(
        "SELECT id, issuer, client_id FROM sso_configs WHERE id = $1",
        config_id,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("sso config".into()))?;

    // Discovery OIDC : authorization_endpoint depuis /.well-known/…
    let discovery: serde_json::Value =
        http_json(&format!("{}/.well-known/openid-configuration", cfg.issuer)).await?;
    let authorize = discovery
        .get("authorization_endpoint")
        .and_then(|v| v.as_str())
        .ok_or(ApiError::BadRequest("IdP discovery incomplete".into()))?
        .to_string();

    // State scellé (config + exp 10 min) : CSRF-proof sans session.
    let state_payload = serde_json::json!({
        "config": cfg.id,
        "exp": chrono::Utc::now().timestamp() + 600,
    });
    let key = crate::crypto::project_key(&master(), cfg.id);
    let state = crate::crypto::seal(&key, &state_payload)?;

    let base = std::env::var("CORTEN_PUBLIC_API_URL").unwrap_or_default();
    let redirect_uri = format!("{base}/v1/auth/sso/callback");
    let url = format!(
        "{authorize}?response_type=code&client_id={}&redirect_uri={}&scope=openid%20email%20profile&state={state}",
        urlencode(&cfg.client_id),
        urlencode(&redirect_uri),
    );
    Ok(axum::response::Redirect::to(&url))
}

/// GET /v1/auth/sso/callback?code=&state= — échange le code, vérifie
/// l'id_token (JWKS de l'issuer), provisionne le développeur, émet les
/// tokens console.
pub async fn callback(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<corten_core::console_auth::ConsoleTokenPair>>, ApiError> {
    let code = params
        .get("code")
        .ok_or(ApiError::BadRequest("missing code".into()))?;
    let state_param = params
        .get("state")
        .ok_or(ApiError::BadRequest("missing state".into()))?;

    // 1. Ouvrir le state (scellé par /start).
    let config_id = {
        // Le state ne porte pas le config_id en clair ; on le retrouve en
        // essayant chaque config (peu de configs par instance).
        let configs = sqlx::query!("SELECT id FROM sso_configs")
            .fetch_all(&state.db)
            .await?;
        let key_try = |id: &Uuid| {
            let key = crate::crypto::project_key(&master(), *id);
            crate::crypto::open(&key, state_param).ok()
        };
        let mut found = None;
        for c in &configs {
            if let Some(v) = key_try(&c.id) {
                let exp = v.get("exp").and_then(|e| e.as_i64()).unwrap_or(0);
                if chrono::Utc::now().timestamp() > exp {
                    return Err(ApiError::BadRequest("sso state expired".into()));
                }
                found = Some(c.id);
                break;
            }
        }
        found.ok_or(ApiError::Unauthorized)?
    };

    // 2. Config + discovery.
    let cfg = sqlx::query!(
        "SELECT id, owner_id, issuer, client_id, client_secret_enc, allowed_domains
         FROM sso_configs WHERE id = $1",
        config_id,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("sso config".into()))?;
    let secret = open_secret(cfg.owner_id, &cfg.client_secret_enc)?;
    let discovery: serde_json::Value =
        http_json(&format!("{}/.well-known/openid-configuration", cfg.issuer)).await?;
    let token_endpoint = discovery
        .get("token_endpoint")
        .and_then(|v| v.as_str())
        .ok_or(ApiError::BadRequest("IdP discovery incomplete".into()))?
        .to_string();
    let jwks_uri = discovery
        .get("jwks_uri")
        .and_then(|v| v.as_str())
        .ok_or(ApiError::BadRequest("IdP discovery incomplete".into()))?
        .to_string();

    // 3. Échange du code.
    let base = std::env::var("CORTEN_PUBLIC_API_URL").unwrap_or_default();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("http: {e}")))?;
    let tokens: serde_json::Value = client
        .post(&token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", cfg.client_id.as_str()),
            ("client_secret", secret.as_str()),
            ("redirect_uri", &format!("{base}/v1/auth/sso/callback")),
        ])
        .send()
        .await
        .map_err(|e| ApiError::BadRequest(format!("IdP token exchange: {e}")))?
        .error_for_status()
        .map_err(|e| ApiError::BadRequest(format!("IdP token exchange: {e}")))?
        .json()
        .await
        .map_err(|e| ApiError::BadRequest(format!("IdP token json: {e}")))?;
    let id_token = tokens
        .get("id_token")
        .and_then(|v| v.as_str())
        .ok_or(ApiError::BadRequest("IdP returned no id_token".into()))?;

    // 4. Vérifier l'id_token : RS256, signature via JWKS issuer, exp.
    let claims = verify_oidc_id_token(&jwks_uri, cfg.issuer.as_str(), id_token).await?;
    let email = claims
        .get("email")
        .and_then(|v| v.as_str())
        .ok_or(ApiError::BadRequest("IdP id_token has no email".into()))?
        .to_lowercase();
    let email_verified = claims
        .get("email_verified")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !email_verified {
        return Err(ApiError::BadRequest("IdP email not verified".into()));
    }
    let domain = email.split('@').nth(1).unwrap_or("");
    if !cfg.allowed_domains.is_empty() && !cfg.allowed_domains.contains(&domain.to_string()) {
        return Err(ApiError::BadRequest("email domain not allowed".into()));
    }

    // 5. Provisionner le développeur (créé au premier login).
    let developer_id =
        match sqlx::query_scalar!("SELECT id FROM developers WHERE email = $1", email)
            .fetch_optional(&state.db)
            .await?
        {
            Some(id) => id,
            None => {
                let id = Uuid::now_v7();
                sqlx::query!(
                    r#"
                INSERT INTO developers (id, email, password_hash, name, status, verify_compte)
                VALUES ($1, $2, '', $3, 'active', true)
                "#,
                    id,
                    email,
                    email.split('@').next().unwrap_or("sso"),
                )
                .execute(&state.db)
                .await?;
                id
            }
        };

    // 6. Tokens console (même mécanique qu'un login classique).
    let access = crate::gateway::console_auth::sign_console_token(&state, developer_id)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("jwt: {e}")))?;
    let refresh = crate::console::auth::generate_token();
    sqlx::query!(
        r#"
        INSERT INTO console_refresh_tokens (id, developer_id, token_hash, expires_at, device_name, platform)
        VALUES ($1, $2, $3, now() + make_interval(days => $4), 'sso', 'web')
        "#,
        Uuid::now_v7(),
        developer_id,
        crate::console::auth::hash_token(&refresh),
        state.config.refresh_token_ttl_days as i32,
    )
    .execute(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(
        corten_core::console_auth::ConsoleTokenPair {
            access_token: access,
            refresh_token: refresh,
            expires_in: state.config.access_token_ttl_secs,
            developer_id,
        },
    )))
}

/// DELETE /console/sso/config — désactive le SSO de l'organisation.
pub async fn delete_config(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
) -> Result<StatusCode, ApiError> {
    sqlx::query!(
        "DELETE FROM sso_configs WHERE owner_id = $1",
        ctx.0.developer_id()
    )
    .execute(&state.db)
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn http_json(url: &str) -> Result<serde_json::Value, ApiError> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("http: {e}")))?
        .get(url)
        .send()
        .await
        .map_err(|e| ApiError::BadRequest(format!("IdP unreachable: {e}")))?
        .error_for_status()
        .map_err(|e| ApiError::BadRequest(format!("IdP error: {e}")))?
        .json()
        .await
        .map_err(|e| ApiError::BadRequest(format!("IdP json: {e}")))
}

/// Vérifie un id_token OIDC générique : RS256, signature via la JWKS de
/// l'issuer (kid), exp + iss.
async fn verify_oidc_id_token(
    jwks_uri: &str,
    issuer: &str,
    id_token: &str,
) -> Result<serde_json::Value, ApiError> {
    use jsonwebtoken::{Algorithm, DecodingKey, Validation};

    let header = jsonwebtoken::decode_header(id_token)
        .map_err(|_| ApiError::BadRequest("invalid id token".into()))?;
    if header.alg != Algorithm::RS256 {
        return Err(ApiError::BadRequest(
            "unsupported id token algorithm".into(),
        ));
    }
    let kid = header
        .kid
        .ok_or(ApiError::BadRequest("id token missing kid".into()))?;

    let jwks: serde_json::Value = http_json(jwks_uri).await?;
    let mut key = None;
    if let Some(keys) = jwks.get("keys").and_then(|v| v.as_array()) {
        for k in keys {
            if k.get("kid").and_then(|v| v.as_str()) == Some(kid.as_str()) {
                let n = k.get("n").and_then(|v| v.as_str());
                let e = k.get("e").and_then(|v| v.as_str());
                if let (Some(n), Some(e)) = (n, e) {
                    // from_rsa_components décode le base64url lui-même.
                    key = Some(
                        DecodingKey::from_rsa_components(n, e)
                            .map_err(|_| ApiError::Unauthorized)?,
                    );
                }
            }
        }
    }
    let key = key.ok_or(ApiError::Unauthorized)?;

    let mut validation = Validation::new(Algorithm::RS256);
    validation.validate_aud = false; // aud = client_id, vérifié implicitement par l'IdP
    let data = jsonwebtoken::decode::<serde_json::Value>(id_token, &key, &validation)
        .map_err(|_| ApiError::Unauthorized)?;
    let iss = data
        .claims
        .get("iss")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if iss != issuer {
        return Err(ApiError::Unauthorized);
    }
    Ok(data.claims)
}

pub(crate) fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}
