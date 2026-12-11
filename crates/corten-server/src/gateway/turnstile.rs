//! Cloudflare Turnstile — anti-bot sur les endpoints d'authentification
//! publics (login, signup, forgot/reset password).
//!
//! Fonctionnement :
//! 1. Le frontend charge le widget Cloudflare (clé de site publique) et
//!    obtient un token à usage unique.
//! 2. Le token est envoyé avec la requête (champ `turnstile_token`).
//! 3. Le backend le vérifie serveur-à-serveur via siteverify.
//!
//! Config :
//! - `CORTEN_TURNSTILE_SECRET` : clé secrète (server). Vide/absent →
//!   vérification désactivée (dev/self-hosted sans protection).
//! - Clé de site côté frontend : `NUXT_PUBLIC_TURNSTILE_SITE_KEY`.
//!
//! Toujours actif si le secret est configuré — même en self-hosted
//! (la protection brute-force ne coûte rien et ne dépend d'aucune
//! infrastructure Corten).

use corten_core::ApiError;
use serde::Deserialize;

const SITEVERIFY_URL: &str = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

fn secret() -> Option<String> {
    std::env::var("CORTEN_TURNSTILE_SECRET")
        .ok()
        .filter(|s| !s.is_empty())
}

#[derive(Debug, Deserialize)]
struct SiteVerifyResponse {
    success: bool,
    #[serde(default)]
    #[serde(rename = "error-codes")]
    error_codes: Vec<String>,
}

/// Vérifie un token Turnstile. Retourne Ok(()) si :
/// - la protection est désactivée (secret absent), OU
/// - le token est valide.
pub async fn verify(token: &str, ip: Option<&str>) -> Result<(), ApiError> {
    let Some(secret) = secret() else {
        return Ok(()); // protection désactivée
    };
    if token.trim().is_empty() {
        return Err(ApiError::BadRequest("captcha token missing".into()));
    }

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("http client: {e}")))?;

    let mut form = vec![("secret", secret.as_str()), ("response", token.trim())];
    if let Some(ip) = ip {
        form.push(("remoteip", ip));
    }

    let resp: SiteVerifyResponse = client
        .post(SITEVERIFY_URL)
        .form(&form)
        .send()
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("turnstile: {e}")))?
        .json()
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("turnstile json: {e}")))?;

    if resp.success {
        Ok(())
    } else {
        tracing::warn!(codes = ?resp.error_codes, "turnstile verification failed");
        Err(ApiError::BadRequest("captcha verification failed".into()))
    }
}
