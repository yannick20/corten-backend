//! Envoi d'e-mails : abstraction (trait Mailer) + implémentations.
//!
//! - [`Mailer::Resend`] : API https://resend.com (prod). Clé via
//!   `CORTEN_RESEND__API_KEY`, expéditeur via `CORTEN_MAIL__FROM`.
//! - [`Mailer::Log`] : mode dev sans réseau — l'e-mail est journalisé.
//!
//! Le choix se fait par config : une clé Resend présente → Resend,
//! sinon Log. Aucune fonctionnalité ne parle directement à Resend.

use corten_core::ApiError;

#[derive(Debug, Clone)]
pub struct Email {
    pub to: String,
    pub subject: String,
    pub html: String,
}

#[derive(Debug, Clone)]
pub enum Mailer {
    /// API Resend — clé + expéditeur ("Corten <no-reply@corten.dev>").
    Resend { api_key: String, from: String },
    /// Dev/test : journalise l'e-mail au lieu de l'envoyer.
    Log,
}

impl Mailer {
    /// Depuis la config : `CORTEN_RESEND__API_KEY` + `CORTEN_MAIL__FROM`.
    /// Sans clé → mode Log (le dev local n'a besoin de rien).
    pub fn from_config() -> Self {
        match std::env::var("CORTEN_RESEND_API_KEY") {
            Ok(key) if !key.is_empty() => Mailer::Resend {
                api_key: key,
                from: std::env::var("CORTEN_MAIL_FROM")
                    .unwrap_or_else(|_| "Corten <no-reply@corten.dev>".into()),
            },
            _ => {
                tracing::warn!(
                    "CORTEN_RESEND_API_KEY absente — mode e-mail LOG (aucun envoi réel)"
                );
                Mailer::Log
            }
        }
    }

    pub async fn send(&self, email: &Email) -> Result<(), ApiError> {
        match self {
            Mailer::Log => {
                tracing::info!(to = %email.to, subject = %email.subject, "📧 [log-mode] email");
                tracing::debug!(body = %email.html, "email body");
                Ok(())
            }
            Mailer::Resend { api_key, from } => {
                // POST https://api.resend.com/emails — reqwest déjà utilisé
                // pour les JWKS OAuth.
                let client = reqwest::Client::new();
                let res = client
                    .post("https://api.resend.com/emails")
                    .bearer_auth(api_key)
                    .json(&serde_json::json!({
                        "from": from,
                        "to": [email.to],
                        "subject": email.subject,
                        "html": email.html,
                    }))
                    .timeout(std::time::Duration::from_secs(10))
                    .send()
                    .await
                    .map_err(|e| ApiError::Internal(anyhow::anyhow!("resend: {e}")))?;

                if !res.status().is_success() {
                    let status = res.status();
                    let body = res.text().await.unwrap_or_default();
                    // Erreur Resend : on logge mais on ne bloque pas le flux
                    // utilisateur (un échec d'envoi ne doit pas révéler que
                    // l'e-mail n'existe pas — mais on le voit côté serveur).
                    tracing::error!(status = %status, body = %body, "resend error");
                    return Err(ApiError::Internal(anyhow::anyhow!("email delivery failed")));
                }

                tracing::info!(to = %email.to, "email sent via resend");
                Ok(())
            }
        }
    }
}
