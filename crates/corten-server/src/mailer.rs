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

// ---------------------------------------------------------------------------
// Template de marque Corten (e-mail-compat : table HTML, styles inline —
// Gmail/Outlook ignorent les <style> et flexbox ; couleur du logo :
// #C0512F, fond #1D1D22, accent #F2A65A).
// ---------------------------------------------------------------------------

/// Logo hexagone "C" — SVG inline (fond sombre), léger et sans pièce jointe.
const LOGO_SVG: &str = r##"<svg width="48" height="52" viewBox="0 0 48 48" xmlns="http://www.w3.org/2000/svg"><path d="M24 2 43.3 13v22L24 46 4.7 35V13L24 2Z" fill="#2B2B31" stroke="#4A4A52" stroke-width="2"/><path d="M30 17.5a9 9 0 1 0 0 13" stroke="#E8734A" stroke-width="4.5" stroke-linecap="round" fill="none"/><circle cx="24" cy="24" r="2.6" fill="#F2A65A"/></svg>"##;

/// Enveloppe commune : header logo + corps sur fond charbon.
pub fn corten_envelope(title: &str, body_html: &str) -> String {
    format!(
        r##"<!DOCTYPE html>
<html lang="fr">
<body style="margin:0;padding:0;background-color:#131318;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background-color:#131318;padding:32px 16px;">
<tr><td align="center">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:480px;background-color:#1D1D22;border:1px solid #4A4A52;border-radius:12px;">

  <!-- Header : logo + wordmark -->
  <tr><td style="padding:28px 32px 20px 32px;" align="left">
    {LOGO_SVG}
    <div style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:20px;font-weight:700;color:#F4F4F6;margin-top:12px;">
      corten
      <span style="font-size:11px;font-weight:600;color:#F2A65A;letter-spacing:2px;text-transform:uppercase;margin-left:8px;">Real-time BaaS</span>
    </div>
  </td></tr>

  <!-- Barre rouille de marque -->
  <tr><td style="padding:0;">
    <div style="height:3px;background:linear-gradient(90deg,#8A3324,#C0512F,#E8734A,#F2A65A);font-size:0;line-height:0;">&nbsp;</div>
  </td></tr>

  <!-- Corps -->
  <tr><td style="padding:32px;">
    <h1 style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:20px;font-weight:700;color:#F4F4F6;margin:0 0 16px 0;">{title}</h1>
    {body_html}
  </td></tr>

  <!-- Footer -->
  <tr><td style="padding:20px 32px 28px 32px;border-top:1px solid #2B2B31;">
    <p style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:11px;color:#9A9AA4;margin:0;">
      Corten — l'acier qui rouille pour vous.<br>
      Cet e-mail a été envoyé automatiquement, merci de ne pas y répondre.
    </p>
  </td></tr>

</table>
</td></tr>
</table>
</body>
</html>"##
    )
}

/// Bouton d'action principal (CTA) aux couleurs de la marque.
pub fn corten_button(label: &str, url: &str) -> String {
    format!(
        r##"<table role="presentation" cellpadding="0" cellspacing="0" style="margin:24px 0;"><tr><td style="border-radius:8px;">
<a href="{url}" style="display:inline-block;padding:13px 32px;font-family:'Inter',Helvetica,Arial,sans-serif;font-size:14px;font-weight:600;color:#fffaf9;text-decoration:none;border-radius:8px;background-color:#C0512F;">{label}</a>
</td></tr></table>
<p style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:11px;color:#9A9AA4;margin:0 0 24px 0;word-break:break-all;">Ou copiez ce lien dans votre navigateur :<br><a href="{url}" style="color:#F2A65A;text-decoration:none;">{url}</a></p>"##
    )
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
