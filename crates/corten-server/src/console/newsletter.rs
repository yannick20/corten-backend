//! Newsletter des releases Corten — inscription publique + annonces.
//!
//! - `POST /newsletter/subscribe` (public) : inscription idempotente +
//!   e-mail de confirmation bilingue (EN + FR) envoyé via le Mailer (Resend).
//! - `POST /newsletter/announce` (protégé : JWT console **ou** clé
//!   d'automatisation `X-Announce-Key`) : envoie l'annonce d'une nouvelle
//!   release à tous les abonnés actifs. Appelé par le workflow GitHub
//!   Actions à la publication d'un release.

use crate::mailer::{corten_button, corten_envelope, Email};
use crate::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use corten_core::{ApiError, ApiResponse};
use serde::Deserialize;
use serde::Serialize;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct SubscribeRequest {
    pub email: String,
    /// Origine de l'inscription (changelog, status, footer…) — informatif.
    #[serde(default = "default_source")]
    pub source: String,
}

fn default_source() -> String {
    "changelog".into()
}

#[derive(Debug, Serialize)]
pub struct SubscribeResult {
    pub email: String,
    pub subscribed: bool,
}

#[derive(Debug, Serialize)]
pub struct SubscribeCheck {
    pub email: String,
    pub subscribed: bool,
    /// True si l'abonné s'est désinscrit volontairement (peut se réabonner).
    pub unsubscribed: bool,
}

/// GET /newsletter/check?email=… — vérifie si une adresse est déjà abonnée
/// à la newsletter des releases (public, aucune donnée sensible retournée).
pub async fn check(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<SubscribeCheck>>, ApiError> {
    let email = params
        .get("email")
        .map(|e| e.trim().to_lowercase())
        .unwrap_or_default();
    if email.is_empty() || !email.contains('@') {
        return Err(ApiError::BadRequest("invalid email".into()));
    }

    let row = sqlx::query!(
        "SELECT unsubscribed_at FROM newsletter_subscribers WHERE email = $1",
        email,
    )
    .fetch_optional(&state.db)
    .await?;

    let subscribed = row.is_some() && row.as_ref().unwrap().unsubscribed_at.is_none();
    let unsubscribed = row.is_some() && row.as_ref().unwrap().unsubscribed_at.is_some();

    Ok(Json(ApiResponse::from(SubscribeCheck {
        email,
        subscribed,
        unsubscribed,
    })))
}

fn subscribe_email_html(email: &str, changelog_url: &str) -> String {
    let body = format!(
        "<p style=\"font-family:'Inter',Helvetica,Arial,sans-serif;font-size:14px;color:#dec0b8;line-height:22px;margin:0 0 8px 0;\">The address <code style=\"font-family:monospace;color:#F2A65A;\">{email}</code> is now subscribed to the Corten releases newsletter.</p>\
<p style=\"font-family:'Inter',Helvetica,Arial,sans-serif;font-size:14px;color:#dec0b8;line-height:22px;margin:0 0 8px 0;\">L'adresse <code style=\"font-family:monospace;color:#F2A65A;\">{email}</code> est maintenant abonnée à la newsletter des releases Corten.</p>\
<p style=\"font-family:'Inter',Helvetica,Arial,sans-serif;font-size:14px;color:#dec0b8;line-height:22px;margin:0;\">You will be notified at each new release — starting with <strong style=\"color:#F4F4F6;\">v1.1.0</strong> (Edge Functions &amp; Cron Jobs). / Vous serez notifié à chaque nouvelle release — à commencer par la <strong style=\"color:#F4F4F6;\">v1.1.0</strong> (Edge Functions &amp; Cron Jobs).</p>"
    );
    let button = corten_button("Read the Changelog / Lire le Changelog", changelog_url);
    format!("{body}{button}")
}

/// POST /newsletter/subscribe — inscription publique à la newsletter releases.
/// Un e-mail de confirmation bilingue (EN + FR) est envoyé après l'insertion.
pub async fn subscribe(
    State(state): State<AppState>,
    Json(body): Json<SubscribeRequest>,
) -> Result<(StatusCode, Json<ApiResponse<SubscribeResult>>), ApiError> {
    let email = body.email.trim().to_lowercase();
    if email.is_empty() || email.contains(char::is_whitespace) || !email.contains('@') {
        return Err(ApiError::BadRequest("invalid email".into()));
    }
    if email.len() > 254 {
        return Err(ApiError::BadRequest("email too long".into()));
    }

    // Upsert idempotent : réabonne un désabonné, ne duplique jamais.
    sqlx::query!(
        r#"
        INSERT INTO newsletter_subscribers (id, email, source)
        VALUES ($1, $2, $3)
        ON CONFLICT (email) DO UPDATE SET
            unsubscribed_at = NULL,
            source = EXCLUDED.source,
            updated_at = now()
        "#,
        Uuid::now_v7(),
        email,
        body.source.trim(),
    )
    .execute(&state.db)
    .await?;

    tracing::info!(%email, source = %body.source, "newsletter subscribe");

    // E-mail de confirmation (échec d'envoi journalisé, ne bloque pas l'inscription).
    let changelog_url =
        std::env::var("CORTEN_APP_CONSOLE_URL").unwrap_or_else(|_| "http://localhost:3000".into());
    let confirmation = Email {
        to: email.clone(),
        subject: String::from("Subscription confirmed / Inscription confirmée — Corten Releases"),
        html: corten_envelope(
            "Subscription confirmed / Inscription confirmée",
            &subscribe_email_html(&email, &format!("{changelog_url}/changelog")),
        ),
    };
    if let Err(e) = state.mailer.send(&confirmation).await {
        tracing::error!(%email, error = ?e, "newsletter confirmation email failed");
    }

    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::from(SubscribeResult {
            email,
            subscribed: true,
        })),
    ))
}

// ---------------------------------------------------------------------------
// Annonce de release à tous les abonnés actifs
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct AnnounceRequest {
    /// Titre de l'annonce (ex. "v1.1.0 — Edge Functions & Cron Jobs").
    pub title: String,
    /// Corps de l'annonce (texte, quelques lignes).
    #[serde(default)]
    pub body: String,
    /// URL du release ou du changelog.
    #[serde(default)]
    pub url: String,
}

#[derive(Debug, Serialize)]
pub struct AnnounceResult {
    pub subscribers: usize,
    pub sent: usize,
    pub failed: usize,
}

/// Authentification de l'annonce : JWT console **ou** clé d'automatisation
/// (en-tête `X-Announce-Key` comparé à `CORTEN_NEWSLETTER_ANNOUNCE_KEY`).
async fn authorize_announce(announce_key: Option<&str>) -> Result<(), ApiError> {
    let expected = std::env::var("CORTEN_NEWSLETTER_ANNOUNCE_KEY").ok();
    if let (Some(expected), Some(provided)) = (expected, announce_key) {
        if !expected.is_empty() && expected == provided {
            return Ok(());
        }
    }
    Err(ApiError::Unauthorized)
}

fn announce_email_html(body_text: &str, url: &str) -> String {
    let intro = format!(
        "<p style=\"font-family:'Inter',Helvetica,Arial,sans-serif;font-size:14px;color:#dec0b8;line-height:22px;margin:0 0 8px 0;\">A new Corten release just shipped / Une nouvelle release Corten vient de sortir :</p>\
<p style=\"font-family:'Inter',Helvetica,Arial,sans-serif;font-size:14px;color:#F4F4F6;line-height:22px;margin:0 0 8px 0;white-space:pre-line;\">{body_text}</p>"
    );
    let button = corten_button("View Release Notes / Voir les notes de version", url);
    format!("{intro}{button}")
}

/// POST /newsletter/announce — envoie l'annonce d'une release à tous les
/// abonnés actifs. Auth : JWT console OU `X-Announce-Key`.
pub async fn announce(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<AnnounceRequest>,
) -> Result<Json<ApiResponse<AnnounceResult>>, ApiError> {
    let announce_key = headers.get("X-Announce-Key").and_then(|v| v.to_str().ok());
    authorize_announce(announce_key).await?;

    let title = body.title.trim().to_string();
    if title.is_empty() {
        return Err(ApiError::BadRequest("title cannot be empty".into()));
    }

    let rows: Vec<String> = sqlx::query_scalar!(
        "SELECT email FROM newsletter_subscribers WHERE unsubscribed_at IS NULL"
    )
    .fetch_all(&state.db)
    .await?;

    let url = if body.url.is_empty() {
        std::env::var("CORTEN_APP_CONSOLE_URL")
            .map(|base| format!("{base}/changelog"))
            .unwrap_or_else(|_| "http://localhost:3000/changelog".into())
    } else {
        body.url.clone()
    };

    let html = announce_email_html(&body.body, &url);

    let mut sent = 0usize;
    let mut failed = 0usize;
    for row in &rows {
        let mail = Email {
            to: row.clone(),
            subject: title.clone(),
            html: html.clone(),
        };
        match state.mailer.send(&mail).await {
            Ok(()) => sent += 1,
            Err(e) => {
                failed += 1;
                tracing::error!(to = %row, error = ?e, "newsletter announce failed");
            }
        }
    }

    tracing::info!(sent, failed, "newsletter release announcement dispatched");

    Ok(Json(ApiResponse::from(AnnounceResult {
        subscribers: rows.len(),
        sent,
        failed,
    })))
}
