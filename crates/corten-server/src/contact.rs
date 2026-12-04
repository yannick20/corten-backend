//! Formulaire de contact / Enterprise — endpoint public.
//!
//! `POST /contact/inquiry` : stocke la demande, génère un numéro de ticket
//! (`CRT-####`), notifie l'équipe commerciale par e-mail (Resend) et envoie
//! un accusé de réception à l'expéditeur.

use crate::mailer::{corten_button, corten_envelope, Email};
use crate::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use corten_core::{ApiError, ApiResponse};
use rand::Rng;
use serde::Deserialize;
use serde::Serialize;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct ContactInquiryRequest {
    /// enterprise | selfhosted | migration | security
    pub topic: String,
    pub full_name: String,
    pub work_email: String,
    pub company: String,
    #[serde(default)]
    pub scale: String,
    #[serde(default)]
    pub deployment: String,
    pub message: String,
    #[serde(default)]
    pub nda_requested: bool,
}

#[derive(Debug, Serialize)]
pub struct ContactInquiryResult {
    pub ticket_number: String,
    pub status: String,
}

fn generate_ticket_number() -> String {
    let num = rand::thread_rng().gen_range(1000..9999);
    format!("CRT-{num}")
}

fn contact_inbox() -> String {
    std::env::var("CORTEN_CONTACT_EMAIL").unwrap_or_else(|_| "enterprise@corten.dev".into())
}

fn contact_stub_text(en: &str) -> String {
    en.to_string()
}

fn valid_email(email: &str) -> bool {
    !email.is_empty() && !email.contains(char::is_whitespace) && email.contains('@')
}

/// POST /contact/inquiry — enregistre la demande et notifie les deux parties.
pub async fn submit_inquiry(
    State(state): State<AppState>,
    Json(body): Json<ContactInquiryRequest>,
) -> Result<(StatusCode, Json<ApiResponse<ContactInquiryResult>>), ApiError> {
    let full_name = body.full_name.trim().to_string();
    let work_email = body.work_email.trim().to_lowercase();
    let company = body.company.trim().to_string();
    let message = body.message.trim().to_string();

    if !valid_email(&work_email) {
        return Err(ApiError::BadRequest("invalid email".into()));
    }
    if full_name.is_empty() || company.is_empty() || message.is_empty() {
        return Err(ApiError::BadRequest(
            "full_name, company and message are required".into(),
        ));
    }
    if message.len() > 10_000 {
        return Err(ApiError::BadRequest("message too long".into()));
    }

    // Ticket unique (retry en cas de collision improbable).
    let mut ticket_number = generate_ticket_number();
    for _ in 0..5 {
        let exists = sqlx::query_scalar!(
            "SELECT 1 AS _exists FROM contact_inquiries WHERE ticket_number = $1",
            ticket_number,
        )
        .fetch_optional(&state.db)
        .await?;
        if exists.is_none() {
            break;
        }
        ticket_number = generate_ticket_number();
    }

    sqlx::query!(
        r#"
        INSERT INTO contact_inquiries
            (id, ticket_number, topic, full_name, work_email, company,
             scale, deployment, message, nda_requested)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        "#,
        Uuid::now_v7(),
        ticket_number,
        body.topic.trim(),
        full_name,
        work_email,
        company,
        body.scale.trim(),
        body.deployment.trim(),
        message,
        body.nda_requested,
    )
    .execute(&state.db)
    .await?;

    // 1. Notification interne à l'équipe (échec non bloquant).
    let team_html = corten_envelope(
        &format!("New Contact Inquiry — Ticket {ticket_number}"),
        &format!(
            r#"<table role="presentation" width="100%" cellpadding="4" cellspacing="0" style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:13px;color:#dec0b8;">
<tr><td style="color:#9A9AA4;">Topic</td><td style="color:#F4F4F6;">{}</td></tr>
<tr><td style="color:#9A9AA4;">Name</td><td style="color:#F4F4F6;">{full_name}</td></tr>
<tr><td style="color:#9A9AA4;">Email</td><td style="color:#F2A65A;">{work_email}</td></tr>
<tr><td style="color:#9A9AA4;">Company</td><td style="color:#F4F4F6;">{company}</td></tr>
<tr><td style="color:#9A9AA4;">Scale</td><td style="color:#F4F4F6;">{}</td></tr>
<tr><td style="color:#9A9AA4;">Deployment</td><td style="color:#F4F4F6;">{}</td></tr>
<tr><td style="color:#9A9AA4;">NDA</td><td style="color:#F4F4F6;">{}</td></tr>
<tr><td style="vertical-align:top;color:#9A9AA4;">Message</td><td style="color:#F4F4F6;">{}</td></tr>
</table>"#,
            body.topic,
            body.scale,
            body.deployment,
            if body.nda_requested {
                "Requested"
            } else {
                "—"
            },
            message,
        ),
    );
    let _ = state
        .mailer
        .send(&Email {
            to: contact_inbox(),
            subject: format!(
                "[Corten] Ticket {ticket_number} — {full_name} ({})",
                body.topic
            ),
            html: team_html,
        })
        .await;

    // 2. Accusé de réception à l'expéditeur.
    let ack_body = format!(
        r#"<p style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:14px;color:#dec0b8;line-height:22px;margin:0 0 8px 0;">Hello {full_name}, / Bonjour {full_name},</p>
<p style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:14px;color:#dec0b8;line-height:22px;margin:0 0 8px 0;">{} <strong style="color:#F2A65A;">{ticket_number}</strong> {} <strong style="color:#F4F4F6;">15 minutes</strong> {}</p>"#,
        contact_stub_text("your ticket"),
        contact_stub_text("has been created — our systems engineers respond within"),
        contact_stub_text("during business hours."),
    );
    let ack_button = corten_button("Corten Console", "https://app.corten.dev");
    let ack_html = corten_envelope(
        &format!("Ticket {ticket_number} received / Ticket {ticket_number} reçu"),
        &format!("{ack_body}{ack_button}"),
    );
    let _ = state
        .mailer
        .send(&Email {
            to: work_email.clone(),
            subject: format!(
                "[Corten] Ticket {ticket_number} — {}",
                contact_stub_text("inquiry received / demande reçue"),
            ),
            html: ack_html,
        })
        .await;

    tracing::info!(
        ticket = %ticket_number,
        topic = %body.topic,
        email = %work_email,
        "contact inquiry received"
    );

    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::from(ContactInquiryResult {
            ticket_number,
            status: String::from("new"),
        })),
    ))
}
