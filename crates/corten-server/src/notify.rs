//! Notifications sortantes : e-mails SMTP (alertes de quota, reçus de
//! paiement) + webhooks de service (quota.alert).
//!
//! Config e-mail (toutes absentes → mode journal : l'e-mail est tracé,
//! pas envoyé — utile en dev et self-hosted minimal) :
//!   - `CORTEN_SMTP_HOST` / `CORTEN_SMTP_PORT` (défaut 587)
//!   - `CORTEN_SMTP_USER` / `CORTEN_SMTP_PASS`
//!   - `CORTEN_EMAIL_FROM` (défaut `no-reply@corten.io`)

use sqlx::PgPool;
use uuid::Uuid;

struct SmtpConfig {
    host: String,
    port: u16,
    user: Option<String>,
    pass: Option<String>,
    from: String,
}

fn smtp_config() -> Option<SmtpConfig> {
    let host = std::env::var("CORTEN_SMTP_HOST")
        .ok()
        .filter(|h| !h.is_empty())?;
    Some(SmtpConfig {
        host,
        port: std::env::var("CORTEN_SMTP_PORT")
            .ok()
            .and_then(|p| p.parse().ok())
            .unwrap_or(587),
        user: std::env::var("CORTEN_SMTP_USER")
            .ok()
            .filter(|u| !u.is_empty()),
        pass: std::env::var("CORTEN_SMTP_PASS")
            .ok()
            .filter(|p| !p.is_empty()),
        from: std::env::var("CORTEN_EMAIL_FROM")
            .ok()
            .filter(|f| !f.is_empty())
            .unwrap_or_else(|| "no-reply@corten.io".into()),
    })
}

/// Envoie un e-mail texte simple. Sans config SMTP : trace le contenu
/// (mode journal) et retourne — la notification n'est jamais bloquante.
pub async fn send_email(to: &str, subject: &str, body: &str) {
    let Some(cfg) = smtp_config() else {
        tracing::info!(
            to,
            subject,
            "email (journal mode, no SMTP config): {}",
            body
        );
        return;
    };
    let Ok(to_mailbox) = to.parse::<lettre::message::Mailbox>() else {
        tracing::error!(to, "invalid recipient mailbox");
        return;
    };
    let Ok(from_mailbox) = cfg.from.parse::<lettre::message::Mailbox>() else {
        tracing::error!(from = %cfg.from, "invalid from mailbox");
        return;
    };
    let Ok(email) = lettre::Message::builder()
        .from(from_mailbox)
        .to(to_mailbox)
        .subject(subject)
        .body(body.to_string())
    else {
        tracing::error!(to, subject, "email build failed");
        return;
    };

    let Ok(mut builder) =
        lettre::AsyncSmtpTransport::<lettre::Tokio1Executor>::starttls_relay(&cfg.host)
    else {
        tracing::error!(host = %cfg.host, "invalid SMTP host");
        return;
    };
    builder = builder.port(cfg.port);
    if let (Some(user), Some(pass)) = (&cfg.user, &cfg.pass) {
        builder = builder.credentials(lettre::transport::smtp::authentication::Credentials::new(
            user.clone(),
            pass.clone(),
        ));
    }
    let mailer = builder.build();

    use lettre::AsyncTransport;
    match mailer.send(email).await {
        Ok(_) => tracing::info!(to, subject, "email sent"),
        Err(e) => tracing::error!(to, subject, error = %e, "email send failed"),
    }
}

/// Alerte « 80 % du quota quotidien » : e-mail au développeur + webhook
/// `quota.alert` sur les endpoints du projet (signés, même canal que les
/// webhooks data).
pub async fn send_quota_alert(
    db: &PgPool,
    project_id: Uuid,
    resource: &str,
    used: i64,
    max: i64,
    period: chrono::NaiveDate,
) {
    // Email + nom du projet (la base globale porte developers/projects).
    let row = sqlx::query!(
        r#"
        SELECT p.name AS project_name, d.email
        FROM projects p JOIN developers d ON d.id = p.developer_id
        WHERE p.id = $1
        "#,
        project_id,
    )
    .fetch_optional(db)
    .await;

    let Ok(Some(info)) = row else {
        tracing::error!(project = %project_id, "quota alert: project/developer not found");
        return;
    };

    let subject = format!(
        "[Corten] Alerte quota — projet « {} » à 80 %",
        info.project_name
    );
    let body = format!(
        "Bonjour,\n\n\
         Le projet « {name} » a atteint {pct} % de son quota quotidien {resource}.\n\n\
         Utilisé : {used} / {max} {resource}\n\
         Période : {period} (reset à minuit UTC)\n\n\
         Vous pouvez surveiller vos quotas dans la console : Console → Usage & Quotas.\n\
         Pour augmenter votre plafond : passez au plan Business (10 000 000 req/jour).\n\n\
         — Corten, le BaaS temps réel forgé en Rust",
        name = info.project_name,
        pct = (used * 100 / max.max(1)),
        resource = resource,
        used = used,
        max = max,
        period = period,
    );
    send_email(&info.email, &subject, &body).await;

    // Webhooks : endpoints actifs du projet (même table/livraisons que les
    // webhooks data ; signature calculée par le dispatcher à l'envoi).
    let endpoints = sqlx::query!(
        r#"
        SELECT id, url, events FROM webhook_endpoints
        WHERE project_id = $1 AND active = true
        "#,
        project_id,
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();

    let event = "quota.alert".to_string();
    let payload = serde_json::json!({
        "event": event,
        "project_id": project_id,
        "data": {
            "resource": resource,
            "used": used,
            "max": max,
            "percent": used * 100 / max.max(1),
            "period": period.to_string(),
        },
    });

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
        if !(events.iter().any(|e| e == "*" || e == &event)) {
            continue;
        }
        let _ = sqlx::query!(
            r#"
            INSERT INTO webhook_deliveries (id, project_id, endpoint_id, event, payload)
            VALUES ($1, $2, $3, $4, $5)
            "#,
            Uuid::now_v7(),
            project_id,
            ep.id,
            event,
            payload,
        )
        .execute(db)
        .await;
    }
}
