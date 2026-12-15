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

/// Envoie un e-mail via le Mailer existant (API Resend —
/// `CORTEN_RESEND_API_KEY` ; mode journal sans clé, jamais bloquant).
/// Le corps est enveloppé dans le template de marque Corten.
pub async fn send_email(to: &str, subject: &str, body_text: &str) {
    // Paragraphes simples → HTML (double retour = paragraphe).
    let html_body = body_text
        .split("\n\n")
        .map(|p| {
            format!(
                "<p style=\"margin:0 0 12px\">{}</p>",
                p.replace('\n', "<br>")
            )
        })
        .collect::<String>();
    let email = crate::mailer::Email {
        to: to.to_string(),
        subject: subject.to_string(),
        html: crate::mailer::corten_envelope(subject, &html_body),
    };
    if let Err(e) = crate::mailer::Mailer::from_config().send(&email).await {
        tracing::error!(to, subject, error = %e, "quota alert email failed");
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
