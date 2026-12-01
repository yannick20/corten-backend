//! Déclencheurs de push par règle (cahier §2.5 : « déclenchement par
//! règles — ex. nouveau message dans une conversation »).
//!
//! Le développeur configure, PAR COLLECTION, un déclencheur (console) :
//! événement (`created` | `updated` | `any`) + templates de titre/corps.
//! À chaque écriture DATA correspondante, un job `push_jobs` avec
//! `source='rule'` est déposé pour le PROPRIÉTAIRE du document — le
//! dispatcher existant (SKIP LOCKED, retry, purge) fait le reste.
//!
//! Cas spécial du cahier des charges : la pseudo-collection
//! `conversations` déclenche un push pour les PARTICIPANTS (hors
//! émetteur) à chaque nouveau message.
//!
//! Templates : `{{champ}}` (données du document), `{{doc_id}}`,
//! `{{collection}}` — substitution simple, sans dépendance externe.

use crate::gateway::RequireConsole;
use crate::AppState;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::push::UpsertPushTrigger;
use corten_core::{ApiError, ApiResponse};
use serde::Serialize;
use uuid::Uuid;

#[derive(Debug, Serialize)]
pub struct TriggerDto {
    pub collection: String,
    pub event: String,
    pub title_template: String,
    pub body_template: String,
    pub enabled: bool,
}

/// GET /console/push/triggers?project={id} — déclencheurs du projet.
pub async fn list_triggers(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<Vec<TriggerDto>>>, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    let triggers = sqlx::query!(
        r#"
        SELECT collection, event, title_template, body_template, enabled
        FROM push_triggers WHERE project_id = $1 ORDER BY collection
        "#,
        project_id,
    )
    .fetch_all(&state.db)
    .await?
    .into_iter()
    .map(|t| TriggerDto {
        collection: t.collection,
        event: t.event,
        title_template: t.title_template,
        body_template: t.body_template,
        enabled: t.enabled,
    })
    .collect::<Vec<TriggerDto>>();

    Ok(Json(ApiResponse::<Vec<TriggerDto>>::from(triggers)))
}

/// PUT /console/push/triggers?project={id} — crée ou remplace le
/// déclencheur d'une collection.
pub async fn set_trigger(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Query(params): Query<std::collections::HashMap<String, String>>,
    Json(body): Json<UpsertPushTrigger>,
) -> Result<StatusCode, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    if body.title_template.trim().is_empty() || body.body_template.trim().is_empty() {
        return Err(ApiError::BadRequest("templates cannot be empty".into()));
    }
    let event = body.event.as_str();
    if !matches!(event, "created" | "updated" | "any") {
        return Err(ApiError::BadRequest(
            "event must be created, updated or any".into(),
        ));
    }
    // La pseudo-collection conversations est réservée au messagerie :
    // même validation de nom que les règles de sécurité.
    if body.collection.is_empty()
        || !body
            .collection
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ApiError::BadRequest("invalid collection name".into()));
    }

    sqlx::query!(
        r#"
        INSERT INTO push_triggers
            (id, project_id, collection, event, title_template, body_template)
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (project_id, collection) DO UPDATE SET
            event = EXCLUDED.event,
            title_template = EXCLUDED.title_template,
            body_template = EXCLUDED.body_template,
            enabled = true,
            updated_at = now()
        "#,
        Uuid::now_v7(),
        project_id,
        body.collection,
        event,
        body.title_template,
        body.body_template,
    )
    .execute(&state.db)
    .await?;

    tracing::info!(project = %project_id, collection = %body.collection, "push trigger updated");

    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /console/push/triggers?project={id}&collection={name}.
pub async fn delete_trigger(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<StatusCode, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    let Some(collection) = params.get("collection") else {
        return Err(ApiError::BadRequest(
            "missing `collection` parameter".into(),
        ));
    };

    let result = sqlx::query!(
        "DELETE FROM push_triggers WHERE project_id = $1 AND collection = $2",
        project_id,
        collection,
    )
    .execute(&state.db)
    .await?;

    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound("trigger".into()));
    }

    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Déclenchement (appelé par DATA et MESSAGING)
// ---------------------------------------------------------------------------

/// Charge le déclencheur actif d'une collection (si l'événement correspond).
async fn load_trigger(
    db: &sqlx::PgPool,
    project_id: Uuid,
    collection: &str,
    event: &str,
) -> Result<Option<(String, String)>, ApiError> {
    Ok(sqlx::query!(
        r#"
            SELECT title_template, body_template
            FROM push_triggers
            WHERE project_id = $1 AND collection = $2 AND enabled
              AND (event = 'any' OR event = $3)
            "#,
        project_id,
        collection,
        event,
    )
    .fetch_optional(db)
    .await?
    .map(|t| (t.title_template, t.body_template)))
}

/// Dépose un job `source='rule'` pour un utilisateur (best-effort : un
/// échec ne fait JAMAIS échouer l'écriture à l'origine du déclenchement).
async fn enqueue_rule_job(
    db: &sqlx::PgPool,
    project_id: Uuid,
    user_id: Uuid,
    title: &str,
    body: &str,
) -> Result<(), ApiError> {
    sqlx::query!(
        r#"
        INSERT INTO push_jobs (id, project_id, user_id, source, title, body, data)
        VALUES ($1, $2, $3, 'rule', $4, $5, '{}'::jsonb)
        "#,
        Uuid::now_v7(),
        project_id,
        user_id,
        title,
        body,
    )
    .execute(db)
    .await?;
    Ok(())
}

/// Déclenchement DATA : document créé/modifié → push au propriétaire.
/// Appelé après le commit de l'écriture ; erreur loggée, jamais propagée.
pub async fn fire_for_doc(
    db: &sqlx::PgPool,
    project_id: Uuid,
    collection: &str,
    event: &str, // created | updated
    owner_id: Option<Uuid>,
    doc_id: Uuid,
    data: &serde_json::Value,
) {
    let Some(owner_id) = owner_id else {
        return; // doc système sans owner : personne à notifier
    };
    let Ok(Some((title_tpl, body_tpl))) = load_trigger(db, project_id, collection, event).await
    else {
        return; // pas de déclencheur : no-op silencieux (cas nominal)
    };

    let vars = TemplateVars {
        doc_id,
        collection,
        data,
    };
    let title = render(&title_tpl, &vars);
    let body = render(&body_tpl, &vars);

    if let Err(e) = enqueue_rule_job(db, project_id, owner_id, &title, &body).await {
        tracing::error!(error = ?e, project = %project_id, "rule push enqueue failed (write stays committed)");
    }
}

/// Déclenchement MESSAGING (pseudo-collection `conversations`) : nouveau
/// message → push à tous les participants SAUF l'émetteur. La clé de
/// lecture est `data` du message (ex. `{{text}}`).
pub async fn fire_for_message(
    db: &sqlx::PgPool,
    project_id: Uuid,
    conversation_id: Uuid,
    sender_id: Uuid,
    participants: &[Uuid],
    message_data: &serde_json::Value,
) {
    let Ok(Some((title_tpl, body_tpl))) =
        load_trigger(db, project_id, "conversations", "created").await
    else {
        return;
    };

    let vars = TemplateVars {
        doc_id: conversation_id,
        collection: "conversations",
        data: message_data,
    };
    let title = render(&title_tpl, &vars);
    let body = render(&body_tpl, &vars);

    for user_id in participants.iter().filter(|u| **u != sender_id) {
        if let Err(e) = enqueue_rule_job(db, project_id, *user_id, &title, &body).await {
            tracing::error!(error = ?e, project = %project_id, "rule push (message) enqueue failed");
        }
    }
}

struct TemplateVars<'a> {
    doc_id: Uuid,
    collection: &'a str,
    data: &'a serde_json::Value,
}

/// Substitution `{{var}}` : champs du document (ex. `{{title}}`),
/// `{{doc_id}}`, `{{collection}}`. Une variable inconnue reste telle
/// quelle (pas d'erreur — un template imparfait ne casse pas le push).
fn render(template: &str, vars: &TemplateVars) -> String {
    let mut out = template.to_string();
    for token in extract_tokens(template) {
        let value = match token.as_str() {
            "doc_id" => Some(vars.doc_id.to_string()),
            "collection" => Some(vars.collection.to_string()),
            field => {
                // Champ direct, puis chemin imbriqué ({{user/name}} → /user/name).
                let found = vars
                    .data
                    .get(field)
                    .or_else(|| vars.data.pointer(&format!("/{token}")));
                found.map(|v| match v {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
            }
        };
        if let Some(value) = value {
            out = out.replace(&format!("{{{{{token}}}}}"), &value);
        }
    }
    out
}

/// Extrait les tokens `{{...}}` uniques d'un template.
fn extract_tokens(template: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let Some(end) = rest[start + 2..].find("}}") else {
            break;
        };
        let token = rest[start + 2..start + 2 + end].trim().to_string();
        if !token.is_empty() && !tokens.contains(&token) {
            tokens.push(token);
        }
        rest = &rest[start + 2 + end + 2..];
    }
    tokens
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn vars(data: serde_json::Value) -> TemplateVars<'static> {
        TemplateVars {
            doc_id: Uuid::nil(),
            collection: "todos",
            data: Box::leak(Box::new(data)),
        }
    }

    #[test]
    fn render_doc_fields_and_meta() {
        let v = vars(json!({ "title": "Ma tâche", "done": false }));
        assert_eq!(render("{{title}} terminée", &v), "Ma tâche terminée");
        assert_eq!(render("coll={{collection}}", &v), "coll=todos");
        assert_eq!(render("id={{doc_id}}", &v), format!("id={}", Uuid::nil()));
        assert_eq!(render("done={{done}}", &v), "done=false");
    }

    #[test]
    fn render_nested_field_via_pointer() {
        let v = vars(json!({ "user": { "name": "Aline" } }));
        assert_eq!(render("Bonjour {{user/name}}", &v), "Bonjour Aline");
    }

    #[test]
    fn unknown_token_left_as_is() {
        let v = vars(json!({}));
        assert_eq!(render("Hello {{missing}}", &v), "Hello {{missing}}");
    }

    #[test]
    fn duplicate_tokens_rendered_once_each_occurrence() {
        let v = vars(json!({ "x": "y" }));
        assert_eq!(render("{{x}}-{{x}}-{{x}}", &v), "y-y-y");
    }
}
