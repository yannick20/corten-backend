//! In-App Messaging (V2) : campagnes ciblées affichées dans l'app du user
//! final — cartes/bannières/modales déclenchées par événement data ou
//! app_open, **sans permission notifications**.
//!
//! Fonctionnement :
//! - Le développeur crée des campagnes en console (contenu JSONB +
//!   déclencheur + audience + plafond de fréquence).
//! - Le SDK appelle `GET /v1/inapp` au déclencheur (app_open, ou après un
//!   événement data) avec le JWT utilisateur : le serveur renvoie les
//!   campagnes actives qui ciblent ce user et respectent le plafond, et
//!   enregistre l'impression.
//! - `POST /v1/inapp/track` marque le clic (stats console).
//! - Écriture data → `fire_for_doc` : événement `event:{collection}:{op}`
//!   évalué côté serveur (audience résolue par user_id du document).

use crate::gateway::RequireConsole;
use crate::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::{ApiError, ApiResponse};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Sélection côté user (data-plane)
// ---------------------------------------------------------------------------

/// GET /v1/inapp — campagnes actives visibles par ce user (JWT requis).
/// Enregistre une impression pour chaque campagne renvoyée.
pub async fn list_messages(
    State(state): State<AppState>,
    Extension(ctx): Extension<crate::gateway::RequireAuth>,
) -> Result<Json<ApiResponse<Vec<serde_json::Value>>>, ApiError> {
    let ctx = ctx.0;
    let Some(user_id) = ctx.user_id else {
        return Err(ApiError::Unauthorized);
    };
    let db = state.project_db(ctx.project_id);

    let campaigns = sqlx::query!(
        r#"
        SELECT id, name, trigger, audience, content, frequency_cap
        FROM inapp_campaigns
        WHERE project_id = $1 AND active = true
        ORDER BY created_at DESC
        "#,
        ctx.project_id,
    )
    .fetch_all(db)
    .await?;

    let mut out = Vec::new();
    for c in campaigns {
        // Audience : all, ou user_ids explicite.
        let audience_all = c
            .audience
            .get("all")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let targeted = audience_all
            || c.audience
                .get("user_ids")
                .and_then(|v| v.as_array())
                .map(|ids| ids.iter().any(|v| v.as_str() == Some(&user_id.to_string())))
                .unwrap_or(false);
        if !targeted {
            continue;
        }

        // Plafond de fréquence (0 = illimité).
        if c.frequency_cap > 0 {
            let seen: Option<i32> = sqlx::query_scalar!(
                r#"
                SELECT impression_count AS "n!" FROM inapp_impressions
                WHERE campaign_id = $1 AND user_id = $2
                "#,
                c.id,
                user_id,
            )
            .fetch_optional(db)
            .await?;
            if seen.unwrap_or(0) >= c.frequency_cap {
                continue;
            }
        }

        // Impression (upsert compteur).
        sqlx::query!(
            r#"
            INSERT INTO inapp_impressions (id, project_id, campaign_id, user_id)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (campaign_id, user_id) DO UPDATE SET
                impression_count = inapp_impressions.impression_count + 1,
                last_seen_at = now()
            "#,
            Uuid::now_v7(),
            ctx.project_id,
            c.id,
            user_id,
        )
        .execute(db)
        .await?;

        out.push(serde_json::json!({
            "id": c.id,
            "name": c.name,
            "trigger": c.trigger,
            "content": c.content,
        }));
    }

    Ok(Json(ApiResponse::from(out)))
}

#[derive(Debug, serde::Deserialize)]
pub struct TrackClick {
    pub campaign_id: Uuid,
}

/// POST /v1/inapp/track — marque le clic sur une campagne (JWT utilisateur).
pub async fn track_click(
    State(state): State<AppState>,
    Extension(ctx): Extension<crate::gateway::RequireAuth>,
    Json(body): Json<TrackClick>,
) -> Result<StatusCode, ApiError> {
    let ctx = ctx.0;
    let Some(user_id) = ctx.user_id else {
        return Err(ApiError::Unauthorized);
    };
    let db = state.project_db(ctx.project_id);
    let r = sqlx::query!(
        r#"
        UPDATE inapp_impressions SET clicked = true
        WHERE campaign_id = $1 AND user_id = $2 AND project_id = $3
        "#,
        body.campaign_id,
        user_id,
        ctx.project_id,
    )
    .execute(db)
    .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::NotFound("impression".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Déclenchement événement data : impression "push" pour le propriétaire
// (campagnes trigger.type = "event"). Le SDK les récupérera au prochain
// GET /v1/inapp — le compteur est pré-incrémenté pour réserver l'affichage.
// ---------------------------------------------------------------------------

pub async fn fire_for_doc(
    db: &sqlx::PgPool,
    project_id: Uuid,
    collection: &str,
    op: &str,
    owner_id: Option<Uuid>,
) {
    let Some(owner_id) = owner_id else {
        return;
    };
    let Ok(campaigns) = sqlx::query!(
        r#"
        SELECT id, frequency_cap FROM inapp_campaigns
        WHERE project_id = $1 AND active = true
          AND trigger->>'type' = 'event'
          AND trigger->>'collection' = $2
          AND (trigger->>'op' = $3 OR trigger->>'op' IS NULL)
        "#,
        project_id,
        collection,
        op,
    )
    .fetch_all(db)
    .await
    else {
        return;
    };
    for c in campaigns {
        // Réserver l'affichage si le plafond n'est pas atteint.
        if c.frequency_cap > 0 {
            let seen: Option<i32> = sqlx::query_scalar!(
                "SELECT impression_count AS \"n!\" FROM inapp_impressions WHERE campaign_id = $1 AND user_id = $2",
                c.id,
                owner_id,
            )
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
            if seen.unwrap_or(0) >= c.frequency_cap {
                continue;
            }
        }
        let _ = sqlx::query!(
            r#"
            INSERT INTO inapp_impressions (id, project_id, campaign_id, user_id)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (campaign_id, user_id) DO UPDATE SET
                impression_count = inapp_impressions.impression_count + 1,
                last_seen_at = now()
            "#,
            Uuid::now_v7(),
            project_id,
            c.id,
            owner_id,
        )
        .execute(db)
        .await;
    }
}

// ---------------------------------------------------------------------------
// Console CRUD
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Serialize)]
pub struct CampaignDto {
    pub id: Uuid,
    pub name: String,
    pub trigger: serde_json::Value,
    pub audience: serde_json::Value,
    pub content: serde_json::Value,
    pub frequency_cap: i32,
    pub active: bool,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Stats agrégées : impressions/clics uniques.
    pub impressions: i64,
    pub clicks: i64,
}

async fn owned(state: &AppState, ctx: &RequireConsole, project: &str) -> Result<Uuid, ApiError> {
    let mut params = std::collections::HashMap::new();
    params.insert("project".to_string(), project.to_string());
    crate::console::security_rules::owned_project(state, ctx, &params).await
}

/// GET /console/inapp?project={id} — campagnes + stats.
pub async fn list_campaigns(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<Vec<CampaignDto>>>, ApiError> {
    let project = owned(
        &state,
        &ctx,
        params.get("project").map(String::as_str).unwrap_or(""),
    )
    .await?;
    let db = state.project_db(project);
    let rows = sqlx::query!(
        r#"
        SELECT c.id, c.name, c.trigger, c.audience, c.content, c.frequency_cap,
               c.active, c.created_at,
               (SELECT count(*)::BIGINT FROM inapp_impressions i WHERE i.campaign_id = c.id)
                   AS "impressions!: i64",
               (SELECT count(*)::BIGINT FROM inapp_impressions i WHERE i.campaign_id = c.id AND i.clicked)
                   AS "clicks!: i64"
        FROM inapp_campaigns c
        WHERE c.project_id = $1
        ORDER BY c.created_at DESC
        "#,
        project,
    )
    .fetch_all(db)
    .await?;
    let items: Vec<CampaignDto> = rows
        .into_iter()
        .map(|r| CampaignDto {
            id: r.id,
            name: r.name,
            trigger: r.trigger,
            audience: r.audience,
            content: r.content,
            frequency_cap: r.frequency_cap,
            active: r.active,
            created_at: r.created_at,
            impressions: r.impressions,
            clicks: r.clicks,
        })
        .collect();
    Ok(Json(ApiResponse::from(items)))
}

#[derive(Debug, serde::Deserialize)]
pub struct CreateCampaign {
    pub name: String,
    /// {"type":"app_open"} ou {"type":"event","collection":"orders","op":"created"}
    pub trigger: serde_json::Value,
    /// {"all":true} ou {"user_ids":["…"]}
    pub audience: serde_json::Value,
    /// {title, body, cta_label?, cta_url?, layout?}
    pub content: serde_json::Value,
    pub frequency_cap: Option<i32>,
}

/// POST /console/inapp?project={id}
pub async fn create_campaign(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
    Json(body): Json<CreateCampaign>,
) -> Result<(StatusCode, Json<ApiResponse<CampaignDto>>), ApiError> {
    let project = owned(
        &state,
        &ctx,
        params.get("project").map(String::as_str).unwrap_or(""),
    )
    .await?;
    if body.name.trim().is_empty() {
        return Err(ApiError::BadRequest("name required".into()));
    }
    let ttype = body
        .trigger
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !matches!(ttype, "app_open" | "event") {
        return Err(ApiError::BadRequest(
            "trigger.type must be app_open or event".into(),
        ));
    }
    if ttype == "event"
        && body
            .trigger
            .get("collection")
            .and_then(|v| v.as_str())
            .is_none()
    {
        return Err(ApiError::BadRequest(
            "event trigger requires collection".into(),
        ));
    }
    if body.content.get("title").and_then(|v| v.as_str()).is_none()
        || body.content.get("body").and_then(|v| v.as_str()).is_none()
    {
        return Err(ApiError::BadRequest(
            "content requires title and body".into(),
        ));
    }

    let db = state.project_db(project);
    let id = Uuid::now_v7();
    sqlx::query!(
        r#"
        INSERT INTO inapp_campaigns (id, project_id, name, trigger, audience, content, frequency_cap)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        "#,
        id,
        project,
        body.name.trim(),
        body.trigger,
        body.audience,
        body.content,
        body.frequency_cap.unwrap_or(1),
    )
    .execute(db)
    .await?;

    crate::console::audit::record(
        &state.db,
        Some(ctx.0.developer_id()),
        Some(project),
        crate::console::audit::actions::WEBHOOK_ENDPOINT_CREATED, // même famille : création de campagne
        &format!("inapp:{id}"),
        "",
        true,
        serde_json::json!({ "name": body.name, "trigger": body.trigger }),
    )
    .await;

    let dto = CampaignDto {
        id,
        name: body.name.trim().to_string(),
        trigger: body.trigger,
        audience: body.audience,
        content: body.content,
        frequency_cap: body.frequency_cap.unwrap_or(1),
        active: true,
        created_at: chrono::Utc::now(),
        impressions: 0,
        clicks: 0,
    };
    Ok((StatusCode::CREATED, Json(ApiResponse::from(dto))))
}

/// DELETE /console/inapp/{id}?project={id}
pub async fn delete_campaign(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<StatusCode, ApiError> {
    let project = owned(
        &state,
        &ctx,
        params.get("project").map(String::as_str).unwrap_or(""),
    )
    .await?;
    let db = state.project_db(project);
    let r = sqlx::query!(
        "DELETE FROM inapp_campaigns WHERE id = $1 AND project_id = $2",
        id,
        project,
    )
    .execute(db)
    .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::NotFound("campaign".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, serde::Deserialize)]
pub struct ToggleCampaign {
    pub active: bool,
}

/// POST /console/inapp/{id}/toggle?project={id} — activer/pause.
pub async fn toggle_campaign(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
    Json(body): Json<ToggleCampaign>,
) -> Result<StatusCode, ApiError> {
    let project = owned(
        &state,
        &ctx,
        params.get("project").map(String::as_str).unwrap_or(""),
    )
    .await?;
    let db = state.project_db(project);
    let r = sqlx::query!(
        "UPDATE inapp_campaigns SET active = $2 WHERE id = $1 AND project_id = $3",
        id,
        body.active,
        project,
    )
    .execute(db)
    .await?;
    if r.rows_affected() == 0 {
        return Err(ApiError::NotFound("campaign".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}
