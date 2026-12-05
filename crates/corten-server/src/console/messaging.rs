//! Messaging — vue console (niveau développeur, propriétaire du projet) :
//! conversations, messages récents et présence des users du projet.
//!
//! Le développeur console est le PROPRIÉTAIRE du projet : il peut auditer
//! les conversations et messages de ses collections de conversations
//! (contrairement à `/v1/*` où seul un participant accède — ROADMAP §7).

use crate::gateway::RequireConsole;
use crate::AppState;
use axum::extract::{Path, Query, State};
use axum::Extension;
use axum::Json;
use corten_core::{ApiError, ApiResponse};
use serde::Serialize;
use uuid::Uuid;

#[derive(Debug, Serialize)]
pub struct ConsoleConversationDto {
    pub id: Uuid,
    pub participants: serde_json::Value,
    pub messages: i64,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// GET /console/conversations?project={id} — conversations du projet avec
/// leur nombre de messages (100 plus récentes).
pub async fn list_console_conversations(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<Vec<ConsoleConversationDto>>>, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    let rows = sqlx::query!(
        r#"
        SELECT c.id, c.participants, c.created_at,
               (SELECT count(*) FROM messages m WHERE m.conversation_id = c.id) AS "messages!: i64"
        FROM conversations c
        WHERE c.project_id = $1
        ORDER BY c.created_at DESC
        LIMIT 100
        "#,
        project_id,
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(
        rows.into_iter()
            .map(|r| ConsoleConversationDto {
                id: r.id,
                participants: r.participants,
                messages: r.messages,
                created_at: r.created_at,
            })
            .collect::<Vec<_>>(),
    )))
}

#[derive(Debug, Serialize)]
pub struct ConsoleMessageDto {
    pub id: Uuid,
    pub sender_id: Uuid,
    pub data: serde_json::Value,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// GET /console/conversations/{id}/messages?project={id} — les 100 derniers
/// messages d'une conversation du projet (vue propriétaire).
pub async fn list_console_messages(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Path(conversation_id): Path<Uuid>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<Vec<ConsoleMessageDto>>>, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    // La conversation doit appartenir au projet (404 sinon — pas de fuite).
    let exists = sqlx::query_scalar!(
        r#"SELECT EXISTS(SELECT 1 FROM conversations WHERE id = $1 AND project_id = $2)"#,
        conversation_id,
        project_id,
    )
    .fetch_one(&state.db)
    .await?
    .unwrap_or(false);
    if !exists {
        return Err(ApiError::NotFound("conversation".into()));
    }

    let rows = sqlx::query!(
        r#"
        SELECT id, sender_id, data, created_at
        FROM messages
        WHERE conversation_id = $1
        ORDER BY created_at DESC
        LIMIT 100
        "#,
        conversation_id,
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(
        rows.into_iter()
            .map(|r| ConsoleMessageDto {
                id: r.id,
                sender_id: r.sender_id,
                data: r.data,
                created_at: r.created_at,
            })
            .collect::<Vec<_>>(),
    )))
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ConsolePresenceDto {
    pub user_id: Uuid,
    pub online: bool,
}

/// GET /console/presence?project={id} — présence de TOUS les users du
/// projet (vérité du hub WebSocket, en mémoire V1 mono-instance).
pub async fn list_console_presence(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Query(params): Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<Vec<ConsolePresenceDto>>>, ApiError> {
    let project_id = crate::console::security_rules::owned_project(&state, &ctx, &params).await?;

    let users = sqlx::query!("SELECT id FROM users WHERE project_id = $1", project_id)
        .fetch_all(&state.db)
        .await?;
    let ids: Vec<Uuid> = users.iter().map(|u| u.id).collect();

    let online_map = crate::realtime::hub().presence_of(project_id, &ids).await;

    Ok(Json(ApiResponse::from(
        ids.iter()
            .map(|id| ConsolePresenceDto {
                user_id: *id,
                online: online_map.get(id).copied().unwrap_or(false),
            })
            .collect::<Vec<_>>(),
    )))
}
