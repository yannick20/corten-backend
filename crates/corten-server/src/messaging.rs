//! Module MESSAGING (cahier §2.4) : conversations, messages persistés,
//! diffusion temps réel via le hub WebSocket existant, présence.
//!
//! Canal temps réel : `conv:{conversation_id}` — les abonnés au hub
//! reçoivent les nouveaux messages de leurs conversations instantanément
//! (réutilisation du hub DATA, même mécanique broadcast).
//!
//! Isolation : seuls les PARTICIPANTS d'une conversation y accèdent ;
//! tout filtré par project_id (règle d'or).

use crate::gateway::RequireAuth;
use crate::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::{ApiError, ApiResponse};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ConversationDto {
    pub id: Uuid,
    pub participants: serde_json::Value,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Deserialize)]
pub struct CreateConversation {
    /// Au moins 2 participants (users du projet).
    pub participants: Vec<Uuid>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct MessageDto {
    pub id: Uuid,
    pub conversation_id: Uuid,
    pub sender_id: Uuid,
    pub data: serde_json::Value,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Deserialize)]
pub struct SendMessage {
    pub data: serde_json::Value, // {texte, pièces jointes…}
}

// ---------------------------------------------------------------------------
// Conversations
// ---------------------------------------------------------------------------

/// POST /v1/conversations — crée une conversation entre participants du
/// projet. L'émetteur est ajouté automatiquement. Min 2 participants.
pub async fn create_conversation(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    Json(body): Json<CreateConversation>,
) -> Result<(StatusCode, Json<ApiResponse<ConversationDto>>), ApiError> {
    let ctx = ctx.0;
    let Some(user_id) = ctx.user_id else {
        return Err(ApiError::Unauthorized); // messaging = utilisateurs finaux
    };

    // Validation : >= 2 participants distincts.
    let mut participants = body.participants.clone();
    if !participants.contains(&user_id) {
        participants.push(user_id);
    }
    participants.sort();
    participants.dedup();
    if participants.len() < 2 {
        return Err(ApiError::BadRequest(
            "a conversation requires at least 2 distinct participants".into(),
        ));
    }

    // Tous les participants doivent exister dans le projet (isolation).
    let valid: Vec<Uuid> = sqlx::query!(
        "SELECT id FROM users WHERE project_id = $1 AND id = ANY($2)",
        ctx.project_id,
        &participants,
    )
    .fetch_all(state.project_db(ctx.project_id))
    .await?
    .into_iter()
    .map(|r| r.id)
    .collect();

    if valid.len() != participants.len() {
        return Err(ApiError::BadRequest(
            "some participants are not users of this project".into(),
        ));
    }

    let conv_id = Uuid::now_v7();
    let participants_json = serde_json::to_value(&participants)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("json: {e}")))?;

    let conv = sqlx::query!(
        r#"
        INSERT INTO conversations (id, project_id, participants)
        VALUES ($1, $2, $3)
        RETURNING id, participants, created_at
        "#,
        conv_id,
        ctx.project_id,
        participants_json,
    )
    .fetch_one(state.project_db(ctx.project_id))
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(ApiResponse::from(ConversationDto {
            id: conv.id,
            participants: conv.participants,
            created_at: conv.created_at,
        })),
    ))
}

/// GET /v1/conversations — les conversations où l'utilisateur participe.
pub async fn list_conversations(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
) -> Result<Json<ApiResponse<Vec<ConversationDto>>>, ApiError> {
    let ctx = ctx.0;
    let Some(user_id) = ctx.user_id else {
        return Err(ApiError::Unauthorized);
    };

    // participants JSONB contient l'id → opérateur @> (containment).
    let convs = sqlx::query_as!(
        ConversationDto,
        r#"
        SELECT id, participants, created_at
        FROM conversations
        WHERE project_id = $1 AND participants @> $2::jsonb
        ORDER BY created_at DESC
        "#,
        ctx.project_id,
        serde_json::json!([user_id]),
    )
    .fetch_all(state.project_db(ctx.project_id))
    .await?;

    Ok(Json(ApiResponse::from(convs)))
}

/// Vérifie que l'utilisateur est participant de la conversation.
async fn ensure_participant(
    db: &sqlx::PgPool,
    project_id: Uuid,
    conversation_id: Uuid,
    user_id: Uuid,
) -> Result<(), ApiError> {
    let ok = sqlx::query_scalar!(
        r#"
        SELECT EXISTS(
            SELECT 1 FROM conversations
            WHERE id = $1 AND project_id = $2
              AND participants @> $3::jsonb
        )
        "#,
        conversation_id,
        project_id,
        serde_json::json!([user_id]),
    )
    .fetch_one(db)
    .await?
    .unwrap_or(false);

    if !ok {
        // 404 (pas 403) : ne pas révéler l'existence d'une conversation
        // dont on ne fait pas partie.
        return Err(ApiError::NotFound("conversation".into()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Messages
// ---------------------------------------------------------------------------

/// POST /v1/conversations/{id}/messages — envoie un message : persisté +
/// diffusé temps réel aux participants (via LISTEN/NOTIFY → hub).
pub async fn send_message(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    Path(conversation_id): Path<Uuid>,
    Json(body): Json<SendMessage>,
) -> Result<(StatusCode, Json<ApiResponse<MessageDto>>), ApiError> {
    let ctx = ctx.0;
    let Some(user_id) = ctx.user_id else {
        return Err(ApiError::Unauthorized);
    };

    ensure_participant(
        state.project_db(ctx.project_id),
        ctx.project_id,
        conversation_id,
        user_id,
    )
    .await?;

    let msg_id = Uuid::now_v7();
    let row = sqlx::query!(
        r#"
        INSERT INTO messages (id, project_id, conversation_id, sender_id, data)
        VALUES ($1, $2, $3, $4, $5)
        RETURNING id, conversation_id, sender_id, data, created_at
        "#,
        msg_id,
        ctx.project_id,
        conversation_id,
        user_id,
        body.data,
    )
    .fetch_one(state.project_db(ctx.project_id))
    .await?;

    let dto = MessageDto {
        id: row.id,
        conversation_id: row.conversation_id,
        sender_id: row.sender_id,
        data: row.data,
        created_at: row.created_at,
    };

    // Diffusion temps réel : pg_notify → hub → participants abonnés au
    // canal conv:{id}. Payload avec la liste des participants pour que le
    // hub route vers eux.
    let participants_json = sqlx::query_scalar!(
        "SELECT participants FROM conversations WHERE id = $1",
        conversation_id,
    )
    .fetch_one(state.project_db(ctx.project_id))
    .await?;

    // Liste typée pour le push par règle (participants hors émetteur) — cloud.
    #[cfg(not(feature = "self-hosted"))]
    let participants: Vec<Uuid> = participants_json
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().and_then(|s| s.parse().ok()))
                .collect()
        })
        .unwrap_or_default();

    let notify = serde_json::json!({
        "project_id": ctx.project_id,
        "collection": format!("conv:{conversation_id}"),
        "op": "message",
        "doc": dto,
        "participants": participants_json,
    });
    sqlx::query!("SELECT pg_notify('doc_change', $1)", notify.to_string())
        .execute(state.project_db(ctx.project_id))
        .await?;

    // Déclencheur de push « conversations » (cahier §2.5) : push aux
    // participants (hors émetteur), best-effort — cloud uniquement.
    #[cfg(not(feature = "self-hosted"))]
    crate::push::triggers::fire_for_message(
        state.project_db(ctx.project_id),
        ctx.project_id,
        conversation_id,
        user_id,
        &participants,
        &body.data,
    )
    .await;

    Ok((StatusCode::CREATED, Json(ApiResponse::from(dto))))
}

/// GET /v1/conversations/{id}/messages?limit=&before= — historique paginé
/// (du plus récent au plus ancien, pagination par before=<created_at>).
pub async fn list_messages(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    Path(conversation_id): Path<Uuid>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<Vec<MessageDto>>>, ApiError> {
    let ctx = ctx.0;
    let Some(user_id) = ctx.user_id else {
        return Err(ApiError::Unauthorized);
    };

    ensure_participant(
        state.project_db(ctx.project_id),
        ctx.project_id,
        conversation_id,
        user_id,
    )
    .await?;

    let params: Vec<(String, String)> = params.into_iter().collect();

    let limit: i64 = params
        .iter()
        .find(|(k, _)| k == "limit")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(50)
        .clamp(1, 200);

    // before : ISO timestamp — pagination curseur (messages plus anciens).
    let before: Option<chrono::DateTime<chrono::Utc>> = params
        .iter()
        .find(|(k, _)| k == "before")
        .and_then(|(_, v)| v.replace("%3A", ":").replace('+', " ").parse().ok());

    let msgs = if let Some(before) = before {
        sqlx::query_as!(
            MessageDto,
            r#"
            SELECT id, conversation_id, sender_id, data, created_at
            FROM messages
            WHERE conversation_id = $1 AND created_at < $2
            ORDER BY created_at DESC LIMIT $3
            "#,
            conversation_id,
            before,
            limit,
        )
        .fetch_all(state.project_db(ctx.project_id))
        .await?
    } else {
        sqlx::query_as!(
            MessageDto,
            r#"
            SELECT id, conversation_id, sender_id, data, created_at
            FROM messages
            WHERE conversation_id = $1
            ORDER BY created_at DESC LIMIT $2
            "#,
            conversation_id,
            limit,
        )
        .fetch_all(state.project_db(ctx.project_id))
        .await?
    };

    Ok(Json(ApiResponse::from(msgs)))
}

// ---------------------------------------------------------------------------
// Présence + accusés de réception (cahier §2.4)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct ReceiptDto {
    pub message_id: Uuid,
    pub user_id: Uuid,
    pub delivered_at: Option<chrono::DateTime<chrono::Utc>>,
    pub read_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// GET /v1/presence?user_ids=a,b,c — statut en ligne des utilisateurs du
/// projet (vérité du hub WebSocket, en mémoire V1 mono-instance).
pub async fn presence(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<Vec<PresenceDto>>>, ApiError> {
    let ctx = ctx.0;
    let Some(requested) = params.get("user_ids") else {
        return Err(ApiError::BadRequest("missing `user_ids` parameter".into()));
    };

    let ids: Vec<Uuid> = requested
        .split(',')
        .filter_map(|s| s.trim().parse().ok())
        .collect();
    if ids.is_empty() {
        return Err(ApiError::BadRequest(
            "no valid user id in `user_ids`".into(),
        ));
    }

    // Isolation : seuls les utilisateurs DU PROJET sont résolus — les ids
    // d'autres projets sont silencieusement ignorés (absents = offline).
    let known: Vec<Uuid> = sqlx::query!(
        "SELECT id FROM users WHERE project_id = $1 AND id = ANY($2)",
        ctx.project_id,
        &ids,
    )
    .fetch_all(state.project_db(ctx.project_id))
    .await?
    .into_iter()
    .map(|r| r.id)
    .collect();

    let online_map = crate::realtime::hub()
        .presence_of(ctx.project_id, &known)
        .await;

    let dtos = known
        .into_iter()
        .map(|user_id| PresenceDto {
            user_id,
            online: online_map.get(&user_id).copied().unwrap_or(false),
        })
        .collect::<Vec<PresenceDto>>();

    Ok(Json(ApiResponse::from(dtos)))
}

#[derive(Debug, Serialize)]
pub struct PresenceDto {
    pub user_id: Uuid,
    pub online: bool,
}

/// POST /v1/conversations/{id}/read — l'utilisateur marque la conversation
/// comme lue : `read_at` (+ `delivered_at` si absent) posés sur tous les
/// messages qui ne viennent pas de lui. Un événement temps réel
/// `receipt` est diffusé aux participants (op="receipt" sur conv:{id}).
pub async fn mark_read(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    Path(conversation_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let ctx = ctx.0;
    let Some(user_id) = ctx.user_id else {
        return Err(ApiError::Unauthorized);
    };

    ensure_participant(
        state.project_db(ctx.project_id),
        ctx.project_id,
        conversation_id,
        user_id,
    )
    .await?;

    // Marque lus tous les messages de la conversation non émis par soi.
    let marked = sqlx::query!(
        r#"
        INSERT INTO message_receipts (message_id, user_id, delivered_at, read_at)
        SELECT m.id, $2, now(), now()
        FROM messages m
        WHERE m.conversation_id = $1 AND m.sender_id != $2
        ON CONFLICT (message_id, user_id) DO UPDATE SET
            delivered_at = COALESCE(message_receipts.delivered_at, now()),
            read_at = now()
        RETURNING message_id
        "#,
        conversation_id,
        user_id,
    )
    .fetch_all(state.project_db(ctx.project_id))
    .await?;
    let count = marked.len() as i64;

    // Notification temps réel aux participants (op="receipt").
    let participants = sqlx::query_scalar!(
        "SELECT participants FROM conversations WHERE id = $1",
        conversation_id,
    )
    .fetch_one(state.project_db(ctx.project_id))
    .await?;

    let notify = serde_json::json!({
        "project_id": ctx.project_id,
        "collection": format!("conv:{conversation_id}"),
        "op": "receipt",
        "doc": {
            "user_id": user_id,
            "marked": count,
            "read_at": chrono::Utc::now(),
        },
        "participants": participants,
    });
    sqlx::query!("SELECT pg_notify('doc_change', $1)", notify.to_string())
        .execute(state.project_db(ctx.project_id))
        .await?;

    tracing::debug!(conv = %conversation_id, user = %user_id, marked = count, "conversation marked read");

    Ok(StatusCode::NO_CONTENT)
}

/// GET /v1/conversations/{id}/receipts — accusés de réception des messages
/// de l'ÉMETTEUR (qui a délivré/lu mes messages). Un participant ne voit
/// que les reçus de ses propres messages.
pub async fn list_receipts(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    Path(conversation_id): Path<Uuid>,
) -> Result<Json<ApiResponse<Vec<ReceiptDto>>>, ApiError> {
    let ctx = ctx.0;
    let Some(user_id) = ctx.user_id else {
        return Err(ApiError::Unauthorized);
    };

    ensure_participant(
        state.project_db(ctx.project_id),
        ctx.project_id,
        conversation_id,
        user_id,
    )
    .await?;

    let receipts = sqlx::query_as!(
        ReceiptDto,
        r#"
        SELECT r.message_id, r.user_id, r.delivered_at, r.read_at
        FROM message_receipts r
        JOIN messages m ON m.id = r.message_id
        WHERE m.conversation_id = $1 AND m.sender_id = $2
        ORDER BY m.created_at DESC
        "#,
        conversation_id,
        user_id,
    )
    .fetch_all(state.project_db(ctx.project_id))
    .await?;

    Ok(Json(ApiResponse::from(receipts)))
}
