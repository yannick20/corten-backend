//! Web Push (VAPID + RFC 8291) : génération des clés par projet et envoi
//! réel vers les push services navigateurs.
//!
//! VAPID (RFC 8292) : paire ES256 P-256 **par projet**, générée
//! automatiquement au premier enregistrement Web — la clé publique est
//! servie au Service Worker du développeur, la privée reste chiffrée en
//! base (AES-GCM, clé projet — même mécanique que le reste).
//!
//! Payload : chiffré aes128gcm (RFC 8291) par la crate web-push.

use crate::AppState;
use axum::extract::State;
use axum::Extension;
use axum::Json;
use base64::Engine;
use corten_core::ApiError;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::SecretKey;
use web_push::*;

/// Contact de l'émetteur pour le jeton VAPID (`sub`, RFC 8292).
/// Configurable via `CORTEN_VAPID_SUBJECT` (mailto: ou https:).
fn vapid_subject() -> String {
    std::env::var("CORTEN_VAPID_SUBJECT")
        .ok()
        .filter(|s| s.starts_with("mailto:") || s.starts_with("https://"))
        .unwrap_or_else(|| "mailto:admin@corten.dev".to_string())
}

/// Erreur d'envoi Web Push distinguant les endpoints morts (purge du
/// device) des erreurs transitoires (retry).
#[derive(Debug)]
pub enum WebPushSendError {
    /// 404/410 du push service : l'abonnement est mort.
    DeadEndpoint,
    /// Tout le reste : transitoire.
    Transient(String),
}
use web_push::ContentEncoding;

/// Génère une paire VAPID : (clé privée base64url [format web-push],
/// clé publique base64url uncompressed [format navigateur]).
pub fn generate_vapid_keypair() -> (String, String) {
    let secret = SecretKey::random(&mut rand::thread_rng());
    let private_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret.to_bytes());
    let verifying = secret.public_key();
    let public_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(verifying.to_encoded_point(false).as_bytes());
    (private_b64, public_b64)
}

/// Récupère (ou génère) les clés VAPID d'un projet.
/// Retourne (clé publique, clé privée base64url).
pub async fn ensure_vapid_with(
    db: &sqlx::PgPool,
    project_id: uuid::Uuid,
) -> Result<(String, String), ApiError> {
    let stored = sqlx::query!(
        "SELECT vapid_public, vapid_private_encrypted FROM push_credentials WHERE project_id = $1",
        project_id,
    )
    .fetch_optional(db)
    .await?;

    let masters = crate::crypto::master_keys_from_env();
    let project_key = crate::crypto::project_key(&masters[0], project_id);

    if let Some(row) = stored {
        if let (Some(pub_b64), Some(priv_enc)) = (row.vapid_public, row.vapid_private_encrypted) {
            let (priv_b64_bytes, _) = crate::crypto::open_bytes_rotating(
                &masters,
                |m| crate::crypto::project_key(m, project_id),
                &priv_enc,
            )?;
            let priv_b64 = String::from_utf8(priv_b64_bytes)
                .map_err(|e| ApiError::Internal(anyhow::anyhow!("vapid key: {e}")))?;
            return Ok((pub_b64, priv_b64));
        }
    }

    // Génération + stockage (privée chiffrée en base).
    let (private_b64, public_b64) = generate_vapid_keypair();
    let priv_enc = crate::crypto::seal_bytes(&project_key, private_b64.as_bytes())?;

    sqlx::query!(
        r#"
        INSERT INTO push_credentials (project_id, vapid_public, vapid_private_encrypted)
        VALUES ($1, $2, $3)
        ON CONFLICT (project_id) DO UPDATE SET
            vapid_public = EXCLUDED.vapid_public,
            vapid_private_encrypted = EXCLUDED.vapid_private_encrypted,
            updated_at = now()
        "#,
        project_id,
        public_b64,
        priv_enc,
    )
    .execute(db)
    .await?;

    tracing::info!(project = %project_id, "VAPID keypair generated");

    Ok((public_b64, private_b64))
}

/// Envoie une notification Web Push réelle.
/// Le payload JSON est chiffré aes128gcm (RFC 8291) par le builder, la
/// requête signée VAPID ES256 (RFC 8292).
pub async fn send_web_push(
    vapid_private_b64: &str,
    subscription_info: SubscriptionInfo,
    payload: &str,
) -> Result<(), WebPushSendError> {
    // Signature VAPID : clé privée base64 + l'abonnement (pour l'aud).
    // `sub` = contact de l'émetteur, exigé par la RFC 8292 (mailto: ou https:).
    let mut sig_builder = VapidSignatureBuilder::from_base64(vapid_private_b64, &subscription_info)
        .map_err(|e| WebPushSendError::Transient(format!("vapid build: {e}")))?;
    sig_builder.add_claim("sub", vapid_subject());
    let signature = sig_builder
        .build()
        .map_err(|e| WebPushSendError::Transient(format!("vapid sign: {e}")))?;

    // Message : payload chiffré aes128gcm par la crate.
    let mut builder = WebPushMessageBuilder::new(&subscription_info);
    builder.set_payload(ContentEncoding::Aes128Gcm, payload.as_bytes());
    builder.set_vapid_signature(signature);

    let client = HyperWebPushClient::new();
    let message = builder
        .build()
        .map_err(|e| WebPushSendError::Transient(format!("webpush build: {e}")))?;
    client.send(message).await.map_err(|e| match e {
        // Endpoints morts : le device doit être purgé.
        WebPushError::EndpointNotValid(_) => WebPushSendError::DeadEndpoint,
        WebPushError::ServerError { .. } => {
            WebPushSendError::Transient(format!("push service error: {e}"))
        }
        other => WebPushSendError::Transient(format!("webpush: {other}")),
    })
}

/// Construit la SubscriptionInfo de la crate depuis le device en base.
pub fn subscription_from_parts(
    endpoint: String,
    keys: serde_json::Value,
) -> Result<SubscriptionInfo, ApiError> {
    let p256dh = keys["p256dh"]
        .as_str()
        .ok_or_else(|| ApiError::BadRequest("web keys require p256dh".into()))?;
    let auth = keys["auth"]
        .as_str()
        .ok_or_else(|| ApiError::BadRequest("web keys require auth".into()))?;

    Ok(SubscriptionInfo::new(
        endpoint,
        p256dh.to_string(),
        auth.to_string(),
    ))
}

/// GET /console/push/vapid — clé publique VAPID du projet (générée au
/// premier appel). JWT console requis : le développeur la met dans son
/// Service Worker (applicationServerKey).
pub async fn console_vapid_public(
    State(state): State<AppState>,
    Extension(ctx): Extension<crate::gateway::RequireConsole>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<corten_core::ApiResponse<VapidPublicKey>>, ApiError> {
    // VAPID par PROJET : chaque app a ses clés (son Service Worker l'exige).
    let Some(project_id) = params
        .get("project")
        .and_then(|v| v.parse::<uuid::Uuid>().ok())
    else {
        return Err(ApiError::BadRequest("missing `project` parameter".into()));
    };

    // Isolation : le projet doit appartenir au développeur connecté.
    let owns = sqlx::query_scalar!(
        "SELECT EXISTS(SELECT 1 FROM projects WHERE id = $1 AND developer_id = $2)",
        project_id,
        ctx.0.developer_id(),
    )
    .fetch_one(&state.db)
    .await?
    .unwrap_or(false);
    if !owns {
        return Err(ApiError::NotFound("project".into()));
    }

    let (public, _private) = ensure_vapid_with(&state.db, project_id)
        .await
        .map_err(|e| {
            tracing::error!(error = ?e, "vapid ensure failed");
            e
        })?;
    Ok(Json(corten_core::ApiResponse::from(VapidPublicKey {
        public_key: public,
    })))
}

#[derive(Debug, serde::Serialize)]
pub struct VapidPublicKey {
    pub public_key: String,
}
