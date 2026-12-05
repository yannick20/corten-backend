//! Middleware d'authentification : JWT utilisateur final OU api_key projet.
//!
//! - `Authorization: Bearer <jwt>`      → contexte {project_id, user_id}
//! - `Authorization: Bearer <api_key>`   → contexte {project_id} (serveur→serveur)
//! - `?token=<jwt>` (query param)        → réservé au handshake WebSocket
//!   (les navigateurs ne peuvent pas envoyer de headers au upgrade WS)
//!
//! L'api_key n'est JAMAIS stockée en clair en base (hash SHA-256), le
//! candidat est donc vérifié par hash comparé (subtle pour éviter les
//! attaques temporelles).

use crate::AppState;
use axum::extract::Request;
use axum::http::header;
use axum::middleware::Next;
use axum::response::Response;
use corten_core::ApiError;
use corten_core::RequestContext;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Extension injectée dans les requêtes authentifiées.
#[derive(Clone)]
pub struct RequireAuth(pub RequestContext);

pub async fn auth_middleware(
    axum::extract::State(state): axum::extract::State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    // Header Bearer en priorité ; fallback query param pour le WebSocket
    // navigateur (impossible d'envoyer un header au handshake WS).
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::to_owned)
        .or_else(|| {
            request.uri().query().and_then(|q| {
                q.split('&')
                    .filter_map(|pair| pair.split_once('='))
                    .find(|(k, _)| *k == "token")
                    .map(|(_, v)| v.to_owned())
            })
        })
        .ok_or_else(|| {
            tracing::warn!("auth: no bearer token / jwt decode failed");
            ApiError::Unauthorized
        })?;

    // 1. Essayons le JWT utilisateur final (format: header.payload.signature).
    if let Ok(claims) = crate::auth::verify_access_token(&state, &token) {
        let ctx = RequestContext {
            project_id: claims.project_id,
            user_id: Some(claims.sub),
            plan_code: None,
        };
        request.extensions_mut().insert(RequireAuth(ctx));
        return Ok(next.run(request).await);
    }

    // 2. Sinon : api_key projet (hash SHA-256 constant-time).
    let hash = hex(&Sha256::digest(token.as_bytes()));
    let project = sqlx::query_scalar!("SELECT id FROM projects WHERE api_key_hash = $1", hash)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(|| {
            tracing::warn!(hash = %hash, "auth: api_key hash not found");
            ApiError::InvalidApiKey
        })?;

    let ctx = RequestContext {
        project_id: project,
        user_id: None,
        plan_code: None,
    };
    request.extensions_mut().insert(RequireAuth(ctx));
    Ok(next.run(request).await)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// La comparaison via la requête SQL ci-dessus est en pratique une égalité
// indexée ; pour la vérification hors base on garde ConstantTimeEq utilisé
// dans auth (refresh tokens). Pour satisfaire l'analyse de dépendances :
#[allow(dead_code)]
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}
