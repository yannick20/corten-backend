//! Middleware CONSOLE : authentifie le développeur (niveau 1) via son
//! JWT console — claims distincts du JWT utilisateur final : un token
//! utilisateur final n'est PAS accepté sur /console/* et vice-versa
//! (confusion d'identités = faille inter-niveaux).

use crate::AppState;
use axum::extract::Request;
use axum::http::header;
use axum::middleware::Next;
use axum::response::Response;
use corten_core::{ApiError, ConsoleContext};

/// Extension injectée dans les requêtes console authentifiées.
#[derive(Clone)]
pub struct RequireConsole(pub ConsoleContext);

/// Audience du JWT console — différente du JWT utilisateur final
/// (v1/auth) : la vérification rejette tout token de l'autre niveau.
pub const CONSOLE_JWT_AUDIENCE: &str = "corten/console/v1";

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct ConsoleClaims {
    pub sub: uuid::Uuid, // developer_id
    pub aud: String,
    pub exp: i64,
    pub iat: i64,
}

/// Sera consommé par les endpoints console signup/login (dev/console/auth).
#[allow(dead_code)]
pub fn sign_console_token(state: &AppState, developer_id: uuid::Uuid) -> Result<String, ApiError> {
    let now = chrono::Utc::now();
    let claims = ConsoleClaims {
        sub: developer_id,
        aud: CONSOLE_JWT_AUDIENCE.into(),
        iat: now.timestamp(),
        exp: (now + chrono::Duration::seconds(state.config.access_token_ttl_secs)).timestamp(),
    };
    jsonwebtoken::encode(
        &jsonwebtoken::Header::default(),
        &claims,
        &jsonwebtoken::EncodingKey::from_secret(&state.jwt_secret),
    )
    .map_err(|e| ApiError::Internal(anyhow::anyhow!("jwt: {e}")))
}

pub async fn console_auth_middleware(
    axum::extract::State(state): axum::extract::State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    // Jeton depuis le header Authorization (fetch/SDK) OU le cookie de
    // session console `corten-console-token` (balises <img>, navigation).
    let token = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| t.to_string())
        .or_else(|| {
            request
                .headers()
                .get(header::COOKIE)
                .and_then(|v| v.to_str().ok())
                .and_then(|cookies| {
                    cookies.split(';').find_map(|c| {
                        let c = c.trim();
                        c.strip_prefix("corten-console-token=").map(str::to_string)
                    })
                })
        })
        .filter(|t| !t.is_empty())
        .ok_or(ApiError::Unauthorized)?;

    let mut validation = jsonwebtoken::Validation::default();
    validation.set_audience(&[CONSOLE_JWT_AUDIENCE]);

    let data = jsonwebtoken::decode::<ConsoleClaims>(
        &token,
        &jsonwebtoken::DecodingKey::from_secret(&state.jwt_secret),
        &validation,
    )
    .map_err(|_| ApiError::Unauthorized)?;

    // Statut du compte : suspended → accès refusé, pending → e-mail non
    // vérifié → accès refusé (developers.status / verify_compte, migration 4).
    let status = sqlx::query!(
        "SELECT status, verify_compte FROM developers WHERE id = $1",
        data.claims.sub,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::Unauthorized)?;

    if status.status != "active" || !status.verify_compte {
        return Err(ApiError::Unauthorized);
    }

    request
        .extensions_mut()
        .insert(RequireConsole(ConsoleContext {
            developer_id: data.claims.sub,
        }));

    Ok(next.run(request).await)
}
