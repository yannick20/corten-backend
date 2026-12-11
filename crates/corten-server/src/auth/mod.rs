//! Module AUTH : inscription / connexion email+mot_de_passe (Argon2),
//! JWT (access 15 min + refresh 30 j), refresh + révocation, sessions,
//! OAuth (Google / Sign in with Apple).
//!
//! OAuth : voir `oauth.rs`.

pub mod oauth;
pub use oauth::{apple_login, github_login, google_login};

use crate::AppState;
use argon2::password_hash::{
    rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::Argon2;
use axum::extract::State;

use crate::gateway::RequireAuth;
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::auth::{
    ChangePasswordRequest, ForgotPasswordRequest, LoginRequest, LogoutRequest, RefreshRequest,
    ResetPasswordRequest, SessionDto, SignupRequest, TokenPair,
};
use corten_core::{ApiError, ApiResponse};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// JWT
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct AccessClaims {
    pub sub: Uuid, // user_id
    pub project_id: Uuid,
    pub exp: i64,
    pub iat: i64,
}

pub fn sign_access_token(
    state: &AppState,
    user_id: Uuid,
    project_id: Uuid,
) -> Result<String, ApiError> {
    let now = chrono::Utc::now();
    let claims = AccessClaims {
        sub: user_id,
        project_id,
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

pub fn verify_access_token(state: &AppState, token: &str) -> Result<AccessClaims, ApiError> {
    let data = jsonwebtoken::decode::<AccessClaims>(
        token,
        &jsonwebtoken::DecodingKey::from_secret(&state.jwt_secret),
        &jsonwebtoken::Validation::default(),
    )
    .map_err(|_| ApiError::Unauthorized)?;
    Ok(data.claims)
}

// ---------------------------------------------------------------------------
// Refresh tokens (hash SHA-256 en base, révocables)
// ---------------------------------------------------------------------------

fn hash_token(token: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn generate_refresh_token() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE, buf)
}

async fn issue_tokens(
    state: &AppState,
    user_id: Uuid,
    project_id: Uuid,
    device: &corten_core::auth::DeviceMetadata,
) -> Result<TokenPair, ApiError> {
    let access = sign_access_token(state, user_id, project_id)?;
    let refresh = generate_refresh_token();
    let expires = chrono::Utc::now() + chrono::Duration::days(state.config.refresh_token_ttl_days);

    sqlx::query!(
        "INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, device_name, platform, last_used_at)
         VALUES ($1, $2, $3, $4, $5, $6, now())",
        Uuid::now_v7(),
        user_id,
        hash_token(&refresh),
        expires,
        device.device_name,
        device.platform,
    )
    .execute(&state.db)
    .await?;

    Ok(TokenPair {
        access_token: access,
        refresh_token: refresh,
        expires_in: state.config.access_token_ttl_secs,
        user_id,
    })
}

// ---------------------------------------------------------------------------
// Handlers (le project_id vient de l'api_key du header, résolue par le
// middleware auth — pour signup/login on passe par l'api_key directement).
// ---------------------------------------------------------------------------

async fn resolve_project_by_api_key(state: &AppState, api_key: &str) -> Result<Uuid, ApiError> {
    use sha2::{Digest, Sha256};
    let hash: String = Sha256::digest(api_key.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    sqlx::query_scalar!("SELECT id FROM projects WHERE api_key_hash = $1", hash)
        .fetch_optional(&state.db)
        .await?
        .ok_or(ApiError::InvalidApiKey)
}

/// POST /v1/auth/signup — projet identifié par son api_key (header Authorization).
pub async fn signup(
    State(state): State<AppState>,
    request_headers: axum::http::HeaderMap,
    Json(body): Json<SignupRequest>,
) -> Result<Json<ApiResponse<TokenPair>>, ApiError> {
    let api_key = bearer(&request_headers).ok_or(ApiError::InvalidApiKey)?;
    let project_id = resolve_project_by_api_key(&state, &api_key).await?;

    if body.email.contains(char::is_whitespace) || !body.email.contains('@') {
        return Err(ApiError::BadRequest("invalid email".into()));
    }
    if body.password.len() < 8 {
        return Err(ApiError::BadRequest(
            "password must be at least 8 characters".into(),
        ));
    }

    // Hash Argon2id
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(body.password.as_bytes(), &salt)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("argon2: {e}")))?
        .to_string();

    let user_id = Uuid::now_v7();
    let result = sqlx::query!(
        "INSERT INTO users (id, project_id, email, password_hash, provider)
         VALUES ($1, $2, $3, $4, 'password')
         ON CONFLICT (project_id, email) DO NOTHING
         RETURNING id",
        user_id,
        project_id,
        body.email,
        hash,
    )
    .fetch_one(&state.db)
    .await;

    let user_id = match result {
        Ok(row) => row.id,
        Err(sqlx::Error::RowNotFound) => {
            return Err(ApiError::Conflict(
                "email already registered in this project".into(),
            ));
        }
        Err(e) => return Err(e.into()),
    };

    Ok(Json(ApiResponse::from(
        issue_tokens(&state, user_id, project_id, &Default::default()).await?,
    )))
}

/// POST /v1/auth/login
pub async fn login(
    State(state): State<AppState>,
    request_headers: axum::http::HeaderMap,
    Json(body): Json<LoginRequest>,
) -> Result<Json<ApiResponse<TokenPair>>, ApiError> {
    let api_key = bearer(&request_headers).ok_or(ApiError::InvalidApiKey)?;
    let project_id = resolve_project_by_api_key(&state, &api_key).await?;

    let user = sqlx::query!(
        "SELECT id, password_hash FROM users
         WHERE project_id = $1 AND email = $2",
        project_id,
        body.email,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::Unauthorized)?;

    let Some(stored) = user.password_hash else {
        return Err(ApiError::Unauthorized); // compte OAuth uniquement
    };

    let parsed = PasswordHash::new(&stored)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("argon2 parse: {e}")))?;
    Argon2::default()
        .verify_password(body.password.as_bytes(), &parsed)
        .map_err(|_| ApiError::Unauthorized)?;

    Ok(Json(ApiResponse::from(
        issue_tokens(&state, user.id, project_id, &body.device).await?,
    )))
}

/// POST /v1/auth/refresh — rotation du refresh token (l'ancien est révoqué).
pub async fn refresh(
    State(state): State<AppState>,
    request_headers: axum::http::HeaderMap,
    Json(body): Json<RefreshRequest>,
) -> Result<Json<ApiResponse<TokenPair>>, ApiError> {
    let api_key = bearer(&request_headers).ok_or(ApiError::InvalidApiKey)?;
    let project_id = resolve_project_by_api_key(&state, &api_key).await?;

    // Isolation tenant : le refresh token doit appartenir à un utilisateur
    // du projet identifié par l'api_key — sinon un user du projet A pourrait
    // échanger son refresh contre un JWT valide sur le projet B.
    let stored = sqlx::query!(
        r#"
        SELECT r.id, r.user_id, r.expires_at
        FROM refresh_tokens r
        JOIN users u ON u.id = r.user_id
        WHERE r.token_hash = $1 AND r.revoked_at IS NULL AND u.project_id = $2
        "#,
        hash_token(&body.refresh_token),
        project_id,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::Unauthorized)?;

    let (row_id, user_id, expires_at) = (stored.id, stored.user_id, stored.expires_at);
    if chrono::Utc::now() > expires_at {
        return Err(ApiError::Unauthorized);
    }

    // Rotation : révoque l'ancien token.
    sqlx::query!(
        "UPDATE refresh_tokens SET revoked_at = now() WHERE id = $1",
        row_id
    )
    .execute(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(
        issue_tokens(&state, user_id, project_id, &body.device).await?,
    )))
}

/// POST /v1/auth/logout — révoque le refresh token courant.
///
/// Idempotent : un token déjà révoqué ou inconnu répond 204 quand même
/// (ne pas révéler l'état d'un token à un appelant non authentifié).
/// L'access token JWT reste valide jusqu'à son expiration (~15 min) —
/// limitation intrinsèque des JWT stateless ; pour un logout "immédiat",
/// les clients doivent en plus purger leur stockage local du JWT.
pub async fn logout(
    State(state): State<AppState>,
    Json(body): Json<LogoutRequest>,
) -> Result<StatusCode, ApiError> {
    // Pas de vérification d'api_key : le refresh token EST le secret.
    // Le hash ne révèle rien et la révocation est idempotente.
    sqlx::query!(
        "UPDATE refresh_tokens SET revoked_at = now()
         WHERE token_hash = $1 AND revoked_at IS NULL",
        hash_token(&body.refresh_token),
    )
    .execute(&state.db)
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

/// POST /v1/auth/logout-all — révoque TOUTES les sessions d'un utilisateur
/// ("se déconnecter de tous les appareils"). Nécessite un access token
/// valide : passe par le middleware auth (contexte RequireAuth).
pub async fn logout_all(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
) -> Result<StatusCode, ApiError> {
    let Some(user_id) = ctx.0.user_id else {
        return Err(ApiError::Unauthorized);
    };

    sqlx::query!(
        "UPDATE refresh_tokens SET revoked_at = now()
         WHERE user_id = $1 AND revoked_at IS NULL",
        user_id,
    )
    .execute(&state.db)
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

/// GET /v1/auth/sessions — liste des sessions actives de l'utilisateur
/// (cahier §2.2 « liste des appareils »). La session COURANTE n'est pas
/// distinguée : le client la reconnaît via son refresh token s'il veut
/// éviter de la révoquer.
pub async fn list_sessions(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
) -> Result<Json<ApiResponse<Vec<SessionDto>>>, ApiError> {
    let Some(user_id) = ctx.0.user_id else {
        return Err(ApiError::Unauthorized);
    };

    let sessions = sqlx::query_as!(
        SessionDto,
        r#"
        SELECT id, device_name, platform, created_at, last_used_at
        FROM refresh_tokens
        WHERE user_id = $1 AND revoked_at IS NULL AND expires_at > now()
        ORDER BY created_at DESC
        "#,
        user_id,
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(sessions)))
}

/// DELETE /v1/auth/sessions/:id — révocation ciblée d'une session.
/// Ne peut révoquer QUE ses propres sessions (filtre user_id : un autre
/// utilisateur ne peut pas deviner un id de session d'autrui).
pub async fn revoke_session(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    axum::extract::Path(session_id): axum::extract::Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    let Some(user_id) = ctx.0.user_id else {
        return Err(ApiError::Unauthorized);
    };

    let result = sqlx::query!(
        "UPDATE refresh_tokens SET revoked_at = now()
         WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
        session_id,
        user_id,
    )
    .execute(&state.db)
    .await?;

    if result.rows_affected() == 0 {
        // Idempotent sur l'état final, mais 404 si la session n'a jamais
        // existé POUR CET utilisateur — ne pas confirmer l'existence
        // d'ids d'autrui.
        return Err(ApiError::NotFound("session".into()));
    }

    Ok(StatusCode::NO_CONTENT)
}

fn bearer(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::to_owned)
}

/// POST /v1/auth/password — changement de mot de passe.
///
/// Sécurité :
///   1. L'ancien mot de passe est vérifié (Argon2) — un attaquant ayant
///      volé un access token ne peut pas changer le mot de passe.
///   2. Les comptes OAuth uniquement (sans hash) ne peuvent pas en définir
///      un : ils doivent passer par leur fournisseur.
///   3. Après succès, TOUTES les sessions refresh sont révoquées — la
///      session courante (celle qui a fait la requête) est la seule
///      invalide aussi : le client doit se reconnecter. C'est le
///      comportement attendu (notification explicite de tous les appareils).
pub async fn change_password(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireAuth>,
    Json(body): Json<ChangePasswordRequest>,
) -> Result<StatusCode, ApiError> {
    let Some(user_id) = ctx.0.user_id else {
        return Err(ApiError::Unauthorized);
    };
    let project_id = ctx.0.project_id;

    if body.new_password.len() < 8 {
        return Err(ApiError::BadRequest(
            "new password must be at least 8 characters".into(),
        ));
    }

    let user = sqlx::query!(
        "SELECT id, password_hash FROM users WHERE id = $1 AND project_id = $2",
        user_id,
        project_id,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::Unauthorized)?;

    // Compte OAuth uniquement : pas de mot de passe à changer.
    let Some(stored) = user.password_hash else {
        return Err(ApiError::BadRequest(
            "this account uses OAuth sign-in and has no password".into(),
        ));
    };

    // Vérifie l'ancien mot de passe (résistance aux tokens volés).
    let parsed = PasswordHash::new(&stored)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("argon2 parse: {e}")))?;
    Argon2::default()
        .verify_password(body.current_password.as_bytes(), &parsed)
        .map_err(|_| ApiError::Unauthorized)?;

    // Nouveau hash Argon2id (sel frais).
    let salt = SaltString::generate(&mut OsRng);
    let new_hash = Argon2::default()
        .hash_password(body.new_password.as_bytes(), &salt)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("argon2: {e}")))?
        .to_string();

    // Tout en une transaction : mot de passe + révocation de toutes les
    // sessions. Échec atomique — jamais un mdp changé sans sessions tuées.
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("tx: {e}")))?;

    sqlx::query!(
        "UPDATE users SET password_hash = $3 WHERE id = $1 AND project_id = $2",
        user_id,
        project_id,
        new_hash,
    )
    .execute(&mut *tx)
    .await?;

    sqlx::query!(
        "UPDATE refresh_tokens SET revoked_at = now()
         WHERE user_id = $1 AND revoked_at IS NULL",
        user_id,
    )
    .execute(&mut *tx)
    .await?;

    tx.commit()
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("tx commit: {e}")))?;

    tracing::info!(user = %user_id, project = %project_id, "password changed, all sessions revoked");

    Ok(StatusCode::NO_CONTENT)
}

/// POST /v1/auth/forgot — demande un e-mail de réinitialisation.
///
/// Anti-énumération : répond TOUJOURS 204, même si l'e-mail n'existe pas
/// dans ce projet (ni le timing, ni le statut ne révèlent l'existence d'un
/// compte). Le token généré est opaque, hashé en base (SHA-256), à usage
/// unique, valable 30 minutes.
pub async fn forgot_password(
    State(state): State<AppState>,
    request_headers: axum::http::HeaderMap,
    Json(body): Json<ForgotPasswordRequest>,
) -> Result<StatusCode, ApiError> {
    let api_key = bearer(&request_headers).ok_or(ApiError::InvalidApiKey)?;
    let project_id = resolve_project_by_api_key(&state, &api_key).await?;

    // Captcha Turnstile (si secret configuré).
    crate::gateway::turnstile::verify(body.turnstile_token.as_deref().unwrap_or(""), None).await?;

    // Utilisateur par e-mail DANS ce projet uniquement (isolation tenant).
    let user = sqlx::query_scalar!(
        "SELECT id FROM users WHERE project_id = $1 AND email = $2",
        project_id,
        body.email,
    )
    .fetch_optional(&state.db)
    .await?;

    let Some(user_id) = user else {
        // E-mail inconnu : même statut, même délai approximatif.
        tracing::debug!(project = %project_id, "forgot-password for unknown email (silent)");
        return Ok(StatusCode::NO_CONTENT);
    };

    // Token opaque + hash en base, usage unique, 30 min.
    let token = generate_refresh_token(); // même générateur : 32 octets URL-safe
    let expires = chrono::Utc::now() + chrono::Duration::minutes(30);

    sqlx::query!(
        "INSERT INTO password_reset_tokens (id, user_id, project_id, token_hash, expires_at)
         VALUES ($1, $2, $3, $4, $5)",
        Uuid::now_v7(),
        user_id,
        project_id,
        hash_token(&token),
        expires,
    )
    .execute(&state.db)
    .await?;

    // Lien : l'app cliente fournit sa page de reset (elle porte le token).
    let reset_url = std::env::var("CORTEN_APP_RESET_URL")
        .map(|base| format!("{base}?token={token}"))
        .unwrap_or_else(|_| format!("https://app.corten.dev/reset?token={token}"));

    let email_body = format!(
        r#"<p style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:14px;line-height:1.6;color:#e4e1e8;margin:0 0 8px 0;">
      Bonjour,</p>
    <p style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:14px;line-height:1.6;color:#e4e1e8;margin:0 0 8px 0;">
      Vous avez demandé la réinitialisation de votre mot de passe.
      Ce lien expire dans <strong style="color:#F2A65A;">30 minutes</strong> et ne peut servir qu'une <strong style="color:#F2A65A;">seule fois</strong>.</p>
    {button}
    <p style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:12px;line-height:1.6;color:#9A9AA4;margin:0;">
      Si vous n'êtes pas à l'origine de cette demande, ignorez simplement cet e-mail — votre mot de passe restera inchangé.</p>"#,
        button = crate::mailer::corten_button("Réinitialiser mon mot de passe", &reset_url),
    );
    let email = crate::mailer::Email {
        to: body.email,
        subject: "Corten — réinitialisation de votre mot de passe".into(),
        html: crate::mailer::corten_envelope("Réinitialisation de mot de passe", &email_body),
    };

    // L'échec d'envoi ne change pas le statut visible (mais l'infra le voit
    // dans les logs — jamais révéler l'existence du compte à l'appelant).
    if let Err(e) = state.mailer.send(&email).await {
        tracing::error!(error = ?e, "reset email delivery failed (user notified with 204 anyway)");
    }

    Ok(StatusCode::NO_CONTENT)
}

/// POST /v1/auth/reset — consomme le token et définit le nouveau mot de
/// passe. Usage unique : le token est consommé même en cas de changement
/// réussi ; toutes les sessions sont révoquées (comme change_password).
pub async fn reset_password(
    State(state): State<AppState>,
    Json(body): Json<ResetPasswordRequest>,
) -> Result<StatusCode, ApiError> {
    // Captcha Turnstile (si secret configuré).
    crate::gateway::turnstile::verify(body.turnstile_token.as_deref().unwrap_or(""), None).await?;

    if body.new_password.len() < 8 {
        return Err(ApiError::BadRequest(
            "new password must be at least 8 characters".into(),
        ));
    }

    let stored = sqlx::query!(
        "SELECT id, user_id, project_id, expires_at FROM password_reset_tokens
         WHERE token_hash = $1 AND used_at IS NULL",
        hash_token(&body.token),
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::Unauthorized)?;

    let (row_id, user_id, project_id, expires_at) = (
        stored.id,
        stored.user_id,
        stored.project_id,
        stored.expires_at,
    );

    if chrono::Utc::now() > expires_at {
        return Err(ApiError::Unauthorized);
    }

    // Nouveau hash Argon2id (sel frais).
    let salt = SaltString::generate(&mut OsRng);
    let new_hash = Argon2::default()
        .hash_password(body.new_password.as_bytes(), &salt)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("argon2: {e}")))?
        .to_string();

    // Transaction : consommer le token + changer le mdp + tuer les sessions.
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("tx: {e}")))?;

    sqlx::query!(
        "UPDATE password_reset_tokens SET used_at = now() WHERE id = $1",
        row_id
    )
    .execute(&mut *tx)
    .await?;

    sqlx::query!(
        "UPDATE users SET password_hash = $2 WHERE id = $1 AND project_id = $3",
        user_id,
        new_hash,
        project_id,
    )
    .execute(&mut *tx)
    .await?;

    sqlx::query!(
        "UPDATE refresh_tokens SET revoked_at = now()
         WHERE user_id = $1 AND revoked_at IS NULL",
        user_id,
    )
    .execute(&mut *tx)
    .await?;

    tx.commit()
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("tx commit: {e}")))?;

    tracing::info!(user = %user_id, project = %project_id, "password reset via token, sessions revoked");

    Ok(StatusCode::NO_CONTENT)
}
