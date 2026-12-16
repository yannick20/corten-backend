//! Authentification CONSOLE (niveau 1 : compte développeur).
//!
//! Flux :
//!   1. `POST /console/auth/signup` → developer `pending` + e-mail de
//!      vérification (template de marque, Resend)
//!   2. `GET /console/auth/verify-email?token=…` → `verify_compte = true`,
//!      `status = active` (usage unique, 24 h)
//!   3. `POST /console/auth/login` → JWT audience `corten/console/v1`
//!      (refusé tant que non vérifié) + refresh token développeur
//!   4. `POST /console/auth/refresh` / `logout`
//!
//! Isolation des niveaux : audience JWT distincte du niveau 2 (console_auth)
//! et tokens de vérification/réinitialisation dédiés (tables séparées).

use crate::gateway::console_auth::sign_console_token;
use crate::AppState;
use argon2::password_hash::{
    rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::Argon2;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::console_auth::{
    ConsoleLoginRequest, ConsoleRefreshRequest, ConsoleSignupRequest, ConsoleTokenPair,
};
use corten_core::{ApiError, ApiResponse};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub(crate) fn hash_token(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(crate) fn generate_token() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, buf)
}

// ---------------------------------------------------------------------------
// Refresh tokens console : réutilise la table refresh_tokens ? Non — elle
// référence users (niveau 2). Table dédiée pour éviter tout mélange.
// On utilise email_verification_tokens pour la vérification et une 3e pour
// les sessions console… V1 : le refresh console EST un JWT longue durée
// signé (30 j) avec jti stocké hashé dans une colonne dédiée — simplifié :
// la table refresh_tokens a user_id UUID NOT NULL vers users.
// => le plus simple : table sessions_console dans la migration suivante.
// En attendant : refresh = JWT 30 jours révocable par suppression de la
// ligne developers ? Non. Voyez refresh_console ci-dessous : table dédiée.
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// POST /console/auth/signup — inscription développeur.
///
/// Anti-énumération : 201 même si l'e-mail existe déjà (un e-mail de
/// rappel part dans ce cas, le client ne peut pas distinguer). Le compte
/// reste `pending` jusqu'au clic du lien de vérification.
pub async fn signup(
    State(state): State<AppState>,
    Extension(ip): Extension<crate::gateway::auth_throttle::ClientIp>,
    Json(body): Json<ConsoleSignupRequest>,
) -> Result<StatusCode, ApiError> {
    // Captcha Turnstile (si secret configuré).
    crate::gateway::turnstile::verify(body.turnstile_token.as_deref().unwrap_or(""), Some(&ip.0))
        .await?;

    // Anti abus : 3 comptes / heure / IP.
    // (audit fait après création — voir fin de fonction)
    crate::gateway::auth_throttle::throttle(
        &state,
        "signup",
        &ip.0,
        crate::gateway::auth_throttle::limits::SIGNUP_MAX,
        crate::gateway::auth_throttle::limits::SIGNUP_WINDOW.as_secs() as i64,
    )
    .await?;
    if body.email.contains(char::is_whitespace) || !body.email.contains('@') {
        return Err(ApiError::BadRequest("invalid email".into()));
    }
    if body.password.len() < 8 {
        return Err(ApiError::BadRequest(
            "password must be at least 8 characters".into(),
        ));
    }

    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(body.password.as_bytes(), &salt)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("argon2: {e}")))?
        .to_string();

    // Création idempotente : e-mail déjà pris → pas d'erreur visible.
    let created = sqlx::query_scalar!(
        r#"
        INSERT INTO developers (id, email, password_hash, name, country, city, status, verify_compte)
        VALUES ($1, $2, $3, $4, $5, $6, 'pending', false)
        ON CONFLICT (email) DO NOTHING
        RETURNING id
        "#,
        Uuid::now_v7(),
        body.email,
        hash,
        body.name,
        body.country.as_deref().map(str::trim).filter(|c| !c.is_empty()),
        body.city.as_deref().map(str::trim).filter(|c| !c.is_empty()),
    )
    .fetch_optional(&state.db)
    .await?;

    // E-mail invité dans une équipe : l'invitation passe en `active`
    // (acceptation implicite dès la création du compte — les deux branches
    // du match ci-dessous peuvent créer le compte).
    let accepted = sqlx::query!(
        r#"
        UPDATE team_members
        SET status = 'active'
        WHERE email = $1 AND status = 'invited'
        "#,
        body.email,
    )
    .execute(&state.db)
    .await?;
    if accepted.rows_affected() > 0 {
        tracing::info!(email = %body.email, "team invitation accepted (signup)");
    }

    let developer_id = match created {
        Some(id) => id,
        None => {
            // Compte existant : on renvoie quand même 201 (anti-énumération)
            // mais on récupère l'id pour envoyer un e-mail de rappel.
            let existing =
                sqlx::query_scalar!("SELECT id FROM developers WHERE email = $1", body.email,)
                    .fetch_optional(&state.db)
                    .await?
                    .ok_or(ApiError::BadRequest("invalid email".into()))?;

            // Un compte VÉRIFIÉ ne reçoit pas de lien de vérification :
            // pas de fuite d'information exploitable.
            let verified = sqlx::query_scalar!(
                "SELECT verify_compte FROM developers WHERE id = $1",
                existing,
            )
            .fetch_one(&state.db)
            .await?;
            if verified {
                tracing::info!(dev = %existing, "signup on verified account — silent 201");
                return Ok(StatusCode::CREATED);
            }
            existing
        }
    };

    // Token de vérification : usage unique, 24 h.
    let token = generate_token();
    sqlx::query!(
        "INSERT INTO email_verification_tokens (id, developer_id, token_hash, expires_at)
         VALUES ($1, $2, $3, $4)",
        Uuid::now_v7(),
        developer_id,
        hash_token(&token),
        chrono::Utc::now() + chrono::Duration::hours(24),
    )
    .execute(&state.db)
    .await?;

    let verify_url = format!(
        "{}/console/verify-email?token={token}",
        std::env::var("CORTEN_APP_CONSOLE_URL").unwrap_or_else(|_| "http://localhost:4321".into())
    );

    let email_body = format!(
        r#"<p style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:14px;line-height:1.6;color:#e4e1e8;margin:0 0 8px 0;">
      Bienvenue sur Corten !</p>
    <p style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:14px;line-height:1.6;color:#e4e1e8;margin:0 0 8px 0;">
      Confirmez votre adresse e-mail pour activer votre compte développeur et
      créer votre premier projet. Ce lien expire dans <strong style="color:#F2A65A;">24 heures</strong>.</p>
    {button}"#,
        button = crate::mailer::corten_button("Confirmer mon adresse e-mail", &verify_url),
    );
    let email = crate::mailer::Email {
        to: body.email,
        subject: "Corten — confirmez votre adresse e-mail".into(),
        html: crate::mailer::corten_envelope("Bienvenue sur Corten", &email_body),
    };

    if let Err(e) = state.mailer.send(&email).await {
        tracing::error!(error = ?e, "verification email delivery failed");
    }

    Ok(StatusCode::CREATED)
}

/// GET /console/auth/verify-email?token=… — consomme le token et active
/// le compte. Publique (pas de JWT : le token EST l'authentification).
/// Réponse textuelle simple : cette URL est ouverte depuis un e-mail.
pub async fn verify_email(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<(StatusCode, String), ApiError> {
    let Some(token) = params.get("token") else {
        return Ok((StatusCode::BAD_REQUEST, "token manquant".into()));
    };

    let stored = sqlx::query!(
        "SELECT id, developer_id, expires_at FROM email_verification_tokens
         WHERE token_hash = $1 AND used_at IS NULL",
        hash_token(token),
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::Unauthorized)?;

    let (row_id, developer_id, expires_at) = (stored.id, stored.developer_id, stored.expires_at);
    if chrono::Utc::now() > expires_at {
        return Err(ApiError::Unauthorized); // 401 : expiré, redemander
    }

    // Transaction : consommer le token + activer le compte.
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("tx: {e}")))?;

    sqlx::query!(
        "UPDATE email_verification_tokens SET used_at = now() WHERE id = $1",
        row_id
    )
    .execute(&mut *tx)
    .await?;

    sqlx::query!(
        "UPDATE developers SET verify_compte = true, status = 'active' WHERE id = $1",
        developer_id,
    )
    .execute(&mut *tx)
    .await?;

    tx.commit()
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("tx commit: {e}")))?;

    tracing::info!(dev = %developer_id, "console account verified & active");

    Ok((
        StatusCode::OK,
        "Compte vérifié — vous pouvez vous connecter.".into(),
    ))
}

/// POST /console/auth/login — vérifications séquentielles niveau par niveau :
///   1. L'adresse e-mail existe (`404 email_not_found`)
///   2. Le mot de passe Argon2id est correct (`401 invalid_password`)
///   3. Le compte est actif (`status == "active"`, `403 account_inactive`)
///   4. L'adresse e-mail est vérifiée (`verify_compte == true`, `403 email_not_verified`)
///
/// Puis émet le JWT console (audience dédiée) + refresh développeur.
pub async fn login(
    State(state): State<AppState>,
    Extension(ip): Extension<crate::gateway::auth_throttle::ClientIp>,
    Json(body): Json<ConsoleLoginRequest>,
) -> Result<Json<ApiResponse<serde_json::Value>>, ApiError> {
    // Niveau 0a : captcha Cloudflare Turnstile (si secret configuré).
    crate::gateway::turnstile::verify(body.turnstile_token.as_deref().unwrap_or(""), Some(&ip.0))
        .await?;

    // Niveau 0 : anti brute-force (IP + email) — 5 essais / 15 min.
    crate::gateway::auth_throttle::throttle(
        &state,
        "login",
        &format!("{}:{}", ip.0, body.email.to_lowercase()),
        crate::gateway::auth_throttle::limits::LOGIN_MAX,
        crate::gateway::auth_throttle::limits::LOGIN_WINDOW.as_secs() as i64,
    )
    .await?;

    // Niveau 1 : vérifier si l'adresse e-mail existe.
    let developer = sqlx::query!(
        "SELECT id, password_hash, verify_compte, status FROM developers WHERE email = $1",
        body.email,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::AuthStep {
        status: StatusCode::NOT_FOUND,
        code: "email_not_found",
        message: "email address not found",
    })?;

    // Niveau 2 : vérifier si le mot de passe est correct (échec → audit).
    let parsed = PasswordHash::new(&developer.password_hash)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("argon2 parse: {e}")))?;
    if Argon2::default()
        .verify_password(body.password.as_bytes(), &parsed)
        .is_err()
    {
        crate::console::audit::record(
            &state.db,
            Some(developer.id),
            None,
            crate::console::audit::actions::LOGIN_FAILED,
            &body.email,
            &ip.0,
            false,
            serde_json::json!({ "reason": "bad_password" }),
        )
        .await;
        return Err(ApiError::AuthStep {
            status: StatusCode::UNAUTHORIZED,
            code: "invalid_password",
            message: "incorrect password",
        });
    }

    // Niveau 3 : vérifier si le compte est actif.
    if developer.status != "active" {
        return Err(ApiError::AuthStep {
            status: StatusCode::FORBIDDEN,
            code: "account_inactive",
            message: "account is not active",
        });
    }

    // Niveau 4 : vérifier si l'adresse e-mail est vérifiée.
    if !developer.verify_compte {
        return Err(ApiError::AuthStep {
            status: StatusCode::FORBIDDEN,
            code: "email_not_verified",
            message: "email address is not verified",
        });
    }

    // Connexion acceptée (avec ou sans 2FA à suivre) → audit + reset throttle.
    crate::console::audit::record(
        &state.db,
        Some(developer.id),
        None,
        crate::console::audit::actions::LOGIN,
        &body.email,
        &ip.0,
        true,
        serde_json::json!({}),
    )
    .await;
    crate::gateway::auth_throttle::clear(
        &state,
        "login",
        &format!("{}:{}", ip.0, body.email.to_lowercase()),
    )
    .await;

    // Niveau 5 : double authentification (email 2FA ou TOTP) — la réponse
    // devient `mfa_required` avec un mfa_token opaque (10 min) ; le client
    // l'échange contre la paire de tokens via /console/auth/mfa/challenge.
    let mfa_row = crate::console::mfa::load_row(&state, developer.id).await?;
    if mfa_row.email_2fa_enabled || mfa_row.totp_enabled {
        let challenge =
            crate::console::mfa::start_login_challenge(&state, developer.id, body.email.trim())
                .await?;
        return Ok(Json(ApiResponse::from(serde_json::json!({
            "mfa_required": true,
            "mfa_token": challenge.mfa_token,
            "email_2fa": challenge.email_2fa,
        }))));
    }

    let access = sign_console_token(&state, developer.id)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("jwt: {e}")))?;

    // Refresh développeur : opaque, hashé, 30 jours — table dédiée
    // (refresh_tokens référence users niveau 2, jamais developers).
    let refresh = generate_token();
    sqlx::query!(
        r#"
        INSERT INTO console_refresh_tokens (id, developer_id, token_hash, expires_at, device_name, platform)
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
        Uuid::now_v7(),
        developer.id,
        hash_token(&refresh),
        chrono::Utc::now() + chrono::Duration::days(state.config.refresh_token_ttl_days),
        body.device.device_name,
        body.device.platform,
    )
    .execute(&state.db)
    .await?;

    tracing::info!(dev = %developer.id, "console login");

    Ok(Json(ApiResponse::from(serde_json::json!({
        "access_token": access,
        "refresh_token": refresh,
        "expires_in": state.config.access_token_ttl_secs,
        "developer_id": developer.id,
    }))))
}

/// POST /console/auth/refresh — rotation du refresh token développeur.
pub async fn refresh(
    State(state): State<AppState>,
    Json(body): Json<ConsoleRefreshRequest>,
) -> Result<Json<ApiResponse<ConsoleTokenPair>>, ApiError> {
    let stored = sqlx::query!(
        "SELECT id, developer_id, expires_at FROM console_refresh_tokens
         WHERE token_hash = $1 AND revoked_at IS NULL",
        hash_token(&body.refresh_token),
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::Unauthorized)?;

    let (row_id, developer_id, expires_at) = (stored.id, stored.developer_id, stored.expires_at);
    if chrono::Utc::now() > expires_at {
        return Err(ApiError::Unauthorized);
    }

    // Rotation : révoque l'ancien, en émet un nouveau.
    let new_refresh = generate_token();
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("tx: {e}")))?;

    sqlx::query!(
        "UPDATE console_refresh_tokens SET revoked_at = now() WHERE id = $1",
        row_id
    )
    .execute(&mut *tx)
    .await?;

    sqlx::query!(
        r#"
        INSERT INTO console_refresh_tokens (id, developer_id, token_hash, expires_at, device_name, platform)
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
        Uuid::now_v7(),
        developer_id,
        hash_token(&new_refresh),
        chrono::Utc::now() + chrono::Duration::days(state.config.refresh_token_ttl_days),
        body.device.device_name,
        body.device.platform,
    )
    .execute(&mut *tx)
    .await?;

    tx.commit()
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("tx commit: {e}")))?;

    let access = sign_console_token(&state, developer_id)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("jwt: {e}")))?;

    Ok(Json(ApiResponse::from(ConsoleTokenPair {
        access_token: access,
        refresh_token: new_refresh,
        expires_in: state.config.access_token_ttl_secs,
        developer_id,
    })))
}

/// POST /console/auth/logout — révoque le refresh token développeur courant
/// (idempotent, le token est le secret).
pub async fn logout(
    State(state): State<AppState>,
    Json(body): Json<ConsoleRefreshRequest>,
) -> Result<StatusCode, ApiError> {
    sqlx::query!(
        "UPDATE console_refresh_tokens SET revoked_at = now()
         WHERE token_hash = $1 AND revoked_at IS NULL",
        hash_token(&body.refresh_token),
    )
    .execute(&state.db)
    .await?;

    Ok(StatusCode::NO_CONTENT)
}
