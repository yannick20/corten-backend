//! Double authentification développeur (2FA) — email + TOTP (RFC 6238).
//!
//! - Email 2FA : un code à 6 chiffres est envoyé à chaque login (10 min).
//! - TOTP : secret chiffré (AES-256-GCM, clé dérivée du développeur),
//!   enrollment en deux étapes (setup → verify), codes 30 s ±1 fenêtre.
//! - Login : si 2FA active, la réponse est `mfa_required` avec un
//!   `mfa_token` opaque (10 min) ; POST /console/auth/mfa/challenge
//!   échange le code contre la paire de tokens console.

use crate::gateway::RequireConsole;
use crate::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::console_auth::ConsoleTokenPair;
use corten_core::{ApiError, ApiResponse};
use hmac::Mac;
use serde::Deserialize;
use serde::Serialize;
use sha1::Sha1;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Utilitaires TOTP (RFC 6238, HMAC-SHA1, 6 chiffres, pas de 30 s)
// ---------------------------------------------------------------------------

fn totp_code(secret: &[u8], step: u64) -> String {
    let mut mac = hmac::Hmac::<Sha1>::new_from_slice(secret).expect("hmac accepts any key length");
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let bin = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    format!("{:06}", bin % 1_000_000)
}

fn verify_totp(secret: &[u8], code: &str) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        / 30;
    for step in now.saturating_sub(1)..=now + 1 {
        if totp_code(secret, step) == code {
            return true;
        }
    }
    false
}

/// Base32 RFC 4648 (alphabet standard, sans padding) pour l'URL otpauth.
fn base32_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    for chunk in data.chunks(5) {
        let mut buf = [0u8; 5];
        buf[..chunk.len()].copy_from_slice(chunk);
        let bits = ((buf[0] as u64) << 32)
            | ((buf[1] as u64) << 24)
            | ((buf[2] as u64) << 16)
            | ((buf[3] as u64) << 8)
            | (buf[4] as u64);
        let n = chunk.len() * 8;
        for i in (0..n).step_by(5) {
            let idx = ((bits >> (40 - (i + 5))) & 0x1f) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    out
}

fn random_secret() -> Vec<u8> {
    use rand::RngCore;
    let mut buf = vec![0u8; 20];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn dev_key(state: &AppState, developer_id: Uuid) -> [u8; 32] {
    crate::console::documents::developer_key(&state.config.encryption_master_key, developer_id)
}

fn now_plus(seconds: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now() + chrono::Duration::seconds(seconds)
}

// ---------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct MfaStatusDto {
    pub email_2fa_enabled: bool,
    pub totp_enabled: bool,
}

/// Row interne pour éviter les Option sur les BOOL NOT NULL.
#[derive(Debug, sqlx::FromRow)]
pub(crate) struct MfaRow {
    pub(crate) email_2fa_enabled: bool,
    pub(crate) totp_enabled: bool,
    totp_secret_enc: Option<Vec<u8>>,
}

pub(crate) async fn load_row(state: &AppState, developer_id: Uuid) -> Result<MfaRow, ApiError> {
    sqlx::query_as!(
        MfaRow,
        r#"
        SELECT COALESCE(email_2fa_enabled, false) AS "email_2fa_enabled!: bool",
               COALESCE(totp_enabled, false) AS "totp_enabled!: bool",
               totp_secret_enc
        FROM developer_mfa
        WHERE developer_id = $1
        "#,
        developer_id,
    )
    .fetch_optional(&state.db)
    .await
    .map(|r| {
        r.unwrap_or(MfaRow {
            email_2fa_enabled: false,
            totp_enabled: false,
            totp_secret_enc: None,
        })
    })
    .map_err(|e| ApiError::Internal(anyhow::anyhow!("db: {e}")))
}

/// GET /console/auth/mfa — statut 2FA du développeur.
pub async fn mfa_status(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
) -> Result<Json<ApiResponse<MfaStatusDto>>, ApiError> {
    let row = load_row(&state, ctx.0.developer_id()).await?;
    Ok(Json(ApiResponse::from(MfaStatusDto {
        email_2fa_enabled: row.email_2fa_enabled,
        totp_enabled: row.totp_enabled,
    })))
}

#[derive(Debug, Deserialize)]
pub struct ToggleEmailMfa {
    pub enabled: bool,
}

/// POST /console/auth/mfa/email — active/désactive la 2FA par email.
pub async fn toggle_email_mfa(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Json(body): Json<ToggleEmailMfa>,
) -> Result<StatusCode, ApiError> {
    let developer_id = ctx.0.developer_id();
    sqlx::query!(
        r#"
        INSERT INTO developer_mfa (developer_id, email_2fa_enabled)
        VALUES ($1, $2)
        ON CONFLICT (developer_id) DO UPDATE SET
            email_2fa_enabled = EXCLUDED.email_2fa_enabled,
            updated_at = now()
        "#,
        developer_id,
        body.enabled,
    )
    .execute(&state.db)
    .await?;

    tracing::info!(dev = %developer_id, email_2fa = body.enabled, "email 2FA toggled");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Serialize)]
pub struct TotpSetupDto {
    pub secret_base32: String,
    pub otpauth_url: String,
    /// QR code du lien otpauth:// en SVG (rendu inline par la console).
    pub qr_svg: String,
}

/// Rendu SVG d'un QR code (module 4px, marge 16px, style sombre).
fn qr_svg(text: &str) -> String {
    let mut qr =
        qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Medium).unwrap_or_else(|_| {
            qrcodegen::QrCode::encode_text("otpauth", qrcodegen::QrCodeEcc::Medium)
                .expect("fallback qr")
        });
    let border: i32 = 2;
    let size = (qr.size() + 2 * border) as usize;
    let mut svg = String::with_capacity(size * size * 4 + 128);
    svg.push_str(&format!(
        "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 {size} {size}' shape-rendering='crispEdges'>"
    ));
    svg.push_str("<rect width='100%' height='100%' fill='#16161A'/>");
    for y in 0..qr.size() {
        for x in 0..qr.size() {
            if qr.get_module(x, y) {
                svg.push_str(&format!(
                    "<rect x='{}' y='{}' width='1' height='1' fill='#F4F4F6'/>",
                    x + border as i32,
                    y + border as i32
                ));
            }
        }
    }
    svg.push_str("</svg>");
    svg
}

/// POST /console/auth/mfa/totp/setup — génère le secret (stocké chiffré,
/// inactif jusqu'à verify) et renvoie l'URL otpauth:// + le secret base32.
pub async fn totp_setup(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
) -> Result<Json<ApiResponse<TotpSetupDto>>, ApiError> {
    let developer_id = ctx.0.developer_id();
    let secret = random_secret();
    let key = dev_key(&state, developer_id);
    let secret_enc = crate::crypto::seal_bytes(&key, &secret)?;

    sqlx::query!(
        r#"
        INSERT INTO developer_mfa (developer_id, pending_secret_enc)
        VALUES ($1, $2)
        ON CONFLICT (developer_id) DO UPDATE SET
            pending_secret_enc = EXCLUDED.pending_secret_enc,
            updated_at = now()
        "#,
        developer_id,
        secret_enc,
    )
    .execute(&state.db)
    .await?;

    let secret_base32 = base32_encode(&secret);
    let otpauth_url = format!(
        "otpauth://totp/Corten%20Admin:{developer_id}?secret={secret_base32}&issuer=Corten&algorithm=SHA1&digits=6&period=30"
    );

    let qr_svg = qr_svg(&otpauth_url);

    Ok(Json(ApiResponse::from(TotpSetupDto {
        secret_base32,
        otpauth_url,
        qr_svg,
    })))
}

#[derive(Debug, Deserialize)]
pub struct TotpVerifyRequest {
    pub code: String,
}

/// POST /console/auth/mfa/totp/verify — vérifie le code TOTP contre le
/// secret en attente et active la 2FA TOTP.
pub async fn totp_verify(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Json(body): Json<TotpVerifyRequest>,
) -> Result<StatusCode, ApiError> {
    let developer_id = ctx.0.developer_id();
    let pending = sqlx::query!(
        "SELECT pending_secret_enc FROM developer_mfa WHERE developer_id = $1",
        developer_id,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::BadRequest("no TOTP setup in progress".into()))?
    .pending_secret_enc
    .ok_or(ApiError::BadRequest("no TOTP setup in progress".into()))?;

    let key = dev_key(&state, developer_id);
    let secret = crate::crypto::open_bytes(&key, &pending)?;

    if !verify_totp(&secret, body.code.trim()) {
        return Err(ApiError::BadRequest("invalid TOTP code".into()));
    }

    sqlx::query!(
        r#"
        UPDATE developer_mfa SET
            totp_secret_enc = pending_secret_enc,
            totp_enabled = true,
            pending_secret_enc = NULL,
            updated_at = now()
        WHERE developer_id = $1
        "#,
        developer_id,
    )
    .execute(&state.db)
    .await?;

    tracing::info!(dev = %developer_id, "TOTP 2FA enabled");
    Ok(StatusCode::NO_CONTENT)
}

/// POST /console/auth/mfa/totp/disable — désactive la 2FA TOTP (code requis).
pub async fn totp_disable(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Json(body): Json<TotpVerifyRequest>,
) -> Result<StatusCode, ApiError> {
    let developer_id = ctx.0.developer_id();
    let row = load_row(&state, developer_id).await?;
    if !row.totp_enabled {
        return Err(ApiError::BadRequest("TOTP 2FA is not enabled".into()));
    }
    let Some(secret_enc) = row.totp_secret_enc else {
        return Err(ApiError::BadRequest("TOTP 2FA is not enabled".into()));
    };
    let key = dev_key(&state, developer_id);
    let secret = crate::crypto::open_bytes(&key, &secret_enc)?;
    if !verify_totp(&secret, body.code.trim()) {
        return Err(ApiError::BadRequest("invalid TOTP code".into()));
    }

    sqlx::query!(
        r#"
        UPDATE developer_mfa SET totp_enabled = false, totp_secret_enc = NULL, updated_at = now()
        WHERE developer_id = $1
        "#,
        developer_id,
    )
    .execute(&state.db)
    .await?;

    tracing::info!(dev = %developer_id, "TOTP 2FA disabled");
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Challenge login (mfa_token + code)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct MfaRequiredDto {
    pub mfa_required: bool,
    pub mfa_token: String,
    pub email_2fa: bool,
}

/// Émis par `login` quand une 2FA est active — stocke le hash du token
/// opaque (10 min) et, pour la 2FA email, génère + envoie le code à 6
/// chiffres. Renvoie le token opaque et le flag email_2fa.
pub async fn start_login_challenge(
    state: &AppState,
    developer_id: Uuid,
    developer_email: &str,
) -> Result<MfaRequiredDto, ApiError> {
    let row = load_row(state, developer_id).await?;

    let mfa_token = crate::console::generate_token();
    let token_hash = sha256_hex(mfa_token.as_bytes());

    sqlx::query!(
        r#"
        INSERT INTO developer_mfa (developer_id, mfa_token_hash, mfa_token_expires)
        VALUES ($1, $2, $3)
        ON CONFLICT (developer_id) DO UPDATE SET
            mfa_token_hash = EXCLUDED.mfa_token_hash,
            mfa_token_expires = EXCLUDED.mfa_token_expires,
            updated_at = now()
        "#,
        developer_id,
        token_hash,
        now_plus(600),
    )
    .execute(&state.db)
    .await?;

    let mut email_2fa = false;
    if row.email_2fa_enabled {
        email_2fa = true;
        let code: String = {
            use rand::Rng;
            let mut rng = rand::thread_rng();
            (0..6).map(|_| rng.gen_range(0..=9).to_string()).collect()
        };
        sqlx::query!(
            r#"
            UPDATE developer_mfa SET
                mfa_code_hash = $2, mfa_code_expires = $3, updated_at = now()
            WHERE developer_id = $1
            "#,
            developer_id,
            sha256_hex(code.as_bytes()),
            now_plus(600),
        )
        .execute(&state.db)
        .await?;

        let email = crate::mailer::Email {
            to: developer_email.to_owned(),
            subject: "Corten Admin — code de vérification".into(),
            html: crate::mailer::corten_envelope(
                "Code de vérification",
                &format!(
                    "<p style=\"font-family:'Inter',Helvetica,Arial,sans-serif;font-size:14px;color:#e4e1e8;margin:0;\">Votre code de vérification :</p><p style=\"font-family:'JetBrains Mono',monospace;font-size:28px;font-weight:700;color:#F2A65A;margin:12px 0;\">{code}</p><p style=\"font-family:'Inter',Helvetica,Arial,sans-serif;font-size:12px;color:#9A9AA4;margin:0;\">Valable 10 minutes. Si vous n'êtes pas à l'origine de cette connexion, changez votre mot de passe.</p>"
                ),
            ),
        };
        if let Err(e) = state.mailer.send(&email).await {
            tracing::error!(dev = %developer_id, "mfa email send failed: {e}");
            return Err(ApiError::Internal(anyhow::anyhow!(
                "failed to send MFA email"
            )));
        }
    }

    Ok(MfaRequiredDto {
        mfa_required: true,
        mfa_token,
        email_2fa,
    })
}

#[derive(Debug, Deserialize)]
pub struct MfaChallengeRequest {
    pub mfa_token: String,
    pub code: String,
}

/// POST /console/auth/mfa/challenge — échange (mfa_token, code) contre la
/// paire de tokens console. Le code est le code email OU le code TOTP
/// selon la 2FA activée.
pub async fn mfa_challenge(
    State(state): State<AppState>,
    Json(body): Json<MfaChallengeRequest>,
) -> Result<Json<ApiResponse<ConsoleTokenPair>>, ApiError> {
    let token_hash = sha256_hex(body.mfa_token.as_bytes());
    let now = chrono::Utc::now();

    let row = sqlx::query!(
        r#"
        SELECT m.developer_id, d.email,
               COALESCE(m.email_2fa_enabled, false) AS "email_2fa_enabled!: bool",
               COALESCE(m.totp_enabled, false) AS "totp_enabled!: bool",
               m.totp_secret_enc, m.mfa_code_hash, m.mfa_code_expires
        FROM developer_mfa m
        JOIN developers d ON d.id = m.developer_id
        WHERE m.mfa_token_hash = $1 AND m.mfa_token_expires > $2
        "#,
        token_hash,
        now,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::AuthStep {
        status: StatusCode::UNAUTHORIZED,
        code: "invalid_mfa_token",
        message: "MFA session expired, log in again",
    })?;

    let dev_key_val = dev_key(&state, row.developer_id);
    let code_ok = if row.email_2fa_enabled {
        // 2FA email : comparer le hash du code (10 min).
        let Some(hash) = row.mfa_code_hash.as_deref() else {
            return Err(ApiError::AuthStep {
                status: StatusCode::UNAUTHORIZED,
                code: "invalid_mfa_code",
                message: "no code pending, log in again",
            });
        };
        let Some(expires) = row.mfa_code_expires else {
            return Err(ApiError::AuthStep {
                status: StatusCode::UNAUTHORIZED,
                code: "invalid_mfa_code",
                message: "code expired, log in again",
            });
        };
        expires > now && hash == sha256_hex(body.code.trim().as_bytes())
    } else if row.totp_enabled {
        // 2FA TOTP.
        let Some(secret_enc) = row.totp_secret_enc else {
            return Err(ApiError::AuthStep {
                status: StatusCode::UNAUTHORIZED,
                code: "invalid_mfa_code",
                message: "TOTP not enrolled",
            });
        };
        let secret = crate::crypto::open_bytes(&dev_key_val, &secret_enc)?;
        verify_totp(&secret, body.code.trim())
    } else {
        return Err(ApiError::AuthStep {
            status: StatusCode::UNAUTHORIZED,
            code: "invalid_mfa_token",
            message: "no 2FA method enabled",
        });
    };

    if !code_ok {
        return Err(ApiError::AuthStep {
            status: StatusCode::UNAUTHORIZED,
            code: "invalid_mfa_code",
            message: "invalid verification code",
        });
    }

    // Consommer le challenge.
    sqlx::query!(
        r#"
        UPDATE developer_mfa SET
            mfa_token_hash = NULL, mfa_token_expires = NULL,
            mfa_code_hash = NULL, mfa_code_expires = NULL, updated_at = now()
        WHERE developer_id = $1
        "#,
        row.developer_id,
    )
    .execute(&state.db)
    .await?;

    let access = crate::console::sign_console_token(&state, row.developer_id)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("jwt: {e}")))?;
    let refresh = crate::console::generate_token();
    sqlx::query!(
        r#"
        INSERT INTO console_refresh_tokens (id, developer_id, token_hash, expires_at, device_name, platform)
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
        Uuid::now_v7(),
        row.developer_id,
        crate::console::hash_token(&refresh),
        now_plus(state.config.refresh_token_ttl_days as i64 * 86_400),
        "MFA challenge",
        "console",
    )
    .execute(&state.db)
    .await?;

    tracing::info!(dev = %row.developer_id, "console login via MFA challenge");

    Ok(Json(ApiResponse::from(ConsoleTokenPair {
        access_token: access,
        refresh_token: refresh,
        expires_in: state.config.access_token_ttl_secs,
        developer_id: row.developer_id,
    })))
}
