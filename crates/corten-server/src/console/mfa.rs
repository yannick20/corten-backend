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

/// Recovery codes : 10 codes de secours à usage unique (affichés
/// `XXXX-XXXX-XXXX`, alphabet sans ambiguïté), hashés SHA-256 du canon
/// SANS tirets — l'entrée utilisateur est normalisée avant comparaison.
const RECOVERY_COUNT: usize = 10;
const RECOVERY_ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";

/// (codes affichables, hashes stockés).
fn generate_recovery_codes() -> (Vec<String>, Vec<String>) {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let mut codes = Vec::with_capacity(RECOVERY_COUNT);
    let mut hashes = Vec::with_capacity(RECOVERY_COUNT);
    for _ in 0..RECOVERY_COUNT {
        let canonical: String = (0..12)
            .map(|_| {
                let i = rng.gen_range(0..RECOVERY_ALPHABET.len());
                RECOVERY_ALPHABET[i] as char
            })
            .collect();
        codes.push(format!(
            "{}-{}-{}",
            &canonical[0..4],
            &canonical[4..8],
            &canonical[8..12]
        ));
        hashes.push(sha256_hex(canonical.as_bytes()));
    }
    (codes, hashes)
}

/// Normalise une entrée recovery code (majuscules, sans séparateurs).
fn normalize_recovery_code(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Consomme UN recovery code s'il correspond. Retourne true si consommé.
/// Les hash sont stockés en tableau JSONB ; un code utilisé est retiré
/// de la liste (usage unique).
async fn consume_recovery_code(
    db: &sqlx::PgPool,
    developer_id: Uuid,
    code: &str,
) -> Result<bool, ApiError> {
    let canonical = normalize_recovery_code(code);
    if canonical.len() != 12 {
        return Ok(false);
    }
    let hash = sha256_hex(canonical.as_bytes());
    let hashes = sqlx::query!(
        "SELECT recovery_hashes FROM developer_mfa WHERE developer_id = $1",
        developer_id
    )
    .fetch_optional(db)
    .await?
    .map(|r| r.recovery_hashes)
    .unwrap_or_else(|| serde_json::json!([]));

    let list = hashes.as_array().cloned().unwrap_or_default();
    if !list.iter().any(|v| v.as_str() == Some(hash.as_str())) {
        return Ok(false);
    }
    let remaining: Vec<&serde_json::Value> = list
        .iter()
        .filter(|v| v.as_str() != Some(hash.as_str()))
        .collect();
    sqlx::query!(
        "UPDATE developer_mfa SET recovery_hashes = $2, updated_at = now() WHERE developer_id = $1",
        developer_id,
        serde_json::to_value(remaining).map_err(|e| ApiError::Internal(anyhow::anyhow!("{e}")))?,
    )
    .execute(db)
    .await?;
    Ok(true)
}

/// Récupère le nombre de codes de secours restants (0 si aucun).
pub(crate) async fn recovery_remaining(
    db: &sqlx::PgPool,
    developer_id: Uuid,
) -> Result<i32, ApiError> {
    let n: Option<i32> = sqlx::query_scalar!(
        r#"
        SELECT jsonb_array_length(recovery_hashes)::int AS "n!"
        FROM developer_mfa WHERE developer_id = $1
        "#,
        developer_id,
    )
    .fetch_optional(db)
    .await
    .map_err(|e| ApiError::Internal(anyhow::anyhow!("db: {e}")))?;
    Ok(n.unwrap_or(0))
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn dev_key(state: &AppState, developer_id: Uuid) -> [u8; 32] {
    crate::console::documents::developer_key(&state.config.encryption_master_key, developer_id)
}

/// Clés développeur acceptées à l'ouverture (rotation master key).
fn dev_keys(state: &AppState, _developer_id: Uuid) -> Vec<String> {
    state.config.encryption_master_keys.clone()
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
    /// Codes de secours restants (0 si aucun).
    pub recovery_codes_remaining: i32,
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
    let recovery_codes_remaining = recovery_remaining(&state.db, ctx.0.developer_id()).await?;
    Ok(Json(ApiResponse::from(MfaStatusDto {
        email_2fa_enabled: row.email_2fa_enabled,
        totp_enabled: row.totp_enabled,
        recovery_codes_remaining,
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

    crate::console::audit::record(
        &state.db,
        Some(developer_id),
        None,
        crate::console::audit::actions::MFA_EMAIL_TOGGLE,
        "email 2FA",
        "",
        true,
        serde_json::json!({ "enabled": body.enabled }),
    )
    .await;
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
    let qr =
        qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Medium).unwrap_or_else(|_| {
            qrcodegen::QrCode::encode_text("otpauth", qrcodegen::QrCodeEcc::Medium)
                .expect("fallback qr")
        });
    let border = 2;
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
                    x + border,
                    y + border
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
) -> Result<Json<ApiResponse<TotpEnabledDto>>, ApiError> {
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

    let secret = crate::crypto::open_bytes_rotating(
        &dev_keys(&state, developer_id),
        |m| crate::console::documents::developer_key(m, developer_id),
        &pending,
    )?
    .0;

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

    // Codes de secours générés à l'activation (affichés UNE fois — hashés
    // en base). Régénérables via /console/auth/mfa/recovery/regenerate.
    let (codes, hashes) = generate_recovery_codes();
    sqlx::query!(
        "UPDATE developer_mfa SET recovery_hashes = $2, updated_at = now() WHERE developer_id = $1",
        developer_id,
        serde_json::to_value(&hashes).map_err(|e| ApiError::Internal(anyhow::anyhow!("{e}")))?,
    )
    .execute(&state.db)
    .await?;

    crate::console::audit::record(
        &state.db,
        Some(developer_id),
        None,
        crate::console::audit::actions::MFA_TOTP_ENABLED,
        "TOTP",
        "",
        true,
        serde_json::json!({}),
    )
    .await;
    tracing::info!(dev = %developer_id, "TOTP 2FA enabled (recovery codes generated)");
    Ok(Json(ApiResponse::from(TotpEnabledDto {
        recovery_codes: codes,
    })))
}

/// Réponse de l'activation TOTP : codes de secours, à télécharger immédiatement.
#[derive(Debug, Serialize)]
pub struct TotpEnabledDto {
    pub recovery_codes: Vec<String>,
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
    let secret = crate::crypto::open_bytes_rotating(
        &dev_keys(&state, developer_id),
        |m| crate::console::documents::developer_key(m, developer_id),
        &secret_enc,
    )?
    .0;
    if !verify_totp(&secret, body.code.trim()) {
        return Err(ApiError::BadRequest("invalid TOTP code".into()));
    }

    sqlx::query!(
        r#"
        UPDATE developer_mfa SET totp_enabled = false, totp_secret_enc = NULL,
               recovery_hashes = '[]'::jsonb, updated_at = now()
        WHERE developer_id = $1
        "#,
        developer_id,
    )
    .execute(&state.db)
    .await?;

    crate::console::audit::record(
        &state.db,
        Some(developer_id),
        None,
        crate::console::audit::actions::MFA_TOTP_DISABLED,
        "TOTP",
        "",
        true,
        serde_json::json!({}),
    )
    .await;
    tracing::info!(dev = %developer_id, "TOTP 2FA disabled (recovery codes cleared)");
    Ok(StatusCode::NO_CONTENT)
}

/// POST /console/auth/mfa/recovery/regenerate — nouveaux codes de secours
/// (TOTP requis, code actuel vérifié). Invalide les anciens codes.
pub async fn recovery_regenerate(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Json(body): Json<TotpVerifyRequest>,
) -> Result<Json<ApiResponse<TotpEnabledDto>>, ApiError> {
    let developer_id = ctx.0.developer_id();
    let row = load_row(&state, developer_id).await?;
    if !row.totp_enabled {
        return Err(ApiError::BadRequest("TOTP 2FA is not enabled".into()));
    }
    let Some(secret_enc) = row.totp_secret_enc else {
        return Err(ApiError::BadRequest("TOTP 2FA is not enabled".into()));
    };
    let secret = crate::crypto::open_bytes_rotating(
        &dev_keys(&state, developer_id),
        |m| crate::console::documents::developer_key(m, developer_id),
        &secret_enc,
    )?
    .0;
    if !verify_totp(&secret, body.code.trim()) {
        return Err(ApiError::BadRequest("invalid TOTP code".into()));
    }

    let (codes, hashes) = generate_recovery_codes();
    sqlx::query!(
        "UPDATE developer_mfa SET recovery_hashes = $2, updated_at = now() WHERE developer_id = $1",
        developer_id,
        serde_json::to_value(&hashes).map_err(|e| ApiError::Internal(anyhow::anyhow!("{e}")))?,
    )
    .execute(&state.db)
    .await?;

    crate::console::audit::record(
        &state.db,
        Some(developer_id),
        None,
        crate::console::audit::actions::RECOVERY_REGEN,
        "recovery codes",
        "",
        true,
        serde_json::json!({}),
    )
    .await;
    tracing::info!(dev = %developer_id, "recovery codes regenerated");
    Ok(Json(ApiResponse::from(TotpEnabledDto {
        recovery_codes: codes,
    })))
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
    Extension(ip): Extension<crate::gateway::auth_throttle::ClientIp>,
    Json(body): Json<MfaChallengeRequest>,
) -> Result<Json<ApiResponse<ConsoleTokenPair>>, ApiError> {
    // Anti brute-force sur les codes 2FA : 10 essais / 15 min / IP.
    crate::gateway::auth_throttle::throttle(
        &state,
        "challenge",
        &ip.0,
        crate::gateway::auth_throttle::limits::CHALLENGE_MAX,
        crate::gateway::auth_throttle::limits::CHALLENGE_WINDOW.as_secs() as i64,
    )
    .await?;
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

    let dev_keys_val = state.config.encryption_master_keys.clone();
    let mut code_ok = if row.email_2fa_enabled {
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
        let secret = crate::crypto::open_bytes_rotating(
            &dev_keys_val,
            |m| crate::console::documents::developer_key(m, row.developer_id),
            &secret_enc,
        )?
        .0;
        verify_totp(&secret, body.code.trim())
    } else {
        return Err(ApiError::AuthStep {
            status: StatusCode::UNAUTHORIZED,
            code: "invalid_mfa_token",
            message: "no 2FA method enabled",
        });
    };

    if !code_ok {
        // Fallback : recovery code (téléphone perdu / Authenticator vidé) —
        // usage unique, consommé atomiquement.
        code_ok = consume_recovery_code(&state.db, row.developer_id, &body.code).await?;
        if code_ok {
            crate::console::audit::record(
                &state.db,
                Some(row.developer_id),
                None,
                crate::console::audit::actions::RECOVERY_USED,
                &row.email,
                &ip.0,
                true,
                serde_json::json!({}),
            )
            .await;
            tracing::warn!(dev = %row.developer_id, "console login via recovery code");
        }
    }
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

    crate::console::audit::record(
        &state.db,
        Some(row.developer_id),
        None,
        crate::console::audit::actions::CHALLENGE,
        &row.email,
        &ip.0,
        true,
        serde_json::json!({}),
    )
    .await;
    crate::gateway::auth_throttle::clear(&state, "challenge", &ip.0).await;
    tracing::info!(dev = %row.developer_id, "console login via MFA challenge");

    Ok(Json(ApiResponse::from(ConsoleTokenPair {
        access_token: access,
        refresh_token: refresh,
        expires_in: state.config.access_token_ttl_secs,
        developer_id: row.developer_id,
    })))
}
