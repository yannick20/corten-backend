//! Chiffrement applicatif : HKDF (dérivation par projet) + AES-256-GCM.
//!
//! ADR #4 : clé de chiffrement dérivée par projet — isolation
//! cryptographique des tenants, pas de clé unique critique.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine;
use corten_core::ApiError;
use hkdf::Hkdf;
use sha2::Sha256;
use uuid::Uuid;

/// Dérive la clé de 256 bits d'un projet via HKDF-SHA256.
pub fn project_key(master_key: &str, project_id: uuid::Uuid) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(b"corten-project-key-v1"), master_key.as_bytes());
    let mut out = [0u8; 32];
    let info = format!("project:{project_id}");
    hk.expand(info.as_bytes(), &mut out)
        .expect("32 bytes valid");
    out
}

/// Chiffre une valeur JSON → base64(nonce || ciphertext+tag).
pub fn seal(key: &[u8; 32], value: &serde_json::Value) -> Result<String, ApiError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));

    let nonce_bytes = rand::random::<[u8; 12]>();
    let nonce = Nonce::from_slice(&nonce_bytes);

    let plaintext =
        serde_json::to_vec(value).map_err(|e| ApiError::Internal(anyhow::anyhow!("json: {e}")))?;

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &plaintext,
                aad: b"corten-doc",
            },
        )
        .map_err(|_| ApiError::Internal(anyhow::anyhow!("aes-gcm encrypt failed")))?;

    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);

    Ok(base64::engine::general_purpose::STANDARD.encode(out))
}

/// Déchiffre base64(nonce || ciphertext+tag) → valeur JSON.
pub fn open(key: &[u8; 32], sealed: &str) -> Result<serde_json::Value, ApiError> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(sealed)
        .map_err(|_| ApiError::BadRequest("invalid encrypted payload".into()))?;

    if raw.len() < 12 + 16 {
        return Err(ApiError::BadRequest("invalid encrypted payload".into()));
    }

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let (nonce_bytes, ciphertext) = raw.split_at(12);

    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: b"corten-doc",
            },
        )
        .map_err(|_| ApiError::BadRequest("decryption failed".into()))?;

    serde_json::from_slice(&plaintext).map_err(|e| ApiError::Internal(anyhow::anyhow!("json: {e}")))
}

/// Chiffre des octets bruts (fichiers) → base64(nonce || ciphertext+tag).
pub fn seal_bytes(key: &[u8; 32], bytes: &[u8]) -> Result<String, ApiError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce_bytes = rand::random::<[u8; 12]>();
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: bytes,
                aad: b"corten-file",
            },
        )
        .map_err(|_| ApiError::Internal(anyhow::anyhow!("aes-gcm encrypt failed")))?;

    let mut out = Vec::with_capacity(12 + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(base64::engine::general_purpose::STANDARD.encode(out))
}

/// Token signé courte durée pour une URL de fichier (HMAC-SHA256).
/// Format : base64url(file_id.exp.signature)
pub fn sign_file_token(key: &[u8; 32], file_id: &Uuid, ttl_secs: i64) -> String {
    use hmac::{Hmac, Mac};

    use sha2::Sha256;

    let exp = chrono::Utc::now().timestamp() + ttl_secs;
    let payload = format!("{}.{exp}", file_id);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key size");
    mac.update(payload.as_bytes());
    let sig = mac.finalize().into_bytes();

    format!(
        "{}.{}",
        exp,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig)
    )
}
