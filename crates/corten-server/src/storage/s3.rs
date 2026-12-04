//! Client S3 minimal (AWS Signature V4) pour MinIO — PUT/GET/DELETE.
//!
//! Zéro SDK : la signature V4 n'a besoin que de HMAC-SHA256 (hmac, sha2 —
//! déjà dans le workspace pour le chiffrement). On supporte exactement
//! les 3 verbes du module STORAGE, en path-style (MinIO).
//!
//! Config : CORTEN_S3_ENDPOINT (http://localhost:9002), CORTEN_S3_BUCKET
//! (corten), CORTEN_S3_ACCESS_KEY / CORTEN_S3_SECRET_KEY. Absents → le
//! module STORAGE retombe en mode "metadata only" (dev sans MinIO).

use corten_core::ApiError;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct S3Config {
    pub endpoint: String, // http://localhost:9002 (sans /bucket)
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
}

impl S3Config {
    pub fn from_env() -> Option<Self> {
        let endpoint = std::env::var("CORTEN_S3_ENDPOINT").ok()?;
        let bucket = std::env::var("CORTEN_S3_BUCKET").unwrap_or_else(|_| "corten".into());
        let access_key = std::env::var("CORTEN_S3_ACCESS_KEY").ok()?;
        let secret_key = std::env::var("CORTEN_S3_SECRET_KEY").ok()?;
        if endpoint.is_empty() || access_key.is_empty() {
            return None;
        }
        Some(Self {
            endpoint: endpoint.trim_end_matches('/').to_string(),
            bucket,
            access_key,
            secret_key,
        })
    }
}

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("hmac accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Requête S3 signée V4. V1 : région us-east-1 (MinIO l'ignore), service s3.
/// Encode un chemin S3 en pourcentage (garde '/', encode le reste —
/// espaces, accents, parenthèses des noms de fichiers téléphone).
fn encode_s3_path(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for byte in key.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{:02X}", byte)),
        }
    }
    out
}

async fn signed_request(
    cfg: &S3Config,
    method: &str,
    key: &str,
    body: Vec<u8>,
    content_type: Option<&str>,
) -> Result<reqwest::Response, ApiError> {
    let encoded_key = encode_s3_path(key);
    let url = if key.is_empty() {
        format!("{}/{}", cfg.endpoint, cfg.bucket)
    } else {
        format!("{}/{}/{}", cfg.endpoint, cfg.bucket, encoded_key)
    };
    // SigV4 : le host inclut le PORT non standard (S3 doit voir
    // "localhost:9002", pas "localhost").
    let parsed = reqwest::Url::parse(&url)
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("s3 url: {e}")))?;
    let host = match parsed.port() {
        Some(port) => format!("{}:{port}", parsed.host_str().unwrap_or_default()),
        None => parsed.host_str().unwrap_or_default().to_string(),
    };

    let now = chrono::Utc::now();
    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();

    let payload_hash = if body.is_empty() {
        EMPTY_SHA256.to_string()
    } else {
        hex(&Sha256::digest(&body))
    };

    // Canonical request (les headers signés : content-type, host,
    // x-amz-content-sha256, x-amz-date — dans l'ordre lexicographique).
    let content_type_header = content_type.unwrap_or("application/octet-stream");
    let canonical_headers = format!(
        "content-type:{content_type_header}\nhost:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
    );
    let canonical_uri = if key.is_empty() {
        format!("/{}", cfg.bucket)
    } else {
        format!("/{}/{}", cfg.bucket, encoded_key)
    };
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n\n{canonical_headers}\ncontent-type;host;x-amz-content-sha256;x-amz-date\n{payload_hash}",
    );

    // String to sign
    let scope = format!("{date_stamp}/us-east-1/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex(&Sha256::digest(canonical_request.as_bytes()))
    );

    // Signing key
    let k_date = hmac_sha256(
        format!("AWS4{}", cfg.secret_key).as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, b"us-east-1");
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature={signature}",
        cfg.access_key, scope,
    );

    let client = reqwest::Client::new();
    let mut req = client
        .request(
            reqwest::Method::from_bytes(method.as_bytes()).expect("valid method"),
            &url,
        )
        .header("Authorization", authorization)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_hash);

    // content-type: signé ci-dessus comme octet-stream — cohérent.
    req = req.header("Content-Type", "application/octet-stream");
    if !body.is_empty() {
        req = req.body(body);
    }

    req.send()
        .await
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("s3 request: {e}")))
}

/// PUT : écrit les octets. MinIO crée le bucket à la demande ? Non —
/// `ensure_bucket` gère ça.
pub async fn put(cfg: &S3Config, key: &str, body: Vec<u8>) -> Result<(), ApiError> {
    let res = signed_request(cfg, "PUT", key, body, None).await?;
    if !res.status().is_success() {
        let status = res.status();
        let text = res.text().await.unwrap_or_default();
        return Err(ApiError::Internal(anyhow::anyhow!(
            "s3 put {}: {} — {}",
            key,
            status,
            text
        )));
    }
    Ok(())
}

/// GET : lit les octets.
pub async fn get(cfg: &S3Config, key: &str) -> Result<Vec<u8>, ApiError> {
    let res = signed_request(cfg, "GET", key, Vec::new(), None).await?;
    if !res.status().is_success() {
        return Err(ApiError::NotFound("file bytes".into()));
    }
    res.bytes()
        .await
        .map(|b| b.to_vec())
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("s3 read: {e}")))
}

/// DELETE : supprime l'objet (idempotent en S3 — 204 même si absent).
pub async fn delete(cfg: &S3Config, key: &str) -> Result<(), ApiError> {
    let res = signed_request(cfg, "DELETE", key, Vec::new(), None).await?;
    // 204 attendu ; 404 traité comme succès (idempotence).
    if res.status().as_u16() != 204 && !res.status().is_success() {
        return Err(ApiError::Internal(anyhow::anyhow!(
            "s3 delete: {}",
            res.status()
        )));
    }
    Ok(())
}

/// Crée le bucket s'il n'existe pas (au boot, une fois).
/// PUT signé sur /<bucket> : 200 (créé) ou 409 (existant) = succès.
pub async fn ensure_bucket(cfg: &S3Config) -> Result<(), ApiError> {
    let res = signed_request(cfg, "PUT", "", Vec::new(), None).await?;
    match res.status().as_u16() {
        200 | 409 => Ok(()), // ok ou déjà existant
        code => Err(ApiError::Internal(anyhow::anyhow!(
            "s3 ensure bucket: {code}"
        ))),
    }
}
