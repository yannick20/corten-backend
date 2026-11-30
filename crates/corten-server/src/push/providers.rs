//! Providers push natifs réels : FCM HTTP v1 (Android) et APNs (iOS).
//!
//! FCM  : OAuth2 service account → access token (cache 1 h) →
//!        POST fcm.googleapis.com/v1/{project}/messages:send
//! APNs : JWT ES256 signé avec la clé .p8 →
//!        POST api.push.apple.com/3/device/{token} (HTTP/2)
//!
//! Les deux traduisent leurs erreurs vers la sémantique du dispatcher :
//! DeadToken (purge du device) ou Transient (retry).

use serde_json::json;

// ---------------------------------------------------------------------------
// FCM (Android) — HTTP v1 + OAuth2 service account
// ---------------------------------------------------------------------------

/// Le chemin du jeton d'erreur qui signale un token mort.
const FCM_UNREGISTERED: &str = "UNREGISTERED";

#[derive(Debug)]
pub enum FcmError {
    /// Token d'appareil mort (UNREGISTERED) : purge du device.
    DeadToken,
    /// Erreur transitoire : retry.
    Transient(String),
}

/// Access token OAuth2 en cache (1 h — Google exige moins de 1 h).
static FCM_TOKEN_CACHE: std::sync::OnceLock<
    tokio::sync::RwLock<std::collections::HashMap<String, (String, std::time::Instant)>>,
> = std::sync::OnceLock::new();

/// Extrait project_id / client_email / private_key du service account JSON.
fn parse_service_account(sa: &serde_json::Value) -> Result<(String, String, String), FcmError> {
    let project = sa["project_id"]
        .as_str()
        .ok_or(FcmError::Transient(
            "service account missing project_id".into(),
        ))?
        .to_string();
    let email = sa["client_email"]
        .as_str()
        .ok_or(FcmError::Transient(
            "service account missing client_email".into(),
        ))?
        .to_string();
    let private_key = sa["private_key"]
        .as_str()
        .ok_or(FcmError::Transient(
            "service account missing private_key".into(),
        ))?
        .to_string();
    Ok((project, email, private_key))
}

/// Signe un JWT RS256 pour l'OAuth2 Google (scope FCM).
fn service_account_jwt(client_email: &str, private_key_pem: &str) -> Result<String, FcmError> {
    use jsonwebtoken::{Algorithm, EncodingKey, Header};
    use serde::{Deserialize, Serialize};

    #[derive(Serialize)]
    struct Claims {
        iss: String,
        scope: String,
        aud: String,
        exp: i64,
        iat: i64,
    }

    #[derive(Deserialize)]
    #[allow(dead_code)] // validation de structure uniquement
    struct Pkcs8Key {
        #[serde(rename = "type")]
        _t: String,
        private_key: String,
    }

    let now = chrono::Utc::now();
    let claims = Claims {
        iss: client_email.to_string(),
        scope: "https://www.googleapis.com/auth/firebase.messaging".into(),
        aud: "https://oauth2.googleapis.com/token".into(),
        exp: (now + chrono::Duration::hours(1)).timestamp(),
        iat: now.timestamp(),
    };

    // La private_key du JSON service account est un PEM PKCS8.
    let key = EncodingKey::from_rsa_pem(private_key_pem.as_bytes())
        .map_err(|e| FcmError::Transient(format!("fcm key parse: {e}")))?;
    let _ = std::marker::PhantomData::<Pkcs8Key>;
    jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &key)
        .map_err(|e| FcmError::Transient(format!("fcm jwt sign: {e}")))
}

/// Access token (cache 1 h par client_email).
async fn fcm_access_token(client_email: &str, private_key_pem: &str) -> Result<String, FcmError> {
    let cache =
        FCM_TOKEN_CACHE.get_or_init(|| tokio::sync::RwLock::new(std::collections::HashMap::new()));
    if let Some((token, at)) = cache.read().await.get(client_email) {
        if at.elapsed() < std::time::Duration::from_secs(3500) {
            return Ok(token.clone());
        }
    }

    let jwt = service_account_jwt(client_email, private_key_pem)?;
    let client = reqwest::Client::new();
    let res = client
        .post("https://oauth2.googleapis.com/token")
        .form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", jwt.as_str()),
        ])
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| FcmError::Transient(format!("oauth2: {e}")))?;

    if !res.status().is_success() {
        let status = res.status();
        let body = res.text().await.unwrap_or_default();
        return Err(FcmError::Transient(format!("oauth2 {status}: {body}")));
    }

    let body: serde_json::Value = res
        .json()
        .await
        .map_err(|e| FcmError::Transient(format!("oauth2 json: {e}")))?;
    let token = body["access_token"]
        .as_str()
        .ok_or_else(|| FcmError::Transient("oauth2 missing access_token".into()))?
        .to_string();

    cache.write().await.insert(
        client_email.to_string(),
        (token.clone(), std::time::Instant::now()),
    );
    Ok(token)
}

/// Envoie une notification FCM à un token d'appareil.
pub async fn fcm_send(
    service_account: &serde_json::Value,
    device_token: &str,
    title: &str,
    body: &str,
    data: &serde_json::Value,
) -> Result<(), FcmError> {
    let (project, client_email, private_key) = parse_service_account(service_account)?;
    let access = fcm_access_token(&client_email, &private_key).await?;

    let url = format!("https://fcm.googleapis.com/v1/projects/{project}/messages:send");
    let payload = json!({
        "message": {
            "token": device_token,
            "notification": { "title": title, "body": body },
            "data": stringify_data(data),
        }
    });

    let client = reqwest::Client::new();
    let res = client
        .post(&url)
        .bearer_auth(&access)
        .json(&payload)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| FcmError::Transient(format!("fcm send: {e}")))?;

    let status = res.status().as_u16();
    let text = res.text().await.unwrap_or_default();

    match status {
        200 => Ok(()),
        404 | 410 => {
            // UNREGISTERED : l'app est désinstallée — purge.
            let _ = FCM_UNREGISTERED;
            Err(FcmError::DeadToken)
        }
        _ => {
            tracing::warn!(status, body = %text, "fcm error");
            Err(FcmError::Transient(format!("fcm {status}")))
        }
    }
}

/// FCM exige des valeurs data stringifiées.
fn stringify_data(data: &serde_json::Value) -> serde_json::Value {
    let obj = data.as_object().cloned().unwrap_or_default();
    serde_json::Value::Object(
        obj.into_iter()
            .map(|(k, v)| {
                let s = match &v {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                (k, serde_json::Value::String(s))
            })
            .collect(),
    )
}

// ---------------------------------------------------------------------------
// APNs (iOS) — JWT ES256 (.p8) + HTTP/2
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum ApnsError {
    /// Token mort (410 / BadDeviceToken) : purge du device.
    DeadToken,
    /// Erreur transitoire : retry.
    Transient(String),
}

/// Signe le JWT provider APNs (ES256, .p8), cache 1 h par key_id.
static APNS_JWT_CACHE: std::sync::OnceLock<
    tokio::sync::RwLock<std::collections::HashMap<String, (String, std::time::Instant)>>,
> = std::sync::OnceLock::new();

fn apns_provider_jwt(p8_content: &str, key_id: &str, team_id: &str) -> Result<String, ApnsError> {
    use jsonwebtoken::{Algorithm, EncodingKey, Header};
    use serde::Serialize;

    #[derive(Serialize)]
    struct ApnsHeader {
        alg: String,
        kid: String,
    }

    #[derive(Serialize)]
    struct Claims {
        iss: String,
        iat: i64,
    }

    let now = chrono::Utc::now();
    let claims = Claims {
        iss: team_id.to_string(),
        iat: now.timestamp(),
    };

    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(key_id.to_string());
    let _ = ApnsHeader {
        alg: "ES256".into(),
        kid: key_id.to_string(),
    };

    let key = EncodingKey::from_ec_pem(p8_content.as_bytes())
        .map_err(|e| ApnsError::Transient(format!("apns p8 parse: {e}")))?;

    jsonwebtoken::encode(&header, &claims, &key)
        .map_err(|e| ApnsError::Transient(format!("apns jwt sign: {e}")))
}

async fn apns_bearer(p8: &str, key_id: &str, team_id: &str) -> Result<String, ApnsError> {
    let cache =
        APNS_JWT_CACHE.get_or_init(|| tokio::sync::RwLock::new(std::collections::HashMap::new()));
    if let Some((jwt, at)) = cache.read().await.get(key_id) {
        if at.elapsed() < std::time::Duration::from_secs(3500) {
            return Ok(jwt.clone());
        }
    }
    let jwt = apns_provider_jwt(p8, key_id, team_id)?;
    cache
        .write()
        .await
        .insert(key_id.to_string(), (jwt.clone(), std::time::Instant::now()));
    Ok(jwt)
}

/// Envoie une notification APNs à un token d'appareil.
#[allow(clippy::too_many_arguments)]
pub async fn apns_send(
    p8_content: &str,
    key_id: &str,
    team_id: &str,
    sandbox: bool,
    device_token: &str,
    title: &str,
    body: &str,
    data: &serde_json::Value,
) -> Result<(), ApnsError> {
    let bearer = apns_bearer(p8_content, key_id, team_id).await?;

    let host = if sandbox {
        "https://api.sandbox.push.apple.com"
    } else {
        "https://api.push.apple.com"
    };
    let url = format!("{host}/3/device/{device_token}");

    let payload = json!({
        "aps": {
            "alert": { "title": title, "body": body },
            "sound": "default",
        },
        "corten": data,
    });

    let client = reqwest::Client::builder()
        // APNs exige HTTP/2 — reqwest le négocie avec rustls.
        .build()
        .map_err(|e| ApnsError::Transient(format!("client: {e}")))?;

    let res = client
        .post(&url)
        .header("authorization", format!("bearer {bearer}"))
        .header("apns-push-type", "alert")
        .header("apns-priority", "10")
        .json(&payload)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| ApnsError::Transient(format!("apns send: {e}")))?;

    let status = res.status().as_u16();
    let text = res.text().await.unwrap_or_default();

    match status {
        200 => Ok(()),
        // 410 = token invalide à jamais ; 400 BadDeviceToken pareil.
        410 => Err(ApnsError::DeadToken),
        400 if text.contains("BadDeviceToken") => Err(ApnsError::DeadToken),
        _ => {
            tracing::warn!(status, body = %text, "apns error");
            Err(ApnsError::Transient(format!("apns {status}")))
        }
    }
}
