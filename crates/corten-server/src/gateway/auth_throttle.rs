//! Throttling des endpoints d'authentification — anti brute-force.
//!
//! Compteurs `action + clé` (IP, email) : Redis quand il est configuré
//! (INCR/EXPIRE, partagé entre instances), sinon en mémoire (mono-instance).
//! Dépassement → 429 TOO MANY REQUESTS (ApiError::RateLimited).
//!
//! Fenêtres (défauts) :
//! - `login`      : 5 essais / 15 min par (IP, email)
//! - `challenge`  : 10 essais / 15 min par IP (codes 2FA)
//! - `signup`     : 3 comptes / heure par IP
//! - `password`   : 5 essais / 15 min par développeur
//!
//! Un succès réinitialise le compteur (`clear`).

use crate::AppState;
use corten_core::ApiError;
use std::collections::HashMap;
use std::sync::Mutex;

/// IP client, résolue par la couche `client_ip_layer` (X-Forwarded-For si
/// derrière un reverse proxy, sinon l'adresse de connexion TCP).
#[derive(Clone, Debug)]
pub struct ClientIp(pub String);

/// Middleware : insère l'extension `ClientIp`.
pub async fn client_ip_layer(
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    // Derrière un reverse proxy (production) : premier saut du X-Forwarded-For.
    // ConnectInfo est inséré par into_make_service_with_connect_info — absent
    // dans les serves simples (tests) → fallback "unknown".
    let tcp_ip = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip().to_string());
    let ip = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .or(tcp_ip)
        .unwrap_or_else(|| "unknown".into());
    let mut req = req;
    req.extensions_mut().insert(ClientIp(ip));
    next.run(req).await
}

// Fallback mémoire (mono-instance, ou Redis indisponible).
static MEMORY: Mutex<Option<HashMap<String, (i64, u32)>>> = Mutex::new(None);

fn mem_hit(key: &str, window_secs: i64, _max: u32) -> u32 {
    let mut guard = MEMORY.lock().unwrap();
    let map = guard.get_or_insert_with(HashMap::new);
    let now = chrono::Utc::now().timestamp();
    // Purge des fenêtres expirées (évite la croissance infinie).
    map.retain(|_, (expiry, _)| *expiry > now);
    let entry = map.entry(key.to_string()).or_insert((now + window_secs, 0));
    entry.1 += 1;
    entry.1
}

fn mem_clear(key: &str) {
    if let Some(map) = MEMORY.lock().unwrap().as_mut() {
        map.remove(key);
    }
}

#[cfg(not(feature = "self-hosted"))]
async fn redis_hit(state: &AppState, key: &str, window_secs: i64) -> Option<u32> {
    let redis = state.redis.as_ref()?;
    let mut conn = redis::aio::ConnectionManager::clone(redis);
    let (count,): (i64,) = redis::pipe()
        .atomic()
        .cmd("INCR")
        .arg(key)
        .cmd("EXPIRE")
        .arg(key)
        .arg(window_secs)
        .ignore()
        .query_async(&mut conn)
        .await
        .ok()?;
    Some(count.max(0) as u32)
}

#[cfg(not(feature = "self-hosted"))]
async fn redis_clear(state: &AppState, key: &str) {
    if let Some(redis) = state.redis.as_ref() {
        let mut conn = redis::aio::ConnectionManager::clone(redis);
        let _: Result<i64, _> = redis::cmd("DEL").arg(key).query_async(&mut conn).await;
    }
}

/// Compte un essai et bloque si la fenêtre est dépassée.
/// `identifier` : email pour login, IP pour signup/challenge, id développeur pour password.
pub async fn throttle(
    state: &AppState,
    action: &str,
    identifier: &str,
    max: u32,
    window_secs: i64,
) -> Result<(), ApiError> {
    #[cfg(feature = "self-hosted")]
    let _ = state;
    // Loopback = trafic local (tests, healthchecks, le serveur lui-même) :
    // le throttling n'a de sens que pour les clients externes (en production
    // les IP réelles arrivent via X-Forwarded-For du reverse proxy).
    if identifier == "unknown"
        || identifier.starts_with("127.0.0.1")
        || identifier.starts_with("::1")
        || identifier.starts_with("[::1]")
    {
        return Ok(());
    }
    let key = format!("corten:throttle:{action}:{identifier}");
    // Redis partagé (cloud) sinon mémoire — self-hosted : mémoire seule.
    #[cfg(not(feature = "self-hosted"))]
    let count = match redis_hit(state, &key, window_secs).await {
        Some(c) => c,
        None => mem_hit(&key, window_secs, max),
    };
    #[cfg(feature = "self-hosted")]
    let count = mem_hit(&key, window_secs, max);
    if count > max {
        tracing::warn!(action, identifier, count, "auth throttled");
        return Err(ApiError::RateLimited {
            reset: chrono::Utc::now() + chrono::Duration::seconds(window_secs),
        });
    }
    Ok(())
}

/// Réinitialise le compteur après un succès.
pub async fn clear(state: &AppState, action: &str, identifier: &str) {
    #[cfg(feature = "self-hosted")]
    let _ = state;
    let key = format!("corten:throttle:{action}:{identifier}");
    #[cfg(not(feature = "self-hosted"))]
    redis_clear(state, &key).await;
    mem_clear(&key);
}

/// Limites par action (constantes centralisées).
pub mod limits {
    use std::time::Duration;

    pub const LOGIN_MAX: u32 = 5;
    pub const LOGIN_WINDOW: Duration = Duration::from_secs(900);
    pub const CHALLENGE_MAX: u32 = 10;
    pub const CHALLENGE_WINDOW: Duration = Duration::from_secs(900);
    pub const SIGNUP_MAX: u32 = 3;
    pub const SIGNUP_WINDOW: Duration = Duration::from_secs(3600);
    pub const PASSWORD_MAX: u32 = 5;
    pub const PASSWORD_WINDOW: Duration = Duration::from_secs(900);
}
