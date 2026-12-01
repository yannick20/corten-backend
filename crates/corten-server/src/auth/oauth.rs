//! OAuth 2.0 : Google et Sign in with Apple (cahier §2.2, V1).
//!
//! Flux implémenté (native sign-in) : l'application cliente obtient un
//! **ID token** signé par le fournisseur (Google Identity Services /
//! ASAuthorization Apple) et l'envoie au backend. Le backend :
//!   1. télécharge les clés publiques du fournisseur (JWKS, cache en
//!      mémoire ~1 h — rotation des clés côté Google/Apple)
//!   2. vérifie signature, `iss`, `aud` (client_id du projet — via
//!      env CORTEN_OAUTH__GOOGLE__CLIENTS / __APPLE__CLIENTS), `exp`
//!   3. récupère ou crée l'utilisateur dans le projet, lie l'identité
//!      (table oauth_identities), émet les tokens Corten.
//!
//! Le flow Authorization Code (web) sera ajouté en V2 — même mécanique
//! de vérification côté backend.

use crate::auth::{bearer, issue_tokens, resolve_project_by_api_key};
use crate::AppState;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use base64::Engine;
use corten_core::auth::{OAuthLoginRequest, TokenPair};
use corten_core::{ApiError, ApiResponse};
use jsonwebtoken::{DecodingKey, Validation};
use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// JWKS : clés publiques des fournisseurs, cache en mémoire
// ---------------------------------------------------------------------------

#[derive(Clone, serde::Deserialize)]
struct Jwks {
    #[serde(default)]
    keys: Vec<JwkKey>,
}

#[derive(Clone, serde::Deserialize)]
pub(crate) struct JwkKey {
    kid: String,
    n: String,
    e: String,
    /// Algorithmes déclarés par la clé ("RS256")
    #[serde(default)]
    #[allow(dead_code)]
    alg: Option<String>,
}

#[derive(Clone)]
struct ProviderCache {
    keys: HashMap<String, DecodingKey>,
    fetched_at: std::time::Instant,
}

fn jwks_cache() -> &'static RwLock<HashMap<(&'static str, String), ProviderCache>> {
    static CACHE: OnceLock<RwLock<HashMap<(&'static str, String), ProviderCache>>> =
        OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Récupère la clé de signature pour (provider, kid). TTL 1 h.
async fn signing_key(provider: &'static str, kid: &str) -> Result<DecodingKey, ApiError> {
    let cache_key = (provider, kid.to_owned());
    if let Ok(cache) = jwks_cache().read() {
        if let Some(entry) = cache.get(&cache_key) {
            if entry.fetched_at.elapsed().as_secs() < 3600 {
                return entry.keys.get(kid).cloned().ok_or(ApiError::Unauthorized);
            }
        }
    }

    let url = match provider {
        "google" => "https://www.googleapis.com/oauth2/v3/certs",
        "apple" => "https://appleid.apple.com/auth/keys",
        _ => return Err(ApiError::BadRequest("unknown provider".into())),
    };

    // Client HTTP sans dépendance lourde : reqwest est absent du workspace,
    // on ne l'ajoute pas — les JWKS sont de petits documents JSON.
    let jwks: Jwks = fetch_json(url).await?;

    let mut keys = HashMap::new();
    for k in jwks.keys {
        if let Ok(key) = rsa_decoding_key(&k.n, &k.e) {
            keys.insert(k.kid.clone(), key);
        }
    }

    let now = std::time::Instant::now();
    if let Ok(mut cache) = jwks_cache().write() {
        cache.insert(
            cache_key,
            ProviderCache {
                keys: keys.clone(),
                fetched_at: now,
            },
        );
    }

    keys.get(kid).cloned().ok_or(ApiError::Unauthorized)
}

/// Construit une DecodingKey RSA depuis les composantes base64url de la JWKS.
fn rsa_decoding_key(n_b64: &str, e_b64: &str) -> Result<DecodingKey, ApiError> {
    // Sanity check : les composantes doivent être du base64url valide
    // (DecodingKey refait le décodage lui-même).
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(n_b64)
        .map_err(|_| ApiError::Unauthorized)?;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(e_b64)
        .map_err(|_| ApiError::Unauthorized)?;

    DecodingKey::from_rsa_components(n_b64, e_b64).map_err(|_| ApiError::Unauthorized)
}

/// GET simple sur HTTPS. V1 : pas de reqwest ; on utilise un client HTTP
/// minimal via tokio + rustls serait lourd — on passe par `curl` binaire ?
/// Non : serveur backend, on ajoute reqwest (déjà transitif via sqlx rustls).
async fn fetch_json(url: &str) -> Result<Jwks, ApiError> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .map_err(|e| ApiError::Internal(anyhow::anyhow!("http client: {e}")))?
        .get(url)
        .send()
        .await
        .map_err(|e| ApiError::BadRequest(format!("oauth provider unreachable: {e}")))?
        .error_for_status()
        .map_err(|e| ApiError::BadRequest(format!("oauth provider error: {e}")))?
        .json::<Jwks>()
        .await
        .map_err(|e| ApiError::BadRequest(format!("invalid jwks: {e}")))
}

// ---------------------------------------------------------------------------
// Vérification de l'ID token
// ---------------------------------------------------------------------------

/// Claims pertinents d'un ID token Google/Apple.
#[derive(Debug, serde::Deserialize)]
pub(crate) struct IdTokenClaims {
    sub: String,
    email: Option<String>,
    /// `aud` : le client_id de l'app — doit être dans la liste autorisée
    /// du projet (CORTEN_OAUTH__{PROVIDER}__CLIENTS, séparés par virgule).
    aud: String,
    #[allow(dead_code)]
    exp: i64,
    iss: String,
}

pub(crate) async fn verify_id_token(
    provider: &'static str,
    id_token: &str,
    allowed_auds: &[String],
) -> Result<IdTokenClaims, ApiError> {
    // 1. Décoder l'en-tête pour trouver le kid (sans vérifier).
    let header = jsonwebtoken::decode_header(id_token)
        .map_err(|_| ApiError::BadRequest("invalid id token".into()))?;

    let kid = header
        .kid
        .ok_or(ApiError::BadRequest("id token missing kid".into()))?;
    if header.alg != jsonwebtoken::Algorithm::RS256 {
        // Apple signe aussi en RS256 ; refuser explicitement les algos
        // d'attaque (none, HS256 avec clés publiques…).
        return Err(ApiError::BadRequest(
            "unsupported id token algorithm".into(),
        ));
    }

    // 2. Clé de signature (JWKS + cache).
    let key = signing_key(provider, &kid).await?;

    // 3. Validation : signature, exp, iss, aud.
    let mut validation = Validation::new(jsonwebtoken::Algorithm::RS256);
    validation.validate_exp = true;
    validation.validate_aud = false; // auds multiples par projet : manuel ci-dessous

    let expected_iss = match provider {
        "google" => "https://accounts.google.com",
        "apple" => "https://appleid.apple.com",
        _ => unreachable!(),
    };

    let data = jsonwebtoken::decode::<IdTokenClaims>(id_token, &key, &validation)
        .map_err(|_| ApiError::Unauthorized)?;

    let claims = data.claims;
    if claims.iss != expected_iss {
        return Err(ApiError::Unauthorized);
    }
    if !allowed_auds.iter().any(|a| a == &claims.aud) {
        return Err(ApiError::Unauthorized);
    }

    Ok(claims)
}

// ---------------------------------------------------------------------------
// Handler commun
// ---------------------------------------------------------------------------

/// POST /v1/auth/oauth/google | /v1/auth/oauth/apple
/// api_key du projet dans le header ; l'utilisateur est créé au premier
/// login (password_hash NULL, provider = google|apple).
pub async fn oauth_login(
    State(state): State<AppState>,
    provider: &'static str,
    request_headers: HeaderMap,
    Json(body): Json<OAuthLoginRequest>,
) -> Result<Json<ApiResponse<TokenPair>>, ApiError> {
    let api_key = bearer(&request_headers).ok_or(ApiError::InvalidApiKey)?;
    let project_id = resolve_project_by_api_key(&state, &api_key).await?;

    // Client IDs autorisés pour ce fournisseur (config de l'instance :
    // chaque PROJET devrait avoir les siens en V2 — console ; V1 global).
    let auds = allowed_audiences(&state, provider);

    let claims = verify_id_token(provider, &body.id_token, &auds).await?;

    // Utilisateur existant pour cette identité OAuth ?
    let existing = sqlx::query_scalar!(
        r#"
        SELECT u.id FROM oauth_identities o
        JOIN users u ON u.id = o.user_id
        WHERE o.project_id = $1 AND o.provider = $2 AND o.provider_uid = $3
        "#,
        project_id,
        provider,
        claims.sub,
    )
    .fetch_optional(&state.db)
    .await?;

    let user_id = match existing {
        Some(id) => id,
        None => {
            // Premier login : créer l'utilisateur + lier l'identité.
            let email = claims
                .email
                .clone()
                .ok_or(ApiError::BadRequest("id token missing email".into()))?;

            // Lien par e-mail si un compte password existe déjà avec cette
            // adresse : on rattache l'identité OAuth au compte existant.
            let by_email = sqlx::query_scalar!(
                "SELECT id FROM users WHERE project_id = $1 AND email = $2",
                project_id,
                email,
            )
            .fetch_optional(&state.db)
            .await?;

            let user_id = match by_email {
                Some(id) => id,
                None => {
                    let id = Uuid::now_v7();
                    sqlx::query!(
                        r#"
                        INSERT INTO users (id, project_id, email, password_hash, provider)
                        VALUES ($1, $2, $3, NULL, $4)
                        ON CONFLICT (project_id, email) DO NOTHING
                        RETURNING id
                        "#,
                        id,
                        project_id,
                        email,
                        provider,
                    )
                    .fetch_one(&state.db)
                    .await
                    .map(|r| r.id)
                    .map_err(|e| match e {
                        // Conflit : l'email vient d'être pris entre-temps.
                        sqlx::Error::RowNotFound => {
                            ApiError::Conflict("email already registered".into())
                        }
                        e => e.into(),
                    })?
                }
            };

            sqlx::query!(
                r#"
                INSERT INTO oauth_identities (id, user_id, project_id, provider, provider_uid, provider_email)
                VALUES ($1, $2, $3, $4, $5, $6)
                ON CONFLICT (project_id, provider, provider_uid) DO NOTHING
                "#,
                Uuid::now_v7(),
                user_id,
                project_id,
                provider,
                claims.sub,
                claims.email,
            )
            .execute(&state.db)
            .await?;

            user_id
        }
    };

    Ok(Json(ApiResponse::from(
        issue_tokens(&state, user_id, project_id, &body.device).await?,
    )))
}

fn allowed_audiences(state: &AppState, provider: &str) -> Vec<String> {
    let raw = match provider {
        "google" => std::env::var("CORTEN_OAUTH_GOOGLE_CLIENTS").unwrap_or_default(),
        "apple" => std::env::var("CORTEN_OAUTH_APPLE_CLIENTS").unwrap_or_default(),
        _ => String::new(),
    };
    let auds: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let _ = state;
    auds
}

// Handlers publics appelés par le routeur (le provider est capturé ici car
// axum ne permet pas de fermeture facile dans les routes).
pub async fn google_login(
    state: State<AppState>,
    headers: HeaderMap,
    body: Json<OAuthLoginRequest>,
) -> Result<Json<ApiResponse<TokenPair>>, ApiError> {
    oauth_login(state, "google", headers, body).await
}

pub async fn apple_login(
    state: State<AppState>,
    headers: HeaderMap,
    body: Json<OAuthLoginRequest>,
) -> Result<Json<ApiResponse<TokenPair>>, ApiError> {
    oauth_login(state, "apple", headers, body).await
}
