//! Gateway : router principal + middlewares (auth, tenant, quotas, CORS).

pub mod auth_middleware;
pub mod quota_middleware;

use crate::AppState;
use axum::routing::{get, post};
use axum::Router;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

pub use auth_middleware::{auth_middleware, RequireAuth};

pub fn router(state: AppState) -> Router {
    let cors = CorsLayer::very_permissive(); // CORS par projet en V2

    // Routes publiques (signup/login identifient le projet par leur api_key).
    let public = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/auth/signup", post(crate::auth::signup))
        .route("/v1/auth/login", post(crate::auth::login))
        .route("/v1/auth/refresh", post(crate::auth::refresh))
        // OAuth (cahier §2.2 : Google + Sign in with Apple en V1)
        .route("/v1/auth/oauth/google", post(crate::auth::google_login))
        .route("/v1/auth/oauth/apple", post(crate::auth::apple_login))
        // Idempotent : le refresh token EST le secret, pas d'api_key requise.
        .route("/v1/auth/logout", post(crate::auth::logout));

    // Routes protégées : auth → quotas → handlers métier.
    let protected = Router::new()
        // AUTH (contexte utilisateur requis)
        .route("/v1/auth/logout-all", post(crate::auth::logout_all))
        // Sessions : liste des appareils + révocation ciblée (§2.2)
        .route("/v1/auth/sessions", get(crate::auth::list_sessions))
        .route(
            "/v1/auth/sessions/:id",
            axum::routing::delete(crate::auth::revoke_session),
        )
        // DATA
        .route("/v1/docs", post(crate::data::create).get(crate::data::list))
        .route(
            "/v1/docs/:id",
            get(crate::data::get_one)
                .put(crate::data::update)
                .delete(crate::data::delete),
        )
        // PUSH
        .route("/v1/push", post(crate::push::send))
        // STORAGE
        .route("/v1/storage/upload", post(crate::storage::upload))
        // REALTIME
        .route("/v1/realtime", get(crate::realtime::ws_handler))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            quota_middleware::quota_middleware,
        ));

    Router::new()
        .merge(public)
        .merge(protected)
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
