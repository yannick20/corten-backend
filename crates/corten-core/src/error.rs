//! Erreurs unifiées du backend, mappées en réponses HTTP cohérentes.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("invalid credentials")]
    Unauthorized,

    #[error("invalid api key")]
    InvalidApiKey,

    #[error("{0}")]
    BadRequest(String),

    #[error("{0} not found")]
    NotFound(String),

    /// Authentifié mais sans le rôle requis (admin console).
    #[error("forbidden")]
    Forbidden,

    #[error("conflict: {0}")]
    Conflict(String),

    /// Dépassement soft : requêtes API → 429 + Retry-After.
    #[error("quota exceeded: too many requests, resets at {reset}")]
    RateLimited {
        reset: chrono::DateTime<chrono::Utc>,
    },

    /// Dépassement hard : écritures refusées, lectures autorisées → 402.
    #[error("payment required: {resource} quota exceeded")]
    PaymentRequired { resource: String },

    #[error("internal error")]
    Internal(#[from] anyhow::Error),

    #[error("database error")]
    Db(#[from] sqlx::Error),
}

#[derive(Debug, Serialize)]
pub struct ErrorBody {
    pub error: String,
    pub message: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match &self {
            ApiError::Unauthorized => (StatusCode::UNAUTHORIZED, self.to_string()),
            ApiError::InvalidApiKey => (StatusCode::UNAUTHORIZED, self.to_string()),
            ApiError::BadRequest(_) => (StatusCode::BAD_REQUEST, self.to_string()),
            ApiError::NotFound(_) => (StatusCode::NOT_FOUND, self.to_string()),
            ApiError::Forbidden => (StatusCode::FORBIDDEN, self.to_string()),
            ApiError::Conflict(_) => (StatusCode::CONFLICT, self.to_string()),
            ApiError::RateLimited { .. } => (StatusCode::TOO_MANY_REQUESTS, self.to_string()),
            ApiError::PaymentRequired { .. } => (StatusCode::PAYMENT_REQUIRED, self.to_string()),
            ApiError::Internal(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal error".into()),
            ApiError::Db(_) => (StatusCode::INTERNAL_SERVER_ERROR, "database error".into()),
        };

        let mut response = (
            status,
            Json(ErrorBody {
                error: status
                    .canonical_reason()
                    .unwrap_or("error")
                    .to_lowercase()
                    .replace(' ', "_"),
                message,
            }),
        )
            .into_response();

        // 429 : en-tête Retry-After (délai jusqu'au reset — minuit UTC pour
        // Free, 1er du mois pour Pro), cf. cahier §2.2.
        if let ApiError::RateLimited { reset } = &self {
            let secs = (*reset - chrono::Utc::now()).num_seconds().max(0);
            if let Ok(v) = <i64 as TryInto<i32>>::try_into(secs) {
                response.headers_mut().insert("Retry-After", v.into());
            }
        }

        tracing::error!(?self, "request failed");
        response
    }
}

/// Envelope de succès standard.
#[derive(Debug, serde::Serialize)]
pub struct ApiResponse<T> {
    pub data: T,
}

impl<T: serde::Serialize> From<T> for ApiResponse<T> {
    fn from(value: T) -> Self {
        Self { data: value }
    }
}
