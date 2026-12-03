//! Erreurs unifiées du backend, mappées en réponses HTTP cohérentes.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("invalid credentials")]
    Unauthorized,

    /// Erreur d'authentification séquentielle avec code machine dédié
    /// (`email_not_found`, `invalid_password`, `account_inactive`, `email_not_verified`).
    #[error("{message}")]
    AuthStep {
        status: StatusCode,
        code: &'static str,
        message: &'static str,
    },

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
        let (status, custom_code, message) = match &self {
            ApiError::Unauthorized => (StatusCode::UNAUTHORIZED, None, self.to_string()),
            ApiError::AuthStep {
                status,
                code,
                message,
            } => (*status, Some((*code).to_string()), (*message).to_string()),
            ApiError::InvalidApiKey => (StatusCode::UNAUTHORIZED, None, self.to_string()),
            ApiError::BadRequest(_) => (StatusCode::BAD_REQUEST, None, self.to_string()),
            ApiError::NotFound(_) => (StatusCode::NOT_FOUND, None, self.to_string()),
            ApiError::Forbidden => (StatusCode::FORBIDDEN, None, self.to_string()),
            ApiError::Conflict(_) => (StatusCode::CONFLICT, None, self.to_string()),
            ApiError::RateLimited { .. } => (StatusCode::TOO_MANY_REQUESTS, None, self.to_string()),
            ApiError::PaymentRequired { .. } => {
                (StatusCode::PAYMENT_REQUIRED, None, self.to_string())
            }
            ApiError::Internal(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
                "internal error".into(),
            ),
            ApiError::Db(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
                "database error".into(),
            ),
        };

        let error_code = custom_code.unwrap_or_else(|| {
            status
                .canonical_reason()
                .unwrap_or("error")
                .to_lowercase()
                .replace(' ', "_")
        });

        let mut response = (
            status,
            Json(ErrorBody {
                error: error_code,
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
