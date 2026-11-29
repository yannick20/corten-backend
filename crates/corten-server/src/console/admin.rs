//! Revue KYC — endpoints ADMIN console (équipe Corten).
//!
//! Protégés par le drapeau `developers.is_admin` (migration 0010) :
//! le middleware `require_admin` vérifie AVANT le handler. Un non-admin
//! reçoit 403 (le compte existe et est authentifié, mais n'a pas le
//! rôle — distinction utile côté audit contrairement à un 401 flou).
//!
//! V1 : activation manuelle du flag en base. Pas d'endpoint de
//! promotion (évidemment).

use crate::gateway::RequireConsole;
use crate::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::console_auth::{AdminKycDto, KycReview, KycReviewRequest};
use corten_core::{ApiError, ApiResponse};
use uuid::Uuid;

/// Extension : le développeur est admin (injecté par require_admin).
#[derive(Clone)]
pub struct RequireAdmin;

/// Middleware admin : RequireConsole + is_admin = true, sinon 403.
pub async fn require_admin_middleware(
    axum::extract::State(state): axum::extract::State<AppState>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, ApiError> {
    let Some(ctx) = request.extensions().get::<RequireConsole>().cloned() else {
        return Err(ApiError::Unauthorized);
    };
    let developer_id = ctx.0.developer_id();

    let is_admin = sqlx::query_scalar!(
        "SELECT is_admin FROM developers WHERE id = $1",
        developer_id,
    )
    .fetch_optional(&state.db)
    .await?
    .unwrap_or(false);

    if !is_admin {
        tracing::warn!(dev = %developer_id, "non-admin attempted admin action");
        return Err(ApiError::Forbidden);
    }

    request.extensions_mut().insert(RequireAdmin);
    Ok(next.run(request).await)
}

/// GET /console/admin/kyc?status=pending — dossiers à examiner (défaut :
/// pending). Vue complète : pièces, adresse, entreprise.
pub async fn list_kyc(
    State(state): State<AppState>,
    Extension(_admin): Extension<RequireAdmin>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<Vec<AdminKycDto>>>, ApiError> {
    let status = params
        .get("status")
        .map(String::as_str)
        .unwrap_or("pending");
    if !matches!(status, "pending" | "in_review" | "verified" | "rejected") {
        return Err(ApiError::BadRequest("invalid status".into()));
    }

    let dossiers = sqlx::query_as!(
        AdminKycDto,
        r#"
        SELECT id, developer_id, status, account_type, document_type,
               document_front_id, document_back_id, company_name,
               company_reg_number, company_vat_number, address_line1,
               city, postal_code, country, submitted_at
        FROM kyc_developers
        WHERE status = $1
        ORDER BY submitted_at ASC
        "#,
        status,
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(dossiers)))
}

/// POST /console/admin/kyc/{developer_id}/review — décision : verified ou
/// rejected (avec motif obligatoire). Un dossier verified ne peut pas
/// être re-revu (règle du MCD) ; un rejet peut être suivi d'une nouvelle
/// soumission par le développeur (le endpoint submit le permet).
pub async fn review_kyc(
    State(state): State<AppState>,
    Extension(_admin): Extension<RequireAdmin>,
    Path(developer_id): Path<Uuid>,
    Json(body): Json<KycReviewRequest>,
) -> Result<StatusCode, ApiError> {
    let (new_status, reason): (&str, Option<String>) = match &body.review {
        KycReview::Verified => ("verified", None),
        KycReview::Rejected { reason } => {
            if reason.trim().is_empty() {
                return Err(ApiError::BadRequest("rejection reason required".into()));
            }
            ("rejected", Some(reason.clone()))
        }
    };

    let result = sqlx::query!(
        r#"
        UPDATE kyc_developers
        SET status = $2,
            rejection_reason = $3,
            reviewed_at = now(),
            reviewed_by = 'console-admin',
            updated_at = now()
        WHERE developer_id = $1 AND status IN ('pending', 'in_review')
        "#,
        developer_id,
        new_status,
        reason,
    )
    .execute(&state.db)
    .await?;

    if result.rows_affected() == 0 {
        // Déjà verified ou inexistant : les deux sont 404 côté admin.
        return Err(ApiError::NotFound("kyc (or already reviewed)".into()));
    }

    tracing::info!(dev = %developer_id, status = new_status, "KYC reviewed by admin");

    // TODO V2 : notifier le développeur par e-mail (template de marque)
    // quand son dossier passe verified/rejected.

    Ok(StatusCode::NO_CONTENT)
}
