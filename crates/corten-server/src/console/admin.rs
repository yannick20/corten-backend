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
        SELECT k.id, k.developer_id, d.email, d.name AS developer_name,
               k.status, k.rejection_reason, k.account_type, k.document_type,
               k.document_front_id, k.document_back_id,
               k.selfie_file_id, k.company_rccm_doc_id, k.company_nui_doc_id,
               k.company_scien_sciet_doc_id, k.company_name,
               k.company_reg_number, k.company_vat_number, k.address_line1,
               k.city, k.postal_code, k.country, k.submitted_at
        FROM kyc_developers k
        JOIN developers d ON d.id = k.developer_id
        WHERE k.status = $1
        ORDER BY k.submitted_at ASC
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
    Extension(ctx): Extension<RequireConsole>,
    Extension(_admin): Extension<RequireAdmin>,
    Path(developer_id): Path<Uuid>,
    Json(body): Json<KycReviewRequest>,
) -> Result<StatusCode, ApiError> {
    // Anti conflit d'intérêts : un admin ne peut JAMAIS revoir son propre
    // dossier (ni l'approuver ni le rejeter). Un autre admin doit le faire.
    if ctx.0.developer_id() == developer_id {
        tracing::warn!(dev = %developer_id, "admin attempted to review their own KYC dossier");
        return Err(ApiError::Forbidden);
    }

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

    crate::console::audit::record(
        &state.db,
        Some(ctx.0.developer_id()),
        Some(developer_id),
        crate::console::audit::actions::KYC_REVIEWED,
        &format!("kyc:{developer_id}"),
        "",
        true,
        serde_json::json!({ "decision": new_status }),
    )
    .await;
    tracing::info!(dev = %developer_id, status = new_status, "KYC reviewed by admin");

    // Notification e-mail au développeur (template de marque). Un échec
    // d'envoi ne fait pas échouer la revue (déjà commitée) — visible
    // dans les logs serveur.
    notify_kyc_review(&state, developer_id, new_status, reason.as_deref()).await;

    Ok(StatusCode::NO_CONTENT)
}

/// E-mail de notification après revue KYC. Deux variantes : accepté
/// (apprentissage : le développeur peut passer aux plans payants) ou
/// rejeté (motif + comment resoumettre). Échec d'envoi : loggé, la
/// revue reste commitée — jamais de rollback pour un souci SMTP.
async fn notify_kyc_review(
    state: &AppState,
    developer_id: Uuid,
    status: &str,
    reason: Option<&str>,
) {
    let developer = match sqlx::query!(
        "SELECT email, name FROM developers WHERE id = $1",
        developer_id,
    )
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some(d)) => d,
        _ => {
            tracing::error!(dev = %developer_id, "kyc notify: developer vanished");
            return;
        }
    };

    let salutation = developer
        .name
        .as_deref()
        .map(|n| format!(" {n}"))
        .unwrap_or_default();

    let (subject, title, body_html) = if status == "verified" {
        (
            "Corten — votre identité est vérifiée ✅".to_string(),
            "Identité vérifiée",
            r#"<p style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:14px;line-height:1.6;color:#e4e1e8;margin:0 0 8px 0;">
      Bonjour{name},</p>
    <p style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:14px;line-height:1.6;color:#e4e1e8;margin:0 0 8px 0;">
      Votre dossier de vérification d'identité a été <strong style="color:#F2A65A;">approuvé</strong>.
      Votre compte développeur est pleinement activé : vous pouvez désormais
      souscrire aux plans payants et accéder à l'ensemble des fonctionnalités
      de la console.</p>
    <p style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:12px;line-height:1.6;color:#9A9AA4;margin:0;">
      Merci de votre confiance — l'acier qui rouille pour vous.</p>"#
                .replace("{name}", &salutation),
        )
    } else {
        (
            "Corten — votre dossier KYC nécessite une correction".to_string(),
            "Dossier à corriger",
            format!(
                r#"<p style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:14px;line-height:1.6;color:#e4e1e8;margin:0 0 8px 0;">
      Bonjour{name},</p>
    <p style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:14px;line-height:1.6;color:#e4e1e8;margin:0 0 8px 0;">
      Votre dossier de vérification d'identité a été <strong style="color:#E8734A;">refusé</strong>.</p>
    <p style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:14px;line-height:1.6;color:#e4e1e8;margin:0 0 12px 0;background-color:#2B2B31;border-radius:8px;padding:12px 16px;">
      <span style="font-size:11px;text-transform:uppercase;letter-spacing:1px;color:#9A9AA4;">Motif du refus</span><br>
      <strong style="color:#F2A65A;">{reason}</strong></p>
    <p style="font-family:'Inter',Helvetica,Arial,sans-serif;font-size:12px;line-height:1.6;color:#9A9AA4;margin:0;">
      Vous pouvez soumettre un nouveau dossier depuis la console en corrigeant
      les points indiqués ci-dessus.</p>"#,
                name = salutation,
                reason = reason.unwrap_or("non précisé"),
            ),
        )
    };

    let email = crate::mailer::Email {
        to: developer.email,
        subject,
        html: crate::mailer::corten_envelope(title, &body_html),
    };

    if let Err(e) = state.mailer.send(&email).await {
        tracing::error!(dev = %developer_id, error = ?e, "kyc notification email failed (review stays committed)");
    }
}

// ---------------------------------------------------------------------------
// Vue d'ensemble admin : stats, développeurs, projets, abonnements
// ---------------------------------------------------------------------------

use serde::Deserialize;

/// GET /console/admin/stats — compteurs globaux de la plateforme.
#[derive(Debug, serde::Serialize, sqlx::FromRow)]
pub struct AdminStatsDto {
    pub developers: i64,
    pub projects: i64,
    pub archived_projects: i64,
    pub users: i64,
    pub conversations: i64,
    pub messages: i64,
    pub pending_kyc: i64,
    pub active_subscriptions: i64,
    pub mrr_cents: i64,
}

pub async fn stats(
    State(state): State<AppState>,
    Extension(_admin): Extension<RequireAdmin>,
) -> Result<Json<ApiResponse<AdminStatsDto>>, ApiError> {
    let row = sqlx::query_as!(
        AdminStatsDto,
        r#"
        SELECT
            (SELECT count(*) FROM developers) AS "developers!: i64",
            (SELECT count(*) FROM projects) AS "projects!: i64",
            (SELECT count(*) FROM projects WHERE status = 'archived') AS "archived_projects!: i64",
            (SELECT count(*) FROM users) AS "users!: i64",
            (SELECT count(*) FROM conversations) AS "conversations!: i64",
            (SELECT count(*) FROM messages) AS "messages!: i64",
            (SELECT count(*) FROM kyc_developers WHERE status IN ('pending','in_review')) AS "pending_kyc!: i64",
            (SELECT count(*) FROM subscriptions WHERE status = 'active') AS "active_subscriptions!: i64",
            (SELECT COALESCE(sum(p.price_monthly_cents), 0) FROM subscriptions s
                JOIN plans p ON p.code = s.plan_code
                WHERE s.status = 'active') AS "mrr_cents!: i64"
        "#,
    )
    .fetch_one(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(row)))
}

#[derive(Debug, Deserialize)]
pub struct AdminListQuery {
    pub search: Option<String>,
    /// Pagination : page ≥ 1, per_page 1..=100 (défaut 25).
    pub page: Option<i64>,
    pub per_page: Option<i64>,
}

impl AdminListQuery {
    fn paging(&self) -> (i64, i64) {
        let page = self.page.unwrap_or(1).max(1);
        let per_page = self.per_page.unwrap_or(25).clamp(1, 100);
        (page, per_page)
    }
}

/// Réponse paginée générique des listes admin.
#[derive(Debug, serde::Serialize)]
pub struct AdminPage<T> {
    pub items: Vec<T>,
    pub total: i64,
    pub page: i64,
    pub per_page: i64,
    pub pages: i64,
}

fn pages_for(total: i64, per_page: i64) -> i64 {
    if total <= 0 {
        1
    } else {
        (total + per_page - 1) / per_page
    }
}

#[derive(Debug, serde::Serialize, sqlx::FromRow)]
pub struct AdminDeveloperDto {
    pub id: Uuid,
    pub email: String,
    pub name: Option<String>,
    pub is_admin: bool,
    pub verify_compte: bool,
    pub status: String,
    pub kyc_status: String,
    pub projects: i64,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// GET /console/admin/developers?search=… — comptes développeurs avec
/// statut KYC et nombre de projets.
pub async fn list_developers(
    State(state): State<AppState>,
    Extension(_admin): Extension<RequireAdmin>,
    axum::extract::Query(q): axum::extract::Query<AdminListQuery>,
) -> Result<Json<ApiResponse<AdminPage<AdminDeveloperDto>>>, ApiError> {
    let pattern = format!(
        "%{}%",
        q.search.as_deref().unwrap_or("").trim().to_lowercase()
    );
    let (page, per_page) = q.paging();

    let total = sqlx::query_scalar!(
        r#"
        SELECT count(*) AS "total!: i64"
        FROM developers d
        WHERE ($1 = ''
           OR lower(d.email) LIKE '%' || lower($1)
           OR lower(COALESCE(d.name, '')) LIKE '%' || lower($1))
        "#,
        pattern,
    )
    .fetch_one(&state.db)
    .await
    .inspect_err(|e| tracing::error!("admin developers count failed: {e}"))?;

    let items = sqlx::query_as!(
        AdminDeveloperDto,
        r#"
        SELECT d.id, d.email, d.name, d.is_admin, d.verify_compte, d.status,
               COALESCE(k.status, '') AS "kyc_status!: String",
               COALESCE((SELECT count(*) FROM projects p WHERE p.developer_id = d.id), 0) AS "projects!: i64",
               d.created_at
        FROM developers d
        LEFT JOIN kyc_developers k ON k.developer_id = d.id
        WHERE ($1 = ''
           OR lower(d.email) LIKE '%' || lower($1)
           OR lower(COALESCE(d.name, '')) LIKE '%' || lower($1))
        ORDER BY d.created_at DESC
        LIMIT $2 OFFSET $3
        "#,
        pattern,
        per_page,
        (page - 1) * per_page,
    )
    .fetch_all(&state.db)
    .await
    .inspect_err(|e| tracing::error!("admin developers query failed: {e}"))?;

    Ok(Json(ApiResponse::from(AdminPage {
        pages: pages_for(total, per_page),
        total,
        page,
        per_page,
        items,
    })))
}

#[derive(Debug, serde::Serialize, sqlx::FromRow)]
pub struct AdminProjectLiteDto {
    pub id: Uuid,
    pub name: String,
    pub status: String,
    pub plan_code: Option<String>,
}

#[derive(Debug, serde::Serialize, sqlx::FromRow)]
pub struct AdminDeveloperProfileDto {
    pub full_name: Option<String>,
    pub company: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub phone: Option<String>,
    pub website: Option<String>,
    pub bio: Option<String>,
    pub timezone: Option<String>,
}

#[derive(Debug, serde::Serialize)]
pub struct AdminDeveloperDetailDto {
    pub id: Uuid,
    pub email: String,
    pub name: Option<String>,
    pub is_admin: bool,
    pub verify_compte: bool,
    pub status: String,
    pub kyc_status: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub profile: Option<AdminDeveloperProfileDto>,
    pub projects: Vec<AdminProjectLiteDto>,
}

/// GET /console/admin/developers/{id} — fiche complète d'un développeur :
/// compte + profil + KYC + projets avec leur plan actif.
pub async fn developer_detail(
    State(state): State<AppState>,
    Extension(_admin): Extension<RequireAdmin>,
    Path(developer_id): Path<Uuid>,
) -> Result<Json<ApiResponse<AdminDeveloperDetailDto>>, ApiError> {
    let base = sqlx::query!(
        r#"
        SELECT d.id, d.email, d.name, d.is_admin, d.verify_compte, d.status,
               COALESCE(k.status, '') AS "kyc_status!: String",
               d.created_at
        FROM developers d
        LEFT JOIN kyc_developers k ON k.developer_id = d.id
        WHERE d.id = $1
        "#,
        developer_id,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("developer".into()))?;

    let profile = sqlx::query_as!(
        AdminDeveloperProfileDto,
        r#"
        SELECT full_name, company, country, city, phone, website, bio, timezone
        FROM profil_developers
        WHERE developer_id = $1
        "#,
        developer_id,
    )
    .fetch_optional(&state.db)
    .await?;

    let projects = sqlx::query_as!(
        AdminProjectLiteDto,
        r#"
        SELECT p.id, p.name, p.status,
               (SELECT s.plan_code FROM subscriptions s
                WHERE s.project_id = p.id AND s.status = 'active'
                ORDER BY s.created_at DESC LIMIT 1) AS plan_code
        FROM projects p
        WHERE p.developer_id = $1
        ORDER BY p.created_at DESC
        "#,
        developer_id,
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(AdminDeveloperDetailDto {
        id: base.id,
        email: base.email,
        name: base.name,
        is_admin: base.is_admin,
        verify_compte: base.verify_compte,
        status: base.status,
        kyc_status: base.kyc_status,
        created_at: base.created_at,
        profile,
        projects,
    })))
}

/// GET /console/admin/kyc/docs/{document_id} — pièce KYC déchiffrée
/// (AES-256-GCM, clé dérivée du développeur propriétaire). Admin uniquement :
/// c'est le seul moyen pour l'équipe d'examiner les documents soumis.
pub async fn download_kyc_document(
    State(state): State<AppState>,
    Extension(_admin): Extension<RequireAdmin>,
    Path(document_id): Path<Uuid>,
) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse;

    let doc = sqlx::query!(
        "SELECT s3_key, mime_type, developer_id FROM console_documents WHERE id = $1",
        document_id,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("document".into()))?;

    let Some(cfg) = &state.s3 else {
        return Err(ApiError::Internal(anyhow::anyhow!("S3 not configured")));
    };
    let sealed = crate::storage::s3::get(cfg, &doc.s3_key)
        .await
        .inspect_err(|e| tracing::error!("admin kyc doc s3 get failed: {e}"))?;

    // Clé dérivée du développeur propriétaire (HKDF, ADR #4). Si le
    // déchiffrement échoue : pièce legacy ou master key différente au
    // moment de l'upload — on sert les octets bruts (admin uniquement).
    let bytes = match crate::crypto::open_bytes_rotating(
        &state.config.encryption_master_keys,
        |m| crate::console::documents::developer_key(m, doc.developer_id),
        &sealed,
    ) {
        Ok((b, 0)) => {
            tracing::info!(doc = %document_id, "kyc doc decrypted with current developer_key");
            b
        }
        Ok((b, ki)) => {
            tracing::info!(doc = %document_id, key_index = ki, "kyc doc decrypted with ROTATED key — re-seal scheduled");
            b
        }
        Err(_) => {
            tracing::warn!(doc = %document_id, "kyc doc not encrypted — serving raw bytes (legacy)");
            sealed
        }
    };

    let mime = axum::http::HeaderName::from_static("content-type");
    let mime_val = axum::http::HeaderValue::from_str(&doc.mime_type)
        .map_err(|_| ApiError::Internal(anyhow::anyhow!("invalid mime")))?;
    Ok(([(mime, mime_val)], bytes).into_response())
}

/// POST /console/admin/developers/{id}/status — bloque (suspended) ou
/// active (active) un compte développeur. Un admin ne peut pas se bloquer
/// lui-même (verrou hors ligne). Les JWT déjà émis restent valides jusqu'à
/// expiration (stateless) — la révocation immédiate est roadmap V2 (CRL).
#[derive(Debug, Deserialize)]
pub struct UpdateDeveloperStatus {
    pub status: String,
}

pub async fn update_developer_status(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Extension(_admin): Extension<RequireAdmin>,
    Path(developer_id): Path<Uuid>,
    Json(body): Json<UpdateDeveloperStatus>,
) -> Result<StatusCode, ApiError> {
    if !matches!(body.status.as_str(), "active" | "suspended") {
        return Err(ApiError::BadRequest(
            "status must be active or suspended".into(),
        ));
    }
    if ctx.0.developer_id() == developer_id {
        tracing::warn!(dev = %developer_id, "admin attempted to change their own account status");
        return Err(ApiError::Forbidden);
    }

    let result = sqlx::query!(
        "UPDATE developers SET status = $2 WHERE id = $1",
        developer_id,
        body.status,
    )
    .execute(&state.db)
    .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound("developer".into()));
    }

    let action = if body.status == "suspended" {
        crate::console::audit::actions::DEV_BLOCKED
    } else {
        crate::console::audit::actions::DEV_UNBLOCKED
    };
    crate::console::audit::record(
        &state.db,
        Some(ctx.0.developer_id()),
        Some(developer_id),
        action,
        &format!("developer:{developer_id}"),
        "",
        true,
        serde_json::json!({ "status": body.status }),
    )
    .await;
    tracing::info!(dev = %developer_id, status = %body.status, "developer account status changed (admin)");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, serde::Serialize, sqlx::FromRow)]
pub struct AdminProjectDto {
    pub id: Uuid,
    pub name: String,
    pub status: String,
    pub developer_email: Option<String>,
    pub plan_code: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// GET /console/admin/projects?search=… — tous les projets avec leur
/// abonnement actif et le propriétaire.
pub async fn list_all_projects(
    State(state): State<AppState>,
    Extension(_admin): Extension<RequireAdmin>,
    axum::extract::Query(q): axum::extract::Query<AdminListQuery>,
) -> Result<Json<ApiResponse<AdminPage<AdminProjectDto>>>, ApiError> {
    let pattern = format!(
        "%{}%",
        q.search.as_deref().unwrap_or("").trim().to_lowercase()
    );
    let (page, per_page) = q.paging();

    let total = sqlx::query_scalar!(
        r#"
        SELECT count(*) AS "total!: i64"
        FROM projects p
        WHERE ($1 = '' OR lower(p.name) LIKE '%' || lower($1))
        "#,
        pattern,
    )
    .fetch_one(&state.db)
    .await?;

    let items = sqlx::query_as!(
        AdminProjectDto,
        r#"
        SELECT p.id, p.name, p.status, d.email AS developer_email,
               (SELECT s.plan_code FROM subscriptions s
                WHERE s.project_id = p.id AND s.status = 'active'
                ORDER BY s.created_at DESC LIMIT 1) AS plan_code,
               p.created_at
        FROM projects p
        LEFT JOIN developers d ON d.id = p.developer_id
        WHERE ($1 = '' OR lower(p.name) LIKE '%' || lower($1))
        ORDER BY p.created_at DESC
        LIMIT $2 OFFSET $3
        "#,
        pattern,
        per_page,
        (page - 1) * per_page,
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(AdminPage {
        pages: pages_for(total, per_page),
        total,
        page,
        per_page,
        items,
    })))
}

#[derive(Debug, serde::Serialize, sqlx::FromRow)]
pub struct AdminSubscriptionDto {
    pub id: Uuid,
    pub project_name: Option<String>,
    pub plan_code: String,
    pub status: String,
    pub price_monthly_cents: i32,
    pub period_start: chrono::DateTime<chrono::Utc>,
    pub period_end: chrono::DateTime<chrono::Utc>,
    pub activated_by: String,
}

/// GET /console/admin/subscriptions — abonnements avec plan et projet.
pub async fn list_subscriptions(
    State(state): State<AppState>,
    Extension(_admin): Extension<RequireAdmin>,
    axum::extract::Query(q): axum::extract::Query<AdminListQuery>,
) -> Result<Json<ApiResponse<AdminPage<AdminSubscriptionDto>>>, ApiError> {
    let pattern = format!(
        "%{}%",
        q.search.as_deref().unwrap_or("").trim().to_lowercase()
    );
    let (page, per_page) = q.paging();

    let total = sqlx::query_scalar!(
        r#"
        SELECT count(*) AS "total!: i64"
        FROM subscriptions s
        LEFT JOIN projects p ON p.id = s.project_id
        WHERE ($1 = ''
           OR lower(s.plan_code) LIKE '%' || lower($1)
           OR lower(COALESCE(p.name, '')) LIKE '%' || lower($1))
        "#,
        pattern,
    )
    .fetch_one(&state.db)
    .await?;

    let items = sqlx::query_as!(
        AdminSubscriptionDto,
        r#"
        SELECT s.id, p.name AS project_name, s.plan_code, s.status,
               pl.price_monthly_cents, s.period_start, s.period_end, s.activated_by
        FROM subscriptions s
        LEFT JOIN projects p ON p.id = s.project_id
        JOIN plans pl ON pl.code = s.plan_code
        WHERE ($1 = ''
           OR lower(s.plan_code) LIKE '%' || lower($1)
           OR lower(COALESCE(p.name, '')) LIKE '%' || lower($1))
        ORDER BY s.created_at DESC
        LIMIT $2 OFFSET $3
        "#,
        pattern,
        per_page,
        (page - 1) * per_page,
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(AdminPage {
        pages: pages_for(total, per_page),
        total,
        page,
        per_page,
        items,
    })))
}

// ---------------------------------------------------------------------------
// Plans, contact_inquiries, statistiques, métriques
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Serialize, sqlx::FromRow)]
pub struct AdminPlanDto {
    pub code: String,
    pub reset_period: String,
    pub price_monthly_cents: i32,
    pub max_requests: i64,
    pub max_documents: i64,
    pub max_storage_bytes: i64,
    pub max_users: i64,
    pub max_pushes: i64,
    pub max_ws_connections: i32,
    pub active_subscriptions: i64,
}

/// GET /console/admin/plans — tous les plans avec leurs limites et le
/// nombre d'abonnements actifs (lecture seule V1 — la modification vient
/// avec le Billing Stripe V2, ROADMAP §1).
pub async fn list_plans(
    State(state): State<AppState>,
    Extension(_admin): Extension<RequireAdmin>,
) -> Result<Json<ApiResponse<Vec<AdminPlanDto>>>, ApiError> {
    let rows = sqlx::query_as!(
        AdminPlanDto,
        r#"
        SELECT pl.code, pl.reset_period, pl.price_monthly_cents,
               pl.max_requests, pl.max_documents, pl.max_storage_bytes,
               pl.max_users, pl.max_pushes, pl.max_ws_connections,
               (SELECT count(*) FROM subscriptions s
                WHERE s.plan_code = pl.code AND s.status = 'active') AS "active_subscriptions!: i64"
        FROM plans pl
        ORDER BY pl.price_monthly_cents
        "#
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(rows)))
}

#[derive(Debug, serde::Serialize, sqlx::FromRow)]
pub struct AdminInquiryDto {
    pub id: Uuid,
    pub ticket_number: String,
    pub topic: String,
    pub full_name: String,
    pub work_email: String,
    pub company: String,
    pub scale: Option<String>,
    pub deployment: Option<String>,
    pub message: String,
    pub nda_requested: bool,
    pub status: String,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

/// PUT /console/admin/plans/{code} — ajuste le prix et les limites d'un
/// plan. S'applique immédiatement aux abonnements actifs de ce plan
/// (les quotas sont lus depuis la table plans à chaque vérification).
#[derive(Debug, Deserialize)]
pub struct UpdatePlanRequest {
    pub price_monthly_cents: i32,
    pub max_requests: i64,
    pub max_documents: i64,
    pub max_storage_bytes: i64,
    pub max_users: i64,
    pub max_pushes: i64,
    pub max_ws_connections: i32,
}

pub async fn update_plan(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Extension(_admin): Extension<RequireAdmin>,
    Path(code): Path<String>,
    Json(body): Json<UpdatePlanRequest>,
) -> Result<Json<ApiResponse<AdminPlanDto>>, ApiError> {
    // Validation : valeurs non négatives (0 = illimité/accepté pour le free).
    if body.price_monthly_cents < 0
        || body.max_requests < 0
        || body.max_documents < 0
        || body.max_storage_bytes < 0
        || body.max_users < 0
        || body.max_pushes < 0
        || body.max_ws_connections < 0
    {
        return Err(ApiError::BadRequest("all values must be >= 0".into()));
    }

    let result = sqlx::query!(
        r#"
        UPDATE plans SET
            price_monthly_cents = $2,
            max_requests = $3,
            max_documents = $4,
            max_storage_bytes = $5,
            max_users = $6,
            max_pushes = $7,
            max_ws_connections = $8,
            updated_at = now()
        WHERE code = $1
        RETURNING code, reset_period, price_monthly_cents, max_requests,
                  max_documents, max_storage_bytes, max_users, max_pushes,
                  max_ws_connections,
                  (SELECT count(*) FROM subscriptions s
                   WHERE s.plan_code = plans.code AND s.status = 'active') AS "active_subscriptions!: i64"
        "#,
        code,
        body.price_monthly_cents,
        body.max_requests,
        body.max_documents,
        body.max_storage_bytes,
        body.max_users,
        body.max_pushes,
        body.max_ws_connections,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("plan".into()))?;

    crate::console::audit::record(
        &state.db,
        Some(ctx.0.developer_id()),
        None,
        crate::console::audit::actions::PLAN_UPDATED,
        &format!("plan:{code}"),
        "",
        true,
        serde_json::json!({ "price_monthly_cents": body.price_monthly_cents }),
    )
    .await;
    tracing::info!(plan = %code, price = body.price_monthly_cents, "plan updated (admin)");

    Ok(Json(ApiResponse::from(AdminPlanDto {
        code: result.code,
        reset_period: result.reset_period,
        price_monthly_cents: result.price_monthly_cents,
        max_requests: result.max_requests,
        max_documents: result.max_documents,
        max_storage_bytes: result.max_storage_bytes,
        max_users: result.max_users,
        max_pushes: result.max_pushes,
        max_ws_connections: result.max_ws_connections,
        active_subscriptions: result.active_subscriptions,
    })))
}

/// GET /v1/plans — catalogue public des plans (prix + quotas, sans auth)
/// pour la page Pricing du site vitrine. Aucune donnée sensible.
pub async fn public_plans(
    State(state): State<AppState>,
) -> Result<Json<ApiResponse<Vec<AdminPlanDto>>>, ApiError> {
    let rows = sqlx::query_as!(
        AdminPlanDto,
        r#"
        SELECT pl.code, pl.reset_period, pl.price_monthly_cents,
               pl.max_requests, pl.max_documents, pl.max_storage_bytes,
               pl.max_users, pl.max_pushes, pl.max_ws_connections,
               (SELECT count(*) FROM subscriptions s
                WHERE s.plan_code = pl.code AND s.status = 'active') AS "active_subscriptions!: i64"
        FROM plans pl
        ORDER BY pl.price_monthly_cents
        "#
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(rows)))
}

/// GET /console/admin/contact-inquiries?status=&page=&per_page= — demandes
/// du formulaire de contact (site vitrine).
pub async fn list_contact_inquiries(
    State(state): State<AppState>,
    Extension(_admin): Extension<RequireAdmin>,
    axum::extract::Query(q): axum::extract::Query<AdminListQuery>,
) -> Result<Json<ApiResponse<AdminPage<AdminInquiryDto>>>, ApiError> {
    let (page, per_page) = q.paging();
    let status = q.search.as_deref().unwrap_or("").trim().to_lowercase();

    let total = sqlx::query_scalar!(
        r#"
        SELECT count(*) AS "total!: i64" FROM contact_inquiries
        WHERE ($1 = '' OR status = $1)
        "#,
        status,
    )
    .fetch_one(&state.db)
    .await?;

    let items = sqlx::query_as!(
        AdminInquiryDto,
        r#"
        SELECT id, ticket_number, topic, full_name, work_email, company,
               scale, deployment, message, nda_requested, status, created_at
        FROM contact_inquiries
        WHERE ($1 = '' OR status = $1)
        ORDER BY created_at DESC
        LIMIT $2 OFFSET $3
        "#,
        status,
        per_page,
        (page - 1) * per_page,
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(AdminPage {
        pages: pages_for(total, per_page),
        total,
        page,
        per_page,
        items,
    })))
}

/// POST /console/admin/contact-inquiries/{id}/status — change le statut
/// d'une demande (new | handled | closed).
#[derive(Debug, Deserialize)]
pub struct UpdateInquiryStatus {
    pub status: String,
}

pub async fn update_inquiry_status(
    State(state): State<AppState>,
    Extension(_admin): Extension<RequireAdmin>,
    Path(id): Path<Uuid>,
    Json(body): Json<UpdateInquiryStatus>,
) -> Result<StatusCode, ApiError> {
    if !matches!(body.status.as_str(), "new" | "handled" | "closed") {
        return Err(ApiError::BadRequest(
            "status must be new, handled or closed".into(),
        ));
    }

    let result = sqlx::query!(
        "UPDATE contact_inquiries SET status = $2 WHERE id = $1",
        id,
        body.status,
    )
    .execute(&state.db)
    .await?;
    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound("contact inquiry".into()));
    }

    tracing::info!(inquiry = %id, status = %body.status, "contact inquiry status updated (admin)");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, serde::Serialize, sqlx::FromRow)]
pub struct AdminTopProjectDto {
    pub project_id: Uuid,
    pub project_name: Option<String>,
    pub period: chrono::NaiveDate,
    pub requests: i64,
    pub documents: i64,
    pub storage_bytes: i64,
    pub pushes: i64,
    pub ws_peak: i32,
}

/// GET /console/admin/stats/projects — top 10 projets par requêtes sur la
/// dernière période d'usage connue (usage_counters).
pub async fn stats_top_projects(
    State(state): State<AppState>,
    Extension(_admin): Extension<RequireAdmin>,
) -> Result<Json<ApiResponse<Vec<AdminTopProjectDto>>>, ApiError> {
    let rows = sqlx::query_as!(
        AdminTopProjectDto,
        r#"
        SELECT u.project_id, p.name AS project_name, u.period,
               u.requests, u.documents, u.storage_bytes, u.pushes, u.ws_peak
        FROM usage_counters u
        JOIN projects p ON p.id = u.project_id
        WHERE u.period = (SELECT max(period) FROM usage_counters)
        ORDER BY u.requests DESC
        LIMIT 10
        "#
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(rows)))
}

#[derive(Debug, serde::Serialize, sqlx::FromRow)]
pub struct AdminMetricDto {
    pub project_id: Uuid,
    pub project_name: Option<String>,
    pub plan_code: Option<String>,
    pub period: chrono::NaiveDate,
    pub requests: i64,
    pub documents: i64,
    pub storage_bytes: i64,
    pub pushes: i64,
    pub users: i64,
    pub ws_peak: i32,
}

#[derive(Debug, serde::Serialize, sqlx::FromRow)]
pub struct AdminHistoryPointDto {
    pub period: chrono::NaiveDate,
    pub requests: i64,
    pub documents: i64,
    pub storage_bytes: i64,
    pub pushes: i64,
}

/// GET /console/admin/stats/history?project= — séries temporelles par
/// période (source usage_counters) — graphiques console. Sans ?project :
/// agrégat de tous les projets ; avec ?project=<nom> : séries du projet.
pub async fn stats_history(
    State(state): State<AppState>,
    Extension(_admin): Extension<RequireAdmin>,
    axum::extract::Query(q): axum::extract::Query<AdminListQuery>,
) -> Result<Json<ApiResponse<Vec<AdminHistoryPointDto>>>, ApiError> {
    let pattern = format!(
        "%{}%",
        q.search.as_deref().unwrap_or("").trim().to_lowercase()
    );

    let rows = sqlx::query_as!(
        AdminHistoryPointDto,
        r#"
        SELECT u.period,
               COALESCE(sum(u.requests), 0)::BIGINT      AS "requests!: i64",
               COALESCE(sum(u.documents), 0)::BIGINT     AS "documents!: i64",
               COALESCE(sum(u.storage_bytes), 0)::BIGINT AS "storage_bytes!: i64",
               COALESCE(sum(u.pushes), 0)::BIGINT        AS "pushes!: i64"
        FROM usage_counters u
        JOIN projects p ON p.id = u.project_id
        WHERE ($1 = '' OR lower(p.name) LIKE '%' || lower($1))
        GROUP BY u.period
        ORDER BY u.period
        "#,
        pattern,
    )
    .fetch_all(&state.db)
    .await
    .inspect_err(|e| tracing::error!("admin stats history failed: {e}"))?;

    Ok(Json(ApiResponse::from(rows)))
}

/// GET /console/admin/audit-logs?action=&developer=&page=&per_page= —
/// journal d'audit paginé (append-only, migration 0028).
#[derive(Debug, serde::Serialize)]
pub struct AuditLogDto {
    pub id: Uuid,
    pub developer_id: Option<Uuid>,
    pub project_id: Option<Uuid>,
    pub action: String,
    pub target: String,
    pub ip: String,
    pub success: bool,
    pub details: serde_json::Value,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

pub async fn list_audit_logs(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Extension(_admin): Extension<RequireAdmin>,
    axum::extract::Query(q): axum::extract::Query<AdminListQuery>,
    axum::extract::Query(filters): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> Result<Json<ApiResponse<AdminPage<AuditLogDto>>>, ApiError> {
    let _ = ctx;
    let (page, per_page) = q.paging();
    let offset = (page - 1) * per_page;
    let action = filters.get("action").filter(|a| !a.is_empty());
    let developer = filters
        .get("developer")
        .and_then(|d| Uuid::parse_str(d).ok());

    let items = sqlx::query_as!(
        AuditLogDto,
        r#"
        SELECT id, developer_id, project_id, action, target, ip, success, details, created_at
        FROM audit_logs
        WHERE ($1::text IS NULL OR action = $1)
          AND ($2::uuid IS NULL OR developer_id = $2)
        ORDER BY created_at DESC
        LIMIT $3 OFFSET $4
        "#,
        action,
        developer,
        per_page,
        offset,
    )
    .fetch_all(&state.db)
    .await?;

    let total: i64 = sqlx::query_scalar!(
        r#"
        SELECT count(*)::BIGINT AS "total!: i64" FROM audit_logs
        WHERE ($1::text IS NULL OR action = $1)
          AND ($2::uuid IS NULL OR developer_id = $2)
        "#,
        action,
        developer,
    )
    .fetch_one(&state.db)
    .await?;
    let pages = (total + per_page - 1) / per_page;

    Ok(Json(ApiResponse::from(AdminPage {
        items,
        total,
        page,
        per_page,
        pages,
    })))
}

/// GET /console/admin/metrics?period=&search=&page=&per_page= — compteurs
/// d'usage par projet (défaut : dernière période connue).
pub async fn list_metrics(
    State(state): State<AppState>,
    Extension(_admin): Extension<RequireAdmin>,
    axum::extract::Query(q): axum::extract::Query<AdminListQuery>,
) -> Result<Json<ApiResponse<AdminPage<AdminMetricDto>>>, ApiError> {
    let (page, per_page) = q.paging();
    let pattern = format!(
        "%{}%",
        q.search.as_deref().unwrap_or("").trim().to_lowercase()
    );

    let total = sqlx::query_scalar!(
        r#"
        SELECT count(*) AS "total!: i64"
        FROM usage_counters u
        JOIN projects p ON p.id = u.project_id
        WHERE u.period = (SELECT max(period) FROM usage_counters)
          AND ($1 = '' OR lower(p.name) LIKE '%' || lower($1))
        "#,
        pattern,
    )
    .fetch_one(&state.db)
    .await?;

    let items = sqlx::query_as!(
        AdminMetricDto,
        r#"
        SELECT u.project_id, p.name AS project_name,
               (SELECT s.plan_code FROM subscriptions s
                WHERE s.project_id = p.id AND s.status = 'active'
                ORDER BY s.created_at DESC LIMIT 1) AS plan_code,
               u.period,
               u.requests, u.documents, u.storage_bytes, u.pushes, u.users, u.ws_peak
        FROM usage_counters u
        JOIN projects p ON p.id = u.project_id
        WHERE u.period = (SELECT max(period) FROM usage_counters)
          AND ($1 = '' OR lower(p.name) LIKE '%' || lower($1))
        ORDER BY u.requests DESC
        LIMIT $2 OFFSET $3
        "#,
        pattern,
        per_page,
        (page - 1) * per_page,
    )
    .fetch_all(&state.db)
    .await?;

    Ok(Json(ApiResponse::from(AdminPage {
        pages: pages_for(total, per_page),
        total,
        page,
        per_page,
        items,
    })))
}
