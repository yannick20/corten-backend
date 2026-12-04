//! Profil et KYC développeur (console niveau 1).
//!
//! Profil : CRUD simple sur `profil_developers` — upsert par développeur
//! (1-1). KYC : soumission + consultation de statut. La revue (passer
//! verified/rejected) est un acte admin, pas exposée ici.
//!
//! Règle métier (mcd.md) : seul un KYC `verified` permet d'activer un
//! abonnement payant — vérifiée dans le flux d'upgrade (console plans).

use crate::gateway::RequireConsole;
use crate::AppState;
use axum::extract::State;
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use corten_core::console_auth::{KycDto, ProfileDto, SubmitKyc, UpdateProfile};
use corten_core::{ApiError, ApiResponse};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Profil
// ---------------------------------------------------------------------------

/// GET /console/profile — le profil du développeur connecté (créé à la
/// volée s'il n'existe pas encore : upsert implicite, réponse vide par
/// défaut).
pub async fn get_profile(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
) -> Result<Json<ApiResponse<ProfileDto>>, ApiError> {
    let developer_id = ctx.0.developer_id();

    let profile = sqlx::query_as!(
        ProfileDto,
        r#"
        SELECT full_name, company, country, city, phone, avatar_url,
               bio, website, timezone, updated_at
        FROM profil_developers
        WHERE developer_id = $1
        "#,
        developer_id,
    )
    .fetch_optional(&state.db)
    .await?
    .unwrap_or_default();

    Ok(Json(ApiResponse::from(profile)))
}

/// PUT /console/profile — upsert : crée ou met à jour le profil du
/// développeur. Tous les champs sont remplacés (PATCH-like via champ à
/// null pour effacer).
pub async fn update_profile(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Json(body): Json<UpdateProfile>,
) -> Result<StatusCode, ApiError> {
    let developer_id = ctx.0.developer_id();

    // Validation légère : code pays ISO alpha-2 si fourni.
    if let Some(country) = &body.country {
        if country.len() != 2 || !country.chars().all(|c| c.is_ascii_alphabetic()) {
            return Err(ApiError::BadRequest(
                "country must be ISO 3166-1 alpha-2".into(),
            ));
        }
    }

    sqlx::query!(
        r#"
        INSERT INTO profil_developers
            (id, developer_id, full_name, company, country, city, phone,
             avatar_url, bio, website, timezone)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
        ON CONFLICT (developer_id) DO UPDATE SET
            full_name = EXCLUDED.full_name,
            company = EXCLUDED.company,
            country = EXCLUDED.country,
            city = EXCLUDED.city,
            phone = EXCLUDED.phone,
            avatar_url = EXCLUDED.avatar_url,
            bio = EXCLUDED.bio,
            website = EXCLUDED.website,
            timezone = EXCLUDED.timezone,
            updated_at = now()
        "#,
        Uuid::now_v7(),
        developer_id,
        body.full_name,
        body.company,
        body.country,
        body.city,
        body.phone,
        body.avatar_url,
        body.bio,
        body.website,
        body.timezone,
    )
    .execute(&state.db)
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// KYC
// ---------------------------------------------------------------------------

/// POST /console/kyc — soumet un dossier de vérification d'identité.
///
/// Règles :
///   - Un dossier `verified` ne peut pas être resoumis (déjà validé).
///   - Un dossier `pending`/`in_review` existant est REMPLACÉ (nouvelle
///     soumission après rejet ou complément).
///   - Les documents doivent appartenir à un fichier du développeur —
///     la vérification d'appartenance se fera côté STORAGE en V2 ; en
///     V1 console les file_id sont fournis par la console du développeur.
pub async fn submit_kyc(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
    Json(body): Json<SubmitKyc>,
) -> Result<StatusCode, ApiError> {
    let developer_id = ctx.0.developer_id();

    if !matches!(body.account_type.as_str(), "individual" | "company") {
        return Err(ApiError::BadRequest(
            "account_type must be individual or company".into(),
        ));
    }
    if body.account_type == "company" && body.company_name.as_deref().unwrap_or("").is_empty() {
        return Err(ApiError::BadRequest(
            "company_name required for company accounts".into(),
        ));
    }

    // Un dossier déjà vérifié : refus explicite (pas de resoumission).
    let existing_status = sqlx::query_scalar!(
        "SELECT status FROM kyc_developers WHERE developer_id = $1",
        developer_id,
    )
    .fetch_optional(&state.db)
    .await?;

    if existing_status.as_deref() == Some("verified") {
        return Err(ApiError::Conflict("KYC already verified".into()));
    }

    // Upsert : remplace un dossier pending/rejected par la nouvelle soumission.
    sqlx::query!(
        r#"
        INSERT INTO kyc_developers
            (id, developer_id, status, account_type, document_type,
             document_front_id, document_back_id, full_name, phone,
             id_number, selfie_file_id, company_name, company_reg_number,
             company_vat_number, company_nui_number, company_scien_sciet_number,
             company_email, responsible_name, responsible_phone,
             company_rccm_doc_id, company_nui_doc_id, company_scien_sciet_doc_id,
             address_line1, address_line2, city, postal_code, country)
        VALUES ($1, $2, 'pending', $3, $4, $5, $6, $7, $8, $9, $10,
                $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21,
                $22, $23, $24, $25, $26)
        ON CONFLICT (developer_id) DO UPDATE SET
            status = 'pending',
            account_type = EXCLUDED.account_type,
            document_type = EXCLUDED.document_type,
            document_front_id = EXCLUDED.document_front_id,
            document_back_id = EXCLUDED.document_back_id,
            full_name = EXCLUDED.full_name,
            phone = EXCLUDED.phone,
            id_number = EXCLUDED.id_number,
            selfie_file_id = EXCLUDED.selfie_file_id,
            company_name = EXCLUDED.company_name,
            company_reg_number = EXCLUDED.company_reg_number,
            company_vat_number = EXCLUDED.company_vat_number,
            company_nui_number = EXCLUDED.company_nui_number,
            company_scien_sciet_number = EXCLUDED.company_scien_sciet_number,
            company_email = EXCLUDED.company_email,
            responsible_name = EXCLUDED.responsible_name,
            responsible_phone = EXCLUDED.responsible_phone,
            company_rccm_doc_id = EXCLUDED.company_rccm_doc_id,
            company_nui_doc_id = EXCLUDED.company_nui_doc_id,
            company_scien_sciet_doc_id = EXCLUDED.company_scien_sciet_doc_id,
            address_line1 = EXCLUDED.address_line1,
            address_line2 = EXCLUDED.address_line2,
            city = EXCLUDED.city,
            postal_code = EXCLUDED.postal_code,
            country = EXCLUDED.country,
            rejection_reason = NULL,
            reviewed_at = NULL,
            reviewed_by = NULL,
            submitted_at = now(),
            updated_at = now()
        "#,
        Uuid::now_v7(),
        developer_id,
        body.account_type,
        body.document_type,
        body.document_front_id,
        body.document_back_id,
        body.full_name,
        body.phone,
        body.id_number,
        body.selfie_file_id,
        body.company_name,
        body.company_reg_number,
        body.company_vat_number,
        body.company_nui_number,
        body.company_scien_sciet_number,
        body.company_email,
        body.responsible_name,
        body.responsible_phone,
        body.company_rccm_doc_id,
        body.company_nui_doc_id,
        body.company_scien_sciet_doc_id,
        body.address_line1,
        body.address_line2,
        body.city,
        body.postal_code,
        body.country,
    )
    .execute(&state.db)
    .await?;

    tracing::info!(dev = %developer_id, account_type = %body.account_type, "KYC submitted");

    Ok(StatusCode::CREATED)
}

/// GET /console/kyc — statut du dossier (sans les données sensibles).
pub async fn get_kyc(
    State(state): State<AppState>,
    Extension(ctx): Extension<RequireConsole>,
) -> Result<Json<ApiResponse<KycDto>>, ApiError> {
    let developer_id = ctx.0.developer_id();

    let kyc = sqlx::query_as!(
        KycDto,
        r#"
        SELECT id, status, account_type, rejection_reason,
               submitted_at, reviewed_at, company_name,
               full_name, phone, company_nui_number,
               company_scien_sciet_number, company_email,
               responsible_name, responsible_phone,
               address_line1, city, postal_code, country
        FROM kyc_developers
        WHERE developer_id = $1
        "#,
        developer_id,
    )
    .fetch_optional(&state.db)
    .await?
    .ok_or(ApiError::NotFound("kyc".into()))?;

    Ok(Json(ApiResponse::from(kyc)))
}
