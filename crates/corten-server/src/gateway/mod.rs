//! Gateway : router principal + middlewares (auth, tenant, quotas, CORS).
//!
//! Frontière d'édition (cahier §2.2.1 + décision d'édition) :
//!   - `/v1/*` cœur (AUTH, DATA, MESSAGING, REALTIME, STORAGE) : TOUTES
//!     les éditions
//!   - **PUSH** (`/v1/push`, `/v1/devices`, console VAPID/credentials/
//!     triggers) : CLOUD UNIQUEMENT — le module `push` n'est pas compilé
//!     en self-hosted, les routes n'existent pas (404)
//!   - **Chiffrement par collection** : cloud uniquement (en self-hosted
//!     `maybe_encrypt` est un no-op — les docs restent en clair JSONB)
//!   - `/console/*` avancé (usage, plans, facturation) : cloud uniquement
//!     — routes non montées en self-hosted (404, vérifiable par test et
//!     par lecture du routeur)
//!   - SSO/SAML, sauvegardes managées : features `enterprise-sso` /
//!     `managed-backups` — absents du binaire Community

pub mod auth_middleware;
pub mod auth_throttle;
pub mod console_auth;
pub mod metrics;
pub mod quota_middleware;
pub mod turnstile;

use crate::AppState;
use axum::routing::{delete, get, post};
use axum::Router;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

pub use auth_middleware::{auth_middleware, RequireAuth};
pub use console_auth::{console_auth_middleware, RequireConsole};

pub fn router(state: AppState) -> Router {
    let cors = CorsLayer::very_permissive(); // CORS par projet en V2

    // Routes publiques (signup/login identifient le projet par leur api_key).
    let public = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/metrics", get(crate::gateway::metrics::metrics_handler))
        .route("/status", get(status_handler))
        .route("/status/history", get(status_history_handler));

    // Enterprise : callback OAuth Google Drive (public — le state scellé
    // fait office d'anti-CSRF, Google ne porte pas le JWT).
    #[cfg(feature = "managed-backups")]
    let public = public.route(
        "/v1/admin/backups/gdrive/callback",
        get(crate::console::backups::drive_callback),
    );
    let public = public
        .route(
            "/newsletter/subscribe",
            post(crate::console::newsletter::subscribe),
        )
        .route("/newsletter/check", get(crate::console::newsletter::check))
        .route("/v1/plans", get(crate::console::admin::public_plans))
        .route("/contact/inquiry", post(crate::contact::submit_inquiry))
        .route(
            "/newsletter/announce",
            post(crate::console::newsletter::announce),
        )
        .route("/v1/auth/signup", post(crate::auth::signup))
        .route("/v1/auth/login", post(crate::auth::login))
        .route("/v1/auth/refresh", post(crate::auth::refresh))
        // OAuth (cahier §2.2 : Google + Sign in with Apple + GitHub)
        .route("/v1/auth/oauth/google", post(crate::auth::google_login))
        .route("/v1/auth/oauth/apple", post(crate::auth::apple_login))
        .route("/v1/auth/oauth/github", post(crate::auth::github_login))
        // Idempotent : le refresh token EST le secret, pas d'api_key requise.
        .route("/v1/auth/logout", post(crate::auth::logout))
        // STORAGE lecture : publique (URL signée HMAC vérifiée dans le
        // handler ; fallback Bearer JWT/api_key du projet propriétaire).
        .route("/v1/storage/files/{id}", get(crate::storage::download))
        .route(
            "/v1/storage/files/{id}/transform",
            get(crate::storage::transform),
        )
        // Forgot/reset : api_key requise (projet), pas de JWT — par
        // définition l'utilisateur a perdu ses identifiants.
        .route("/v1/auth/forgot", post(crate::auth::forgot_password))
        .route("/v1/auth/reset", post(crate::auth::reset_password))
        // Webhook fournisseur de paiement : auth par secret partagé
        // (X-Webhook-Secret — vérifié dans le handler).
        .route(
            "/console/billing/webhook",
            post(crate::billing::provider_webhook),
        );

    // Routes protégées : auth → quotas → handlers métier.
    let mut protected = Router::new()
        // AUTH (contexte utilisateur requis)
        .route("/v1/auth/logout-all", post(crate::auth::logout_all))
        // Changement de mot de passe (vérifie l'ancien, révoque tout)
        .route("/v1/auth/password", post(crate::auth::change_password))
        // Sessions : liste des appareils + révocation ciblée (§2.2)
        .route("/v1/auth/sessions", get(crate::auth::list_sessions))
        .route(
            "/v1/auth/sessions/{id}",
            delete(crate::auth::revoke_session),
        )
        // DATA
        .route("/v1/inapp", get(crate::inapp::list_messages))
        .route("/v1/inapp/track", post(crate::inapp::track_click))
        .route("/v1/docs", post(crate::data::create).get(crate::data::list))
        .route(
            "/v1/docs/{id}",
            get(crate::data::get_one)
                .put(crate::data::update)
                .delete(crate::data::delete),
        );

    // PUSH & EDGE FUNCTIONS — cloud uniquement : modules non compilés en
    // self-hosted, ces routes n'existent pas dans le binaire Community (404).
    #[cfg(not(feature = "self-hosted"))]
    {
        protected = protected
            .route("/v1/push", post(crate::push::send))
            // Enregistrement des appareils (JWT utilisateur requis)
            .route("/v1/devices", post(crate::push::register_device))
            .route("/v1/devices/{id}", delete(crate::push::delete_device))
            // EDGE FUNCTIONS (runtime JS Boa embarqué)
            .route(
                "/v1/functions/{name}",
                post(crate::functions::invoke_http).get(crate::functions::invoke_http),
            );
    }

    protected = protected
        // CRON JOBS (toutes éditions — api_key serveur requis)
        .route("/v1/cron", get(crate::cron::v1_list_jobs))
        .route("/v1/cron/{name}/trigger", post(crate::cron::v1_trigger_job))
        // STORAGE
        .route("/v1/storage/upload", post(crate::storage::upload))
        .route(
            "/v1/storage/files/{id}",
            delete(crate::storage::delete_file),
        )
        // REALTIME
        .route("/v1/realtime", get(crate::realtime::ws_handler))
        // MESSAGING (§2.4) — utilisateurs finaux uniquement
        .route(
            "/v1/conversations",
            post(crate::messaging::create_conversation).get(crate::messaging::list_conversations),
        )
        .route(
            "/v1/conversations/{id}/messages",
            post(crate::messaging::send_message).get(crate::messaging::list_messages),
        )
        // Présence + accusés de réception (cahier §2.4)
        .route("/v1/presence", get(crate::messaging::presence))
        .route(
            "/v1/conversations/{id}/read",
            post(crate::messaging::mark_read),
        )
        .route(
            "/v1/conversations/{id}/receipts",
            get(crate::messaging::list_receipts),
        )
        // ATTENTION ordre des layers : le DERNIER ajouté s'exécute EN PREMIER.
        // On veut auth → quotas : quota est layer AVANT auth dans le code.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            quota_middleware::quota_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    // -----------------------------------------------------------------------
    // CONSOLE (niveau 1 : développeur) — toutes éditions
    // -----------------------------------------------------------------------
    // Auth console : signup/login/refresh/logout publics (le token ou les
    // identifiants SONT l'authentification) + verify-email ouvert depuis
    // le lien de l'e-mail.
    let console_public = Router::new()
        .route("/console/auth/signup", post(crate::console::signup))
        .route("/console/auth/login", post(crate::console::login))
        .route("/console/auth/refresh", post(crate::console::refresh))
        .route("/console/auth/logout", post(crate::console::logout))
        .route(
            "/console/auth/mfa/challenge",
            post(crate::console::mfa::mfa_challenge),
        )
        .route(
            "/console/auth/verify-email",
            get(crate::console::verify_email),
        );

    // Basique : création de projet + api_key — le minimum vital pour
    // utiliser Corten en self-hosted (JWT console requis).
    // (mut consommé par les routes push cloud-only ci-dessous)
    #[cfg_attr(feature = "self-hosted", allow(unused_mut))]
    let mut console = Router::new()
        .route(
            "/console/projects",
            post(crate::console::create_project).get(crate::console::list_projects),
        )
        .route(
            "/console/projects/{id}",
            delete(crate::console::delete_project),
        )
        .route(
            "/console/projects/{id}/archive",
            post(crate::console::archive_project),
        )
        .route(
            "/console/projects/{id}/restore",
            post(crate::console::restore_project),
        )
        .route(
            "/console/projects/{id}/rotate-key",
            post(crate::console::rotate_api_key),
        )
        // Sessions console : change password, logout-all, liste, révocation
        .route(
            "/console/auth/password",
            post(crate::console::change_password),
        )
        .route("/console/auth/mfa", get(crate::console::mfa::mfa_status))
        .route(
            "/console/auth/mfa/email",
            post(crate::console::mfa::toggle_email_mfa),
        )
        .route(
            "/console/auth/mfa/totp/setup",
            post(crate::console::mfa::totp_setup),
        )
        .route(
            "/console/auth/mfa/totp/verify",
            post(crate::console::mfa::totp_verify),
        )
        .route(
            "/console/auth/mfa/totp/disable",
            post(crate::console::mfa::totp_disable),
        )
        .route(
            "/console/auth/mfa/recovery/regenerate",
            post(crate::console::mfa::recovery_regenerate),
        )
        .route("/console/auth/logout-all", post(crate::console::logout_all))
        .route("/console/auth/sessions", get(crate::console::list_sessions))
        .route(
            "/console/auth/sessions/{id}",
            delete(crate::console::revoke_session),
        )
        // Règles de sécurité par collection (§2.3)
        .route(
            "/console/rules",
            get(crate::console::list_rules)
                .put(crate::console::set_rule)
                .delete(crate::console::delete_rule),
        )
        // CRON JOBS & SCHEDULED TASKS (toutes éditions : Community + Cloud)
        .route(
            "/console/cron",
            get(crate::cron::list_jobs).post(crate::cron::create_job),
        )
        .route(
            "/console/cron/{id}",
            axum::routing::put(crate::cron::update_job).delete(crate::cron::delete_job),
        )
        .route(
            "/console/cron/{id}/trigger",
            post(crate::cron::trigger_job_console),
        )
        .route("/console/cron/{id}/runs", get(crate::cron::list_runs))
        // Documents console (KYC : pièces, selfie, RCCM, NUI, SCIEN/SCIET)
        .route(
            "/console/documents/upload",
            post(crate::console::documents::upload_document)
                .layer(axum::extract::DefaultBodyLimit::max(25 * 1024 * 1024)),
        )
        // Profil + KYC (niveau 1)
        .route(
            "/console/profile",
            get(crate::console::get_profile).put(crate::console::update_profile),
        )
        .route(
            "/console/profile/avatar",
            get(crate::console::get_profile_avatar),
        )
        .route(
            "/console/kyc",
            post(crate::console::submit_kyc).get(crate::console::get_kyc),
        )
        // Équipe & Accès (niveau développeur)
        .route("/console/team", get(crate::console::list_team))
        .route("/console/team/role", get(crate::console::my_role))
        .route(
            "/console/collections",
            get(crate::console::list_collections),
        )
        .route(
            "/console/documents",
            get(crate::console::list_console_documents)
                .post(crate::console::create_console_document),
        )
        .route(
            "/console/documents/{id}",
            axum::routing::put(crate::console::update_console_document)
                .delete(crate::console::delete_console_document),
        )
        .route(
            "/console/inapp",
            get(crate::inapp::list_campaigns).post(crate::inapp::create_campaign),
        )
        .route("/console/inapp/{id}", delete(crate::inapp::delete_campaign))
        .route(
            "/console/inapp/{id}/toggle",
            post(crate::inapp::toggle_campaign),
        )
        .route(
            "/console/billing/subscribe",
            post(crate::billing::subscribe),
        )
        .route(
            "/console/billing/subscription",
            get(crate::billing::get_subscription),
        )
        .route(
            "/console/billing/payments",
            get(crate::billing::list_payments),
        )
        .route(
            "/console/billing/payments/{id}/verify",
            post(crate::billing::verify_payment),
        )
        .route(
            "/console/billing/countries",
            get(crate::billing::list_countries),
        )
        .route(
            "/console/billing/networks",
            get(crate::billing::list_networks),
        )
        .route(
            "/console/webhooks",
            get(crate::webhooks::list_endpoints).post(crate::webhooks::create_endpoint),
        )
        .route(
            "/console/webhooks/{id}",
            delete(crate::webhooks::delete_endpoint),
        )
        .route(
            "/console/webhooks/{id}/deliveries",
            get(crate::webhooks::list_deliveries),
        )
        .route(
            "/console/webhooks/{id}/rotate",
            post(crate::webhooks::rotate_secret),
        )
        // Fichiers du STORAGE — vue console (liste, download, delete, upload)
        .route(
            "/console/files",
            get(crate::console::list_files)
                .post(crate::console::upload_console_file)
                .layer(axum::extract::DefaultBodyLimit::max(60 * 1024 * 1024)),
        )
        .route(
            "/console/files/{id}/download",
            get(crate::console::download_file),
        )
        .route(
            "/console/files/{id}",
            delete(crate::console::delete_console_file),
        )
        .route("/console/team/invite", post(crate::console::invite_member))
        .route(
            "/console/team/members/{id}",
            delete(crate::console::remove_member),
        )
        // Projets assignés à un membre confirmé (le propriétaire a tous les
        // projets par défaut — aucune ligne dans la table pour lui)
        .route(
            "/console/team/members/{id}/projects",
            get(crate::console::list_member_projects).post(crate::console::assign_member_projects),
        )
        // Configuration OAuth PAR PROJET (providers google/apple/github)
        .route("/console/oauth", get(crate::console::list_oauth_configs))
        // Messaging — vue console (conversations, messages, présence)
        .route(
            "/console/conversations",
            get(crate::console::list_console_conversations),
        )
        .route(
            "/console/conversations/{id}/messages",
            get(crate::console::list_console_messages),
        )
        .route(
            "/console/presence",
            get(crate::console::list_console_presence),
        )
        .route(
            "/console/oauth/{provider}",
            axum::routing::put(crate::console::upsert_oauth_config)
                .delete(crate::console::delete_oauth_config),
        );

    // Console PUSH & EDGE FUNCTIONS — cloud uniquement (modules non compilés
    // en self-hosted : VAPID, credentials, triggers, déploiement JS, secrets, logs).
    #[cfg(not(feature = "self-hosted"))]
    {
        console = console
            // Web Push : clé publique VAPID du projet (Service Worker)
            .route(
                "/console/push/vapid",
                get(crate::push::console_vapid_public),
            )
            // Credentials push (APNs/FCM) — secrets chiffrés, jamais relus
            .route(
                "/console/push/credentials",
                axum::routing::put(crate::console::set_credentials)
                    .get(crate::console::get_credentials),
            )
            // Déclencheurs de push par règle (cahier §2.5)
            .route(
                "/console/push/triggers",
                get(crate::push::list_triggers)
                    .put(crate::push::set_trigger)
                    .delete(crate::push::delete_trigger),
            )
            // EDGE FUNCTIONS (déploiement JS, secrets chiffrés, logs)
            .route("/console/functions", get(crate::functions::list_functions))
            .route(
                "/console/functions/{name}",
                axum::routing::put(crate::functions::deploy_function)
                    .delete(crate::functions::delete_function),
            )
            .route(
                "/console/functions/{name}/secrets",
                axum::routing::put(crate::functions::set_secrets),
            )
            .route(
                "/console/functions/{name}/logs",
                get(crate::functions::list_logs),
            );
    }

    // -----------------------------------------------------------------------
    // CONSOLE avancée — CLOUD UNIQUEMENT (§2.2.1 « Non inclus » Community)
    // -----------------------------------------------------------------------
    // Montage conditionnel AVANT le middleware console_auth : en self-hosted
    // ces routes n'existent pas du tout (404), en cloud elles exigent un JWT
    // console valide.
    #[cfg(not(feature = "self-hosted"))]
    let console = console
        .route(
            "/console/projects/{id}/usage",
            get(crate::console::usage::project_usage),
        )
        .route(
            "/console/usage/alerts",
            get(crate::console::usage::get_quota_alert)
                .patch(crate::console::usage::patch_quota_alert),
        );

    // Édition Enterprise : SSO OIDC console (routes publiques start/callback
    // + config console) et sauvegardes managées. Absentes du binaire Community.
    #[cfg(feature = "enterprise-sso")]
    let console = console
        .route(
            "/console/sso/config",
            get(crate::console::sso::get_config)
                .put(crate::console::sso::put_config)
                .delete(crate::console::sso::delete_config),
        )
        .route("/v1/auth/sso/{id}/start", get(crate::console::sso::start))
        .route("/v1/auth/sso/callback", get(crate::console::sso::callback));

    #[cfg(feature = "managed-backups")]
    let console = console
        .route(
            "/console/backups",
            get(crate::console::backups::list_backups),
        )
        .route(
            "/console/backups/run",
            post(crate::console::backups::run_backup),
        )
        .route(
            "/console/backups/{id}/restore",
            post(crate::console::backups::restore_backup),
        );

    let console = console.layer(axum::middleware::from_fn_with_state(
        state.clone(),
        console_auth_middleware,
    ));

    // -------------------------------------------------------------------
    // ADMIN console — drapeau is_admin (revue KYC)
    // -------------------------------------------------------------------
    let admin = Router::new()
        .route("/console/admin/kyc", get(crate::console::admin::list_kyc))
        .route(
            "/console/admin/kyc/{developer_id}/review",
            post(crate::console::admin::review_kyc),
        )
        .route(
            "/console/admin/kyc/docs/{document_id}",
            get(crate::console::admin::download_kyc_document),
        )
        .route("/console/admin/stats", get(crate::console::admin::stats))
        .route(
            "/console/admin/developers",
            get(crate::console::admin::list_developers),
        )
        .route(
            "/console/admin/developers/{id}",
            get(crate::console::admin::developer_detail),
        )
        .route(
            "/console/admin/developers/{id}/status",
            post(crate::console::admin::update_developer_status),
        )
        .route(
            "/console/admin/projects",
            get(crate::console::admin::list_all_projects),
        )
        .route(
            "/console/admin/subscriptions",
            get(crate::console::admin::list_subscriptions),
        )
        .route(
            "/console/admin/plans",
            get(crate::console::admin::list_plans),
        )
        .route(
            "/console/admin/plans/{code}",
            axum::routing::put(crate::console::admin::update_plan),
        )
        .route(
            "/console/admin/contact-inquiries",
            get(crate::console::admin::list_contact_inquiries),
        )
        .route(
            "/console/admin/contact-inquiries/{id}/status",
            post(crate::console::admin::update_inquiry_status),
        )
        .route(
            "/console/admin/stats/projects",
            get(crate::console::admin::stats_top_projects),
        )
        .route(
            "/console/admin/stats/history",
            get(crate::console::admin::stats_history),
        )
        .route(
            "/console/admin/audit-logs",
            get(crate::console::admin::list_audit_logs),
        )
        .route(
            "/console/admin/shards",
            get(crate::console::shards::list_shards),
        )
        .route(
            "/console/admin/shards/migrate",
            post(crate::console::shards::migrate),
        )
        .route(
            "/console/admin/shards/migration",
            get(crate::console::shards::migration_status),
        )
        .route(
            "/console/admin/metrics",
            get(crate::console::admin::list_metrics),
        );

    // Édition Enterprise : destinations de sauvegarde Google Drive.
    #[cfg(feature = "managed-backups")]
    let admin = admin
        .route(
            "/console/admin/backups/destinations",
            get(crate::console::backups::list_destinations)
                .put(crate::console::backups::put_destination),
        )
        .route(
            "/console/admin/backups/destinations/{id}",
            axum::routing::delete(crate::console::backups::delete_destination),
        )
        .route(
            "/console/admin/backups/destinations/{id}/auth-url",
            get(crate::console::backups::drive_auth_url),
        );

    // Les DEUX layers s'appliquent aux routes des DEUX builds. Ordre axum :
    // le dernier .layer() ajouté est le plus EXTERNE — console_auth doit
    // tourner en premier (fournit RequireConsole), puis require_admin
    // (403 si non-admin, 401 si non authentifié).
    let admin = admin
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::console::admin::require_admin_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            console_auth_middleware,
        ));

    Router::new()
        .merge(public)
        .merge(protected)
        .merge(console)
        .merge(console_public)
        .merge(admin)
        .layer(axum::middleware::from_fn(
            crate::gateway::metrics::track_request,
        ))
        .layer(axum::middleware::from_fn(auth_throttle::client_ip_layer))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// GET /status — sonde publique légère : vérifie PostgreSQL (`SELECT 1`),
/// Redis (`PING`, en édition cloud), S3 et les modules compilés.
async fn status_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
) -> axum::Json<serde_json::Value> {
    let db_start = std::time::Instant::now();
    let db_ok = sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&state.db)
        .await
        .is_ok();
    let db_ms = db_start.elapsed().as_millis().max(1) as u64;

    #[cfg(not(feature = "self-hosted"))]
    let (redis_status, redis_ms, redis_configured) = match state.redis.clone() {
        Some(mut conn) => {
            let t0 = std::time::Instant::now();
            let res: Result<String, _> = redis::cmd("PING").query_async(&mut conn).await;
            let ms = t0.elapsed().as_millis().max(1) as u64;
            if res.is_ok() {
                ("operational", Some(ms), true)
            } else {
                ("degraded", Some(ms), true)
            }
        }
        None => ("degraded", None, false),
    };
    #[cfg(feature = "self-hosted")]
    let (redis_status, redis_ms, redis_configured): (&str, Option<u64>, bool) =
        ("disabled", None, false);

    let s3_configured = state.s3.is_some();
    let storage_status = if !db_ok {
        "offline"
    } else if s3_configured {
        "operational"
    } else {
        "degraded"
    };

    let core_status = if db_ok { "operational" } else { "offline" };
    let cloud_compiled = cfg!(not(feature = "self-hosted"));
    let push_status = if !cloud_compiled {
        "disabled"
    } else if db_ok {
        "operational"
    } else {
        "offline"
    };
    let functions_status = if !cloud_compiled {
        "disabled"
    } else if db_ok {
        "operational"
    } else {
        "offline"
    };

    let overall = if !db_ok {
        "offline"
    } else if storage_status == "degraded" || redis_status == "degraded" {
        "degraded"
    } else {
        "operational"
    };

    let services_json = serde_json::json!({
        "database": { "status": core_status, "latency_ms": db_ms },
        "realtime": { "status": core_status, "latency_ms": db_ms },
        "auth": { "status": core_status, "latency_ms": db_ms },
        "storage": { "status": storage_status, "configured": s3_configured },
        "redis": { "status": redis_status, "latency_ms": redis_ms, "configured": redis_configured },
        "push": { "status": push_status, "compiled": cloud_compiled },
        "functions": { "status": functions_status, "compiled": cloud_compiled },
        "cron": { "status": core_status, "compiled": true },
        "console": { "status": core_status }
    });

    // Échantillonnage de l'uptime : chaque sonde incrémente les compteurs
    // du jour par service (uptime_daily). Best-effort — jamais bloquant,
    // et une seule écriture multi-lignes.
    record_uptime_samples(&state, &services_json).await;

    axum::Json(serde_json::json!({
        "data": {
            "status": overall,
            "edition": if cloud_compiled { "cloud" } else { "self-hosted" },
            "checked_at": chrono::Utc::now().to_rfc3339(),
            "services": services_json
        }
    }))
}

/// GET /status/history?days=90 — agrégats quotidiens par service pour les
/// barres d'uptime réelles. Format : { service: [ { day, ratio, latency } ] }
/// où ratio ∈ [0,1] = part d'échantillons `operational` dans la journée.
async fn status_history_handler(
    axum::extract::State(state): axum::extract::State<AppState>,
    axum::extract::Query(params): axum::extract::Query<std::collections::HashMap<String, String>>,
) -> axum::Json<serde_json::Value> {
    let days: i32 = params
        .get("days")
        .and_then(|d| d.parse().ok())
        .map(|d: i32| d.clamp(1, 90))
        .unwrap_or(90);

    let rows = sqlx::query!(
        r#"
        SELECT service, day, ok, degraded, down, latency_sum_ms
        FROM uptime_daily
        WHERE day >= CURRENT_DATE - ($1::int - 1)
        ORDER BY day ASC
        "#,
        days,
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    // { service: { "YYYY-MM-DD": { ratio, latency } } }
    let mut out = serde_json::Map::new();
    for r in rows {
        let total = r.ok + r.degraded + r.down;
        let ratio = if total > 0 {
            r.ok as f64 / total as f64
        } else {
            0.0
        };
        let latency = if total > 0 {
            r.latency_sum_ms / total as i64
        } else {
            0
        };
        let entry = out
            .entry(r.service.clone())
            .or_insert_with(|| serde_json::json!({}));
        entry.as_object_mut().unwrap().insert(
            r.day.to_string(),
            serde_json::json!({ "ratio": ratio, "latency": latency, "down": r.down, "degraded": r.degraded }),
        );
    }

    axum::Json(serde_json::json!({ "data": { "days": days, "services": out } }))
}

/// Incrémente les compteurs d'uptime du jour pour chaque service sondé.
/// Les échecs d'écriture sont ignorés (la sonde ne doit jamais échouer
/// à cause de l'historique).
async fn record_uptime_samples(state: &AppState, services: &serde_json::Value) {
    let day = chrono::Utc::now().date_naive();
    let mut rows = Vec::new();
    if let Some(obj) = services.as_object() {
        for (name, svc) in obj {
            let status = svc
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("degraded");
            let latency = svc.get("latency_ms").and_then(|v| v.as_u64()).unwrap_or(0) as i64;
            rows.push((name.clone(), status.to_string(), latency));
        }
    }
    if rows.is_empty() {
        return;
    }
    for (service, status, latency) in rows {
        let (ok, degraded, down) = match status.as_str() {
            "operational" => (1, 0, 0),
            "degraded" | "disabled" => (0, 1, 0),
            _ => (0, 0, 1),
        };
        let _ = sqlx::query!(
            r#"
            INSERT INTO uptime_daily (service, day, ok, degraded, down, latency_sum_ms)
            VALUES ($1, $2, $3, $4, $5, $6)
            ON CONFLICT (service, day) DO UPDATE SET
                ok = uptime_daily.ok + $3,
                degraded = uptime_daily.degraded + $4,
                down = uptime_daily.down + $5,
                latency_sum_ms = uptime_daily.latency_sum_ms + $6
            "#,
            service,
            day,
            ok,
            degraded,
            down,
            latency,
        )
        .execute(&state.db)
        .await;
    }
}
