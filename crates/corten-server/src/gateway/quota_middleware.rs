//! Middleware quotas (édition cloud uniquement).
//!
//! Comportement (cahier §2.2, architecture §3.5) :
//!   1. Lit le plan du projet (abonnement actif → plans), avec le cycle de
//!      reset (`reset_period`) : daily (Free) | monthly (Pro).
//!   2. INCR le compteur Redis `q:{project}:{période}`.
//!   3. Si dépassement : requêtes API → 429 + Retry-After (soft, lectures
//!      des données existantes jamais bloquées) ; stockage/push → 402 (hard,
//!      géré dans les modules concernés).
//!
//! Édition self-hosted : ce middleware devient un no-op compilé (feature
//! Cargo `self-hosted`) — aucun comptage, aucun 429/402, Redis optionnel.

use crate::AppState;
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
// RequestContext/les fonctions de période ne servent qu'en édition cloud ;
// en self-hosted le middleware est un no-op compilé, d'où les allow.
use chrono::Datelike;
use corten_core::ApiError;
#[cfg(not(feature = "self-hosted"))]
use corten_core::RequestContext;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Limites de plan chargées depuis la base (les valeurs vivent en base,
/// pas dans le code — cahier §2.2).
#[derive(Clone, Debug)]
pub struct PlanLimits {
    pub code: String,
    pub reset_period: String, // daily | monthly
    pub max_requests: i64,
}

/// Cache des limites par projet avec TTL ~60 s (vrai LRU en V2).
#[derive(Clone, Debug, Default)]
pub struct PlanCache {
    inner: Arc<RwLock<HashMap<uuid::Uuid, (std::time::Instant, PlanLimits)>>>,
}

impl PlanCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn get(&self, project_id: uuid::Uuid, db: &sqlx::PgPool) -> Option<PlanLimits> {
        if let Some((at, limits)) = self.inner.read().await.get(&project_id) {
            if at.elapsed().as_secs() < 60 {
                return Some(limits.clone());
            }
        }
        let limits = sqlx::query_as!(
            PlanLimits,
            r#"
            SELECT p.code, p.reset_period, p.max_requests
            FROM subscriptions s
            JOIN plans p ON p.code = s.plan_code
            WHERE s.project_id = $1 AND s.status = 'active'
            "#,
            project_id
        )
        .fetch_optional(db)
        .await
        .ok()
        .flatten();

        if let Some(l) = &limits {
            self.inner
                .write()
                .await
                .insert(project_id, (std::time::Instant::now(), l.clone()));
        }
        limits
    }
}

/// Période courante du compteur + date du prochain reset.
/// daily (Free) : jour courant, reset à minuit UTC.
/// monthly (Pro) : mois courant, reset le 1er à minuit UTC.
#[cfg_attr(feature = "self-hosted", allow(dead_code))]
pub fn current_period(
    reset_period: &str,
) -> (String, chrono::NaiveDate, chrono::DateTime<chrono::Utc>) {
    let now = chrono::Utc::now();
    match reset_period {
        "daily" => {
            let key = now.format("%Y-%m-%d").to_string();
            let reset = (now + chrono::Duration::days(1))
                .date_naive()
                .and_hms_opt(0, 0, 0)
                .unwrap()
                .and_utc();
            (key, now.date_naive(), reset)
        }
        _ => {
            let key = now.format("%Y-%m").to_string();
            let first_next = chrono::NaiveDate::from_ymd_opt(
                if now.month() == 12 {
                    now.year() + 1
                } else {
                    now.year()
                },
                if now.month() == 12 {
                    1
                } else {
                    now.month() + 1
                },
                1,
            )
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap()
            .and_utc();
            (key, now.date_naive(), first_next)
        }
    }
}

/// Période courante selon le plan du projet (utilisé par le module PUSH
/// pour son compteur dédié).
#[cfg_attr(feature = "self-hosted", allow(dead_code))]
pub async fn period_of_plan(
    db: &sqlx::PgPool,
    project_id: uuid::Uuid,
) -> (String, chrono::NaiveDate) {
    let reset_period = sqlx::query_scalar!(
        r#"
        SELECT p.reset_period
        FROM subscriptions s JOIN plans p ON p.code = s.plan_code
        WHERE s.project_id = $1 AND s.status = 'active'
        "#,
        project_id
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
    .unwrap_or_else(|| "daily".into());

    let (key, today, _) = current_period(&reset_period);
    (key, today)
}

pub async fn quota_middleware(
    axum::extract::State(state): axum::extract::State<AppState>,
    mut request: Request,
    next: Next,
) -> Result<Response, ApiError> {
    // Édition self-hosted : no-op total (feature compilée).
    #[cfg(feature = "self-hosted")]
    {
        let _ = (&state, &mut request);
        return Ok(next.run(request).await);
    }

    #[cfg(not(feature = "self-hosted"))]
    {
        let Some(ctx_ext) = request.extensions().get::<crate::gateway::RequireAuth>() else {
            return Err(ApiError::Unauthorized);
        };
        let ctx: &RequestContext = &ctx_ext.0;

        // Sans Redis configuré : pas de comptage (best-effort).
        let Some(redis) = state.redis.clone() else {
            return Ok(next.run(request).await);
        };

        let Some(plan) = state
            .config
            .plan_cache()
            .get(ctx.project_id, &state.db)
            .await
        else {
            // Projet sans abonnement actif : Free par défaut.
            return Ok(next.run(request).await);
        };

        let (period_key, _, reset) = current_period(&plan.reset_period);
        let counter_key = format!("q:{}:{}", ctx.project_id, period_key);

        let count: i64 = {
            let mut conn = redis;
            redis::pipe()
                .atomic()
                .cmd("INCR")
                .arg(&counter_key)
                .cmd("EXPIRE")
                .arg(&counter_key)
                .arg(172_800i64) // marge de 2 jours sur le reset
                .ignore()
                .query_async(&mut conn)
                .await
                .map(|(c,): (i64,)| c)
                .map_err(|e| ApiError::Internal(anyhow::anyhow!("redis: {e}")))?
        };

        if count > plan.max_requests {
            // Dépassement soft : 429 + Retry-After (géré par ApiError).
            return Err(ApiError::RateLimited { reset });
        }

        // Propage le contexte enrichi (plan) aux handlers.
        let mut ctx = ctx.clone();
        ctx.plan_code = Some(plan.code);
        request
            .extensions_mut()
            .insert(crate::gateway::RequireAuth(ctx));

        Ok(next.run(request).await)
    }
}
