//! Consolidation des compteurs de quotas (édition CLOUD uniquement).
//!
//! Architecture §3.5 : le comptage temps réel vit dans Redis (INCR par
//! requête, fenêtre du plan), la consolidation écrit périodiquement les
//! deltas dans `usage_counters` (PostgreSQL) pour :
//!   - survivre à un restart/flush Redis (compteurs facturables) ;
//!   - alimenter le dashboard usage (GET /console/projects/:id/usage) ;
//!   - rafraîchir les métriques d'état (documents, users, storage, ws_peak).
//!
//! Mécanique : GETDEL sur chaque clé `q:{project}:{période}[:push]` —
//! la valeur lue est un DELTA (compteur remis à zéro), cumulée en base
//! avec `requests = usage_counters.requests + excluded.requests`. Cette
//! approche rend la consolidation idempotente quoi qu'il arrive (pas de
//! double comptage même si elle tourne toutes les minutes ou après un
//! crash entre GET et DEL).
//!
//! « Nocturne » dans le cahier des charges : la fenêtre minuit UTC est le
//! moment où les périodes daily se remettent à zéro — la tâche tourne en
//! continu (toutes les CONSOLIDATION_INTERVAL) donc les clés de la veille
//! sont toujours consolidées avant leur EXPIRE (marge 48 h).

/// Fréquence de consolidation (V1 mono-instance : 60 s suffit ; la charge
/// est une suite de GETDEL + un upsert par projet actif).
#[cfg_attr(feature = "self-hosted", allow(dead_code))]
const CONSOLIDATION_INTERVAL: std::time::Duration = std::time::Duration::from_secs(60);

/// Démarre la tâche de consolidation (cloud + Redis configurés uniquement).
/// Intervalle de la passe d'auto-archive (1 h suffit : seuil 30 jours).
#[cfg(not(feature = "self-hosted"))]
const AUTO_ARCHIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(3_600);

/// Démarre la tâche d'auto-archive des projets sans trafic depuis 30 jours
/// (cloud uniquement — en self-hosted, aucun projet n'est archivé).
pub fn spawn_auto_archive(state: &crate::AppState) {
    #[cfg(feature = "self-hosted")]
    {
        let _ = state;
    }

    #[cfg(not(feature = "self-hosted"))]
    {
        let db = state.db.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(AUTO_ARCHIVE_INTERVAL).await;
                match sqlx::query!(
                    r#"
                    UPDATE projects
                    SET status = 'archived', archived_at = now()
                    WHERE status = 'active' AND last_activity_at < now() - interval '30 days'
                    "#,
                )
                .execute(&db)
                .await
                {
                    Ok(res) if res.rows_affected() > 0 => {
                        tracing::info!(
                            count = res.rows_affected(),
                            "projects auto-archived (30 days inactivity)"
                        );
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::error!(error = %e, "project auto-archive failed (will retry)")
                    }
                }
            }
        });
        tracing::info!("project auto-archive task started (1h interval)");
    }
}

pub async fn spawn_consolidation(state: &crate::AppState) -> anyhow::Result<()> {
    #[cfg(feature = "self-hosted")]
    {
        let _ = state;
        Ok(())
    }

    #[cfg(not(feature = "self-hosted"))]
    {
        let Some(redis) = state.redis.clone() else {
            tracing::info!("no redis — usage consolidation disabled (best-effort passthrough)");
            return Ok(());
        };
        let db = state.db.clone();
        let hub = crate::realtime::hub();
        tokio::spawn(async move {
            let mut conn = redis;
            loop {
                tokio::time::sleep(CONSOLIDATION_INTERVAL).await;
                if let Err(e) = consolidate_once(&mut conn, &db, &hub).await {
                    tracing::error!(error = %e, "usage consolidation failed (will retry)");
                }
                // Alerte « 80 % du quota quotidien » — sur la même horloge
                // que la consolidation (60 s), anti-spam via quota_alerts.
                if let Err(e) = check_quota_alerts(&db).await {
                    tracing::error!(error = %e, "quota alerts check failed");
                }
            }
        });
        tracing::info!("usage consolidation task started (60s interval)");
        Ok(())
    }
}

/// Une passe de consolidation : scan des clés `q:*`, GETDEL, cumul en base.
#[cfg(not(feature = "self-hosted"))]
async fn consolidate_once(
    conn: &mut redis::aio::ConnectionManager,
    db: &sqlx::PgPool,
    hub: &crate::realtime::Hub,
) -> anyhow::Result<()> {
    // SCAN (pas KEYS : non bloquant) sur toutes les clés de quotas.
    let mut cursor = 0u64;
    let mut keys = Vec::new();
    loop {
        let (next, batch): (u64, Vec<String>) = redis::cmd("SCAN")
            .arg(cursor)
            .arg("MATCH")
            .arg("q:*")
            .arg("COUNT")
            .arg(500)
            .query_async(conn)
            .await?;
        cursor = next;
        keys.extend(batch);
        if cursor == 0 {
            break;
        }
    }

    let mut touched_projects: std::collections::HashSet<uuid::Uuid> =
        std::collections::HashSet::new();

    let consolidated = keys.len();
    for key in &keys {
        let Some(parsed) = parse_counter_key(key) else {
            continue;
        };
        // GETDEL : lit le delta et remet le compteur à zéro atomiquement.
        let delta: Option<i64> = redis::cmd("GETDEL").arg(key).query_async(conn).await?;
        let delta = delta.unwrap_or(0);

        if delta != 0 {
            upsert_delta(
                db,
                parsed.project_id,
                parsed.period_date,
                parsed.is_push,
                delta,
            )
            .await?;
        }
        touched_projects.insert(parsed.project_id);
    }

    // Métriques d'état (instantanées, pas des deltas) pour les projets
    // actifs vus dans Redis : documents, users, storage, ws_peak.
    for project_id in touched_projects {
        refresh_state_metrics(db, hub, project_id).await?;
    }

    if consolidated > 0 {
        tracing::debug!(keys = consolidated, "usage counters consolidated");
    }
    Ok(())
}

/// Alerte « 80 % du quota quotidien » : détecte les compteurs `requests`
/// du jour ayant franchi 80 % du plafond du plan actif, envoie e-mail +
/// webhook `quota.alert` UNE SEULE FOIS par (projet, ressource, jour)
/// grâce à l'insertion atomique dans `quota_alerts` (ON CONFLICT).
#[cfg(not(feature = "self-hosted"))]
async fn check_quota_alerts(db: &sqlx::PgPool) -> anyhow::Result<()> {
    let hits = sqlx::query!(
        r#"
        SELECT u.project_id, u.requests, pl.max_requests, u.period
        FROM usage_counters u
        JOIN projects p ON p.id = u.project_id
        JOIN subscriptions s ON s.project_id = p.id AND s.status = 'active'
        JOIN plans pl ON pl.code = s.plan_code
        WHERE u.period = CURRENT_DATE
          AND u.requests * 5 >= pl.max_requests * 4
          AND pl.max_requests > 0
          AND p.quota_alert_enabled = true
        "#,
    )
    .fetch_all(db)
    .await?;
    if hits.is_empty() {
        return Ok(());
    }
    for h in hits {
        // Insertion atomique anti-spam : si la ligne existe déjà (alerte
        // déjà envoyée aujourd'hui), RETURNING ne renvoie rien.
        let inserted = sqlx::query!(
            r#"
            INSERT INTO quota_alerts (project_id, resource, period)
            VALUES ($1, 'requests', $2)
            ON CONFLICT DO NOTHING
            RETURNING project_id
            "#,
            h.project_id,
            h.period,
        )
        .fetch_optional(db)
        .await?;
        if inserted.is_some() {
            tracing::info!(project = %h.project_id, used = h.requests, max = h.max_requests, "quota alert (80%) triggered");
            crate::notify::send_quota_alert(
                db,
                h.project_id,
                "requests",
                h.requests,
                h.max_requests,
                h.period,
            )
            .await;
        }
    }
    Ok(())
}

/// Clé Redis `q:{project}:{période}` (+ `:push` pour le compteur push).
#[cfg(not(feature = "self-hosted"))]
pub struct CounterKey {
    pub project_id: uuid::Uuid,
    pub period_date: chrono::NaiveDate,
    pub is_push: bool,
}

#[cfg(not(feature = "self-hosted"))]
pub fn parse_counter_key(key: &str) -> Option<CounterKey> {
    let rest = key.strip_prefix("q:")?;
    // Le suffixe `:push` (compteur dédié) est retiré en premier.
    let (is_push, rest) = match rest.strip_suffix(":push") {
        Some(p) => (true, p),
        None => (false, rest),
    };

    let (project, period) = rest.rsplit_once(':')?;
    let project_id = project.parse().ok()?;
    // Période daily (YYYY-MM-DD) ou monthly (YYYY-MM) — on retient la date
    // du jour de la clé : cumul sur la ligne (project_id, period) du jour.
    let period_date = match period.split('-').count() {
        3 => chrono::NaiveDate::parse_from_str(period, "%Y-%m-%d").ok()?,
        2 => {
            // Mensuel : tout le mois est cumulé sur le 1er jour.
            let ym = format!("{period}-01");
            chrono::NaiveDate::parse_from_str(&ym, "%Y-%m-%d").ok()?
        }
        _ => return None,
    };

    Some(CounterKey {
        project_id,
        period_date,
        is_push,
    })
}

/// Cumule le delta dans `usage_counters` (upsert additif).
#[cfg(not(feature = "self-hosted"))]
async fn upsert_delta(
    db: &sqlx::PgPool,
    project_id: uuid::Uuid,
    period: chrono::NaiveDate,
    is_push: bool,
    delta: i64,
) -> Result<(), ApiError> {
    let (requests, pushes) = if is_push {
        (0i64, delta)
    } else {
        (delta, 0i64)
    };
    sqlx::query!(
        r#"
        INSERT INTO usage_counters (project_id, period, requests, pushes)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (project_id, period) DO UPDATE SET
            requests = usage_counters.requests + EXCLUDED.requests,
            pushes = usage_counters.pushes + EXCLUDED.pushes
        "#,
        project_id,
        period,
        requests,
        pushes,
    )
    .execute(db)
    .await?;

    // Dernière activité : sert à l'auto-archive des projets sans trafic 30 j.
    sqlx::query!(
        "UPDATE projects SET last_activity_at = now() WHERE id = $1 AND status = 'active'",
        project_id,
    )
    .execute(db)
    .await?;

    Ok(())
}

#[cfg(not(feature = "self-hosted"))]
use corten_core::ApiError;

/// Rafraîchit les métriques d'état du projet (instantanées) :
/// documents, users, storage_bytes, ws_peak (max historique vs courant).
#[cfg(not(feature = "self-hosted"))]
async fn refresh_state_metrics(
    db: &sqlx::PgPool,
    hub: &crate::realtime::Hub,
    project_id: uuid::Uuid,
) -> Result<(), ApiError> {
    let metrics = sqlx::query!(
        r#"
        SELECT
            COALESCE((SELECT COUNT(*) FROM documents WHERE project_id = $1), 0)::BIGINT AS documents,
            COALESCE((SELECT COUNT(*) FROM users WHERE project_id = $1), 0)::BIGINT AS users,
            COALESCE((SELECT COALESCE(SUM(size_bytes), 0) FROM files WHERE project_id = $1), 0)::BIGINT AS storage_bytes
        "#,
        project_id,
    )
    .fetch_one(db)
    .await?;

    let ws_current = hub.conn_count(project_id).await as i32;
    let today = chrono::Utc::now().date_naive();

    sqlx::query!(
        r#"
        INSERT INTO usage_counters (project_id, period, documents, users, storage_bytes, ws_peak)
        VALUES ($1, $2, $3, $4, $5, $6)
        ON CONFLICT (project_id, period) DO UPDATE SET
            documents = EXCLUDED.documents,
            users = EXCLUDED.users,
            storage_bytes = EXCLUDED.storage_bytes,
            ws_peak = GREATEST(usage_counters.ws_peak, EXCLUDED.ws_peak)
        "#,
        project_id,
        today,
        metrics.documents,
        metrics.users,
        metrics.storage_bytes,
        ws_current,
    )
    .execute(db)
    .await?;
    Ok(())
}

#[cfg(all(test, not(feature = "self-hosted")))]
mod tests {
    use super::*;

    #[test]
    fn parse_daily_key() {
        let k = parse_counter_key("q:018f1a2b-3c4d-5e6f-7a8b-9c0d1e2f3a4b:2026-12-01").unwrap();
        let expected: uuid::Uuid = "018f1a2b-3c4d-5e6f-7a8b-9c0d1e2f3a4b".parse().unwrap();
        assert_eq!(k.project_id, expected);
        assert_eq!(k.period_date.to_string(), "2026-12-01");
        assert!(!k.is_push);
    }

    #[test]
    fn parse_monthly_key() {
        let k = parse_counter_key("q:018f1a2b-3c4d-5e6f-7a8b-9c0d1e2f3a4b:2026-12").unwrap();
        assert_eq!(k.period_date.to_string(), "2026-12-01");
        assert!(!k.is_push);
    }

    #[test]
    fn parse_push_key() {
        let k =
            parse_counter_key("q:018f1a2b-3c4d-5e6f-7a8b-9c0d1e2f3a4b:2026-12-01:push").unwrap();
        assert!(k.is_push);
    }

    #[test]
    fn invalid_keys_rejected() {
        assert!(parse_counter_key("other:1:2026-12-01").is_none());
        assert!(parse_counter_key("q:not-a-uuid:2026-12-01").is_none());
        assert!(parse_counter_key("q:018f1a2b-3c4d-5e6f-7a8b-9c0d1e2f3a4b:badperiod").is_none());
    }
}
