//! Métriques Prometheus (`/metrics`) — observabilité §1.
//!
//! Un middleware mesure chaque requête HTTP (méthode, chemin normalisé,
//! statut, durée) ; l'endpoint expose les compteurs/histogrammes + les
//! métriques process. Grafana scrape toutes les 15 s (docker-compose).

use axum::http::Request;
use axum::middleware::Next;
use axum::response::Response;
use once_cell::sync::Lazy;
use prometheus::{
    Encoder, Histogram, HistogramOpts, HistogramVec, IntCounterVec, IntGauge, Opts, Registry,
    TextEncoder,
};

pub static REGISTRY: Lazy<Registry> = Lazy::new(Registry::new);

pub static HTTP_REQUESTS: Lazy<IntCounterVec> = Lazy::new(|| {
    let c = IntCounterVec::new(
        Opts::new("corten_http_requests_total", "Total HTTP requests"),
        &["method", "path", "status"],
    )
    .unwrap();
    REGISTRY.register(Box::new(c.clone())).unwrap();
    c
});

pub static HTTP_DURATION: Lazy<HistogramVec> = Lazy::new(|| {
    let h = HistogramVec::new(
        HistogramOpts::new(
            "corten_http_request_duration_seconds",
            "HTTP request duration (seconds)",
        )
        .buckets(vec![
            0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
        ]),
        &["method", "path"],
    )
    .unwrap();
    REGISTRY.register(Box::new(h.clone())).unwrap();
    h
});

pub static WS_CONNECTIONS: Lazy<IntGauge> = Lazy::new(|| {
    let g = IntGauge::new(
        "corten_realtime_ws_connections",
        "Active WebSocket connections",
    )
    .unwrap();
    REGISTRY.register(Box::new(g.clone())).unwrap();
    g
});

pub static REALTIME_MESSAGES: Lazy<IntCounterVec> = Lazy::new(|| {
    let c = IntCounterVec::new(
        Opts::new(
            "corten_realtime_messages_total",
            "Realtime messages relayed",
        ),
        &["kind"],
    )
    .unwrap();
    REGISTRY.register(Box::new(c.clone())).unwrap();
    c
});

pub static DB_POOL_SIZE: Lazy<IntGauge> = Lazy::new(|| {
    let g = IntGauge::new("corten_db_pool_size", "Global DB pool size").unwrap();
    REGISTRY.register(Box::new(g.clone())).unwrap();
    g
});

/// Normalise un chemin : les segments UUID/numériques deviennent `:id`
/// (cardinalité bornée).
fn normalize_path(path: &str) -> String {
    let mut out = Vec::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        let is_uuid = seg.len() == 36 && seg.matches('-').count() == 4;
        let is_numeric = seg.chars().all(|c| c.is_ascii_digit());
        if is_uuid || is_numeric {
            out.push(":id".into());
        } else {
            out.push(seg.to_string());
        }
    }
    if out.is_empty() {
        "/".into()
    } else {
        format!("/{}", out.join("/"))
    }
}

/// Middleware : mesure méthode + chemin normalisé + statut + durée.
pub async fn track_request(req: Request<axum::body::Body>, next: Next) -> Response {
    let method = req.method().to_string();
    let path = normalize_path(req.uri().path());
    let start = std::time::Instant::now();
    let res = next.run(req).await;
    let duration = start.elapsed().as_secs_f64();
    let status = res.status().as_u16().to_string();
    HTTP_REQUESTS
        .with_label_values(&[&method, &path, &status])
        .inc();
    HTTP_DURATION
        .with_label_values(&[&method, &path])
        .observe(duration);
    res
}

/// GET /metrics — exposition au format Prometheus text.
pub async fn metrics_handler(
    axum::extract::State(state): axum::extract::State<crate::AppState>,
) -> axum::response::Response {
    // Jauges pool DB à chaque scrape (taille + connexions inutilisées).
    DB_POOL_SIZE.set(state.db.size() as i64);
    let encoder = TextEncoder::new();
    let mut buf = Vec::new();
    if encoder.encode(&REGISTRY.gather(), &mut buf).is_err() {
        return axum::response::Response::builder()
            .status(500)
            .body(axum::body::Body::from("metrics encode failed"))
            .unwrap();
    }
    axum::response::Response::builder()
        .status(200)
        .header("Content-Type", encoder.format_type())
        .body(axum::body::Body::from(buf))
        .unwrap()
}

/// Histogramme générique si un module veut observer une durée custom.
pub fn custom_histogram(name: &str, help: &str, buckets: Vec<f64>) -> Option<Histogram> {
    let h = Histogram::with_opts(HistogramOpts::new(name, help).buckets(buckets)).ok()?;
    Some(h)
}
