-- Historique réel de disponibilité (page /status) : chaque sonde /status
-- incrémente les compteurs du jour par service. Les 90 barres du front
-- lisent ces agrégats au lieu d'un historique simulé.
CREATE TABLE IF NOT EXISTS uptime_daily (
    service        TEXT NOT NULL,
    day            DATE NOT NULL,
    ok             INTEGER NOT NULL DEFAULT 0,
    degraded       INTEGER NOT NULL DEFAULT 0,
    down           INTEGER NOT NULL DEFAULT 0,
    latency_sum_ms BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (service, day)
);
