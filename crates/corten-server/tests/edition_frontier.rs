// Test de frontière d'édition Community (cahier §2.2.1).
//
// Vérification PAR COMPILATION : ce fichier est compilé dans les DEUX
// éditions par la CI (job self-hosted : `cargo test --features
// self-hosted --test edition_frontier`). La vraie frontière est dans
// les #[cfg] du code : si quelqu'un retire un cfg du module console
// (usage, sso, backups) ou de la gateway, l'édition opposée casse.
// Les assertions ci-dessous figent la configuration attendue — si un
// cfg!() change, le test échoue dans l'édition concernée.

#[cfg(feature = "self-hosted")]
#[allow(clippy::assertions_on_constants)]
#[tokio::test]
async fn self_hosted_edition_is_community() {
    assert!(cfg!(feature = "self-hosted"));
    assert!(cfg!(not(feature = "enterprise-sso")));
    assert!(cfg!(not(feature = "managed-backups")));
    // Cron Jobs est présent en édition Community (self-hosted).
    let _ = corten_server::cron::parse_next_run("*/5 * * * *", chrono::Utc::now()).unwrap();
}

#[cfg(not(feature = "self-hosted"))]
#[allow(clippy::assertions_on_constants)]
#[tokio::test]
async fn cloud_edition_configuration() {
    assert!(cfg!(not(feature = "self-hosted")));
    // Cron Jobs + Push + Edge Functions compilés en Cloud.
    let _ = corten_server::cron::parse_next_run("*/5 * * * *", chrono::Utc::now()).unwrap();
    let _ = corten_server::push::spawn_worker;
    let _ = corten_server::functions::invoke_internal;
}
