//! corten-worker : worker PUSH indépendant (V2, arch. §5.3).
//!
//! La logique (consumer groups Redis, retry, dead-letter) vit dans
//! `push::worker` — cloud uniquement (le module push n'est pas compilé
//! en édition Community). Ce binaire y est donc un stub no-op.
//!
//! Env : CORTEN_DATABASE_URL, CORTEN_REDIS_URL, CORTEN_WORKER_NAME
//! (facultatif, défaut `worker-<pid>`), CORTEN_ENCRYPTION_MASTER_KEY
//! (déchiffrement des tokens — identique au serveur).

#[cfg(not(feature = "self-hosted"))]
fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "corten_worker=debug,corten_server=info".into()),
        )
        .init();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(corten_server::push::worker::run())
}

#[cfg(feature = "self-hosted")]
fn main() {
    // PUSH est cloud-only (cahier §2.2.1) : pas de worker en Community.
    eprintln!("corten-worker: push is cloud-only — not available in Community edition");
    std::process::exit(1);
}
