//! Test des vérifications séquentielles de `POST /console/auth/login` :
//!   1. E-mail introuvable       → 404 `email_not_found`
//!   2. Mot de passe incorrect   → 401 `invalid_password`
//!   3. Compte inactif           → 403 `account_inactive`
//!   4. E-mail non vérifié       → 403 `email_not_verified`
//!   5. Tout valide              → 200 OK avec access_token

use corten_server::{gateway, mailer, AppState, Config};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use std::time::Duration;
use uuid::Uuid;

#[tokio::test]
async fn console_login_verifies_steps_sequentially() {
    let database_url = std::env::var("DATABASE_URL")
        .or_else(|_| std::env::var("CORTEN_DATABASE_URL"))
        .unwrap_or_else(|_| "postgres://corten:corten@localhost:5433/corten".into());

    let db = PgPoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&database_url)
        .await
        .expect("connect to postgres");

    sqlx::migrate!("../../migrations")
        .run(&db)
        .await
        .expect("apply migrations");

    let config = Config::for_tests(database_url);
    let state = AppState {
        db: db.clone(),
        shards: Vec::new(),
        route_cache: std::sync::Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
        jwt_secret: config.jwt_secret.clone().into_bytes(),
        #[cfg(not(feature = "self-hosted"))]
        redis: None,
        mailer: mailer::Mailer::from_config(),
        s3: None,
        config,
    };

    let app = gateway::router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });

    let client = Client::new();
    let base = format!("http://{addr}");
    let email = format!("seq-{}@corten.test", Uuid::now_v7());
    let password = "SuperSecretPassword123!";

    // Niveau 1 : l'e-mail n'existe pas → 404 email_not_found
    let res = client
        .post(format!("{base}/console/auth/login"))
        .json(&json!({ "email": email, "password": "wrong" }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let body: Value = res.json().await.unwrap();
    assert_eq!(body["error"], "email_not_found");

    // Inscription (status = 'pending', verify_compte = false)
    let res = client
        .post(format!("{base}/console/auth/signup"))
        .json(&json!({ "email": email, "password": password, "name": "Seq Test" }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);

    // Niveau 2 : mauvais mot de passe (même si pending/non vérifié) → 401 invalid_password
    let res = client
        .post(format!("{base}/console/auth/login"))
        .json(&json!({ "email": email, "password": "WrongPassword999!" }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    let body: Value = res.json().await.unwrap();
    assert_eq!(body["error"], "invalid_password");

    // Niveau 3 : mot de passe correct, mais status = 'pending' (inactif) → 403 account_inactive
    let res = client
        .post(format!("{base}/console/auth/login"))
        .json(&json!({ "email": email, "password": password }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let body: Value = res.json().await.unwrap();
    assert_eq!(body["error"], "account_inactive");

    // Niveau 4 : compte actif (status = 'active'), mais verify_compte = false → 403 email_not_verified
    sqlx::query("UPDATE developers SET status = 'active', verify_compte = false WHERE email = $1")
        .bind(&email)
        .execute(&db)
        .await
        .unwrap();

    let res = client
        .post(format!("{base}/console/auth/login"))
        .json(&json!({ "email": email, "password": password }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let body: Value = res.json().await.unwrap();
    assert_eq!(body["error"], "email_not_verified");

    // Niveau 5 : compte actif ET e-mail vérifié → 200 OK
    sqlx::query("UPDATE developers SET verify_compte = true WHERE email = $1")
        .bind(&email)
        .execute(&db)
        .await
        .unwrap();

    let res = client
        .post(format!("{base}/console/auth/login"))
        .json(&json!({ "email": email, "password": password }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.unwrap();
    assert!(body["data"]["access_token"].as_str().is_some());

    // Nettoyage
    let _ = sqlx::query("DELETE FROM developers WHERE email = $1")
        .bind(&email)
        .execute(&db)
        .await;
}
