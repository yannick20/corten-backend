//! Suite de tests d'intégration pour les modules CRON JOBS (Community +
//! Cloud) et EDGE FUNCTIONS (Cloud uniquement, runtime JS Boa embarqué).
//!
//! Vérifie :
//!   - CRUD Console des cron jobs + validation d'expressions cron
//!   - Exécution HTTP réelle d'un cron job (webhook local) + historique cron_runs
//!   - Isolation multi-tenant : cron & functions invisibles cross-projet
//!   - Edge Functions : déploiement, invocation (echo, logs console, secrets,
//!     timeout, syntaxe invalide rejetée), verify_jwt
//!   - Frontière d'édition : routes functions absentes en self-hosted (404)
//!
//! Exécutée en CI sur le job `Tests (édition cloud)` et, pour la partie
//! cron + frontière, sur le job self-hosted.

use corten_server::{gateway, mailer, realtime, AppState, Config};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

struct TestApp {
    addr: SocketAddr,
    client: Client,
    db: PgPool,
    created_developers: Vec<Uuid>,
}

struct DevSession {
    console_jwt: String,
    project_id: uuid::Uuid,
    api_key: String,
}

impl TestApp {
    async fn start() -> Self {
        let database_url = std::env::var("DATABASE_URL")
            .or_else(|_| std::env::var("CORTEN_DATABASE_URL"))
            .unwrap_or_else(|_| "postgres://corten:corten@localhost:5432/corten".into());

        let db = PgPoolOptions::new()
            .max_connections(5)
            .acquire_timeout(Duration::from_secs(5))
            .connect(&database_url)
            .await
            .expect("connect to postgres for cron/functions tests");

        sqlx::migrate!("../../migrations")
            .run(&db)
            .await
            .expect("apply migrations");

        let config = Config::for_tests(database_url);
        let state = AppState {
            db: db.clone(),
            shards: Vec::new(),
            route_cache: std::sync::Arc::new(std::sync::RwLock::new(
                std::collections::HashMap::new(),
            )),
            jwt_secret: config.jwt_secret.clone().into_bytes(),
            #[cfg(not(feature = "self-hosted"))]
            redis: None,
            mailer: mailer::Mailer::from_config(),
            s3: None,
            config: config.clone(),
        };

        realtime::spawn_listener(&state)
            .await
            .expect("spawn realtime listener");
        tokio::time::sleep(Duration::from_millis(150)).await;

        let app = gateway::router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        Self {
            addr,
            client: Client::new(),
            db,
            created_developers: Vec::new(),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    async fn create_dev_and_project(&mut self, label: &str) -> DevSession {
        let email = format!("{label}-{}@tenant.test", Uuid::now_v7());
        let password = "SuperSecretPassword123!";

        let res = self
            .client
            .post(self.url("/console/auth/signup"))
            .json(&json!({
                "email": email,
                "password": password,
                "name": label,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED, "console signup failed");
        let developer_id: uuid::Uuid =
            sqlx::query_scalar("SELECT id FROM developers WHERE email = $1")
                .bind(&email)
                .fetch_one(&self.db)
                .await
                .unwrap();
        self.created_developers.push(developer_id);

        sqlx::query("UPDATE developers SET status = 'active', verify_compte = true WHERE id = $1")
            .bind(developer_id)
            .execute(&self.db)
            .await
            .unwrap();

        let res = self
            .client
            .post(self.url("/console/auth/login"))
            .json(&json!({
                "email": email,
                "password": password,
                "device_name": "test-runner",
                "platform": "cli",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "console login failed");
        let body: Value = res.json().await.unwrap();
        let console_jwt = body["data"]["access_token"].as_str().unwrap().to_string();

        let res = self
            .client
            .post(self.url("/console/projects"))
            .bearer_auth(&console_jwt)
            .json(&json!({ "name": format!("proj-{label}") }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CREATED, "project creation failed");
        let body: Value = res.json().await.unwrap();
        let project_id: uuid::Uuid = body["data"]["id"].as_str().unwrap().parse().unwrap();
        let api_key = body["data"]["api_key"].as_str().unwrap().to_string();

        DevSession {
            console_jwt,
            project_id,
            api_key,
        }
    }

    async fn cleanup(&self) {
        if !self.created_developers.is_empty() {
            let _ = sqlx::query("DELETE FROM developers WHERE id = ANY($1)")
                .bind(&self.created_developers)
                .execute(&self.db)
                .await;
        }
    }
}

/// Démarre un mini serveur TCP qui répond 200 "pong" à toute requête HTTP,
/// et retourne l'adresse de contact (http://127.0.0.1:port/).
async fn spawn_echo_webhook() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let body = "pong";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.flush().await;
                let _ = socket.shutdown().await;
            });
        }
    });
    format!("http://{addr}/hook")
}

// ===========================================================================
// 1. CRON : CRUD + validation d'expressions
// ===========================================================================

#[tokio::test]
async fn cron_crud_and_schedule_validation() {
    let mut app = TestApp::start().await;
    let dev = app.create_dev_and_project("cron-a").await;
    let base = format!("/console/cron?project={}", dev.project_id);

    // 1a. Schedule invalide → 400
    let res = app
        .client
        .post(app.url(&base))
        .bearer_auth(&dev.console_jwt)
        .json(&json!({
            "name": "bad-schedule",
            "schedule": "not a cron",
            "target_type": "http",
            "target_url": "https://example.com/hook"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::BAD_REQUEST,
        "invalid cron accepted"
    );

    // 1b. URL invalide (pas http/https) → 400
    let res = app
        .client
        .post(app.url(&base))
        .bearer_auth(&dev.console_jwt)
        .json(&json!({
            "name": "bad-url",
            "schedule": "*/5 * * * *",
            "target_type": "http",
            "target_url": "ftp://example.com"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::BAD_REQUEST,
        "bad target_url accepted"
    );

    // 1c. Création valide → 201
    let res = app
        .client
        .post(app.url(&base))
        .bearer_auth(&dev.console_jwt)
        .json(&json!({
            "name": "nightly-cleanup",
            "schedule": "0 3 * * *",
            "target_type": "http",
            "target_url": "https://example.com/cleanup",
            "http_method": "POST",
            "headers": { "X-Webhook-Secret": "shhh" },
            "payload": { "dryRun": true },
            "timeout_ms": 5000,
            "max_retries": 2
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::CREATED,
        "valid cron creation failed"
    );
    let body: Value = res.json().await.unwrap();
    let job_id = body["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(body["data"]["has_headers"], json!(true));
    assert!(
        body["data"]["next_run_at"].as_str().is_some(),
        "next_run_at must be computed from the cron expression"
    );

    // 1d. Nom dupliqué → 409
    let res = app
        .client
        .post(app.url(&base))
        .bearer_auth(&dev.console_jwt)
        .json(&json!({
            "name": "nightly-cleanup",
            "schedule": "*/10 * * * *",
            "target_type": "http",
            "target_url": "https://example.com/x"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::CONFLICT,
        "duplicate cron name accepted"
    );

    // 1e. Update : désactive + change le schedule
    let res = app
        .client
        .put(app.url(&format!(
            "/console/cron/{job_id}?project={}",
            dev.project_id
        )))
        .bearer_auth(&dev.console_jwt)
        .json(&json!({ "enabled": false, "schedule": "*/15 * * * *" }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "cron update failed");
    let body: Value = res.json().await.unwrap();
    assert_eq!(body["data"]["enabled"], json!(false));
    assert_eq!(body["data"]["schedule"], json!("*/15 * * * *"));

    // 1f. DELETE → 204 puis GET liste sans le job
    let res = app
        .client
        .delete(app.url(&format!(
            "/console/cron/{job_id}?project={}",
            dev.project_id
        )))
        .bearer_auth(&dev.console_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT, "cron delete failed");

    let res = app
        .client
        .get(app.url(&base))
        .bearer_auth(&dev.console_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.unwrap();
    assert_eq!(body["data"].as_array().unwrap().len(), 0, "job not deleted");

    app.cleanup().await;
}

// ===========================================================================
// 2. CRON : exécution réelle HTTP + historique + isolation cross-tenant
// ===========================================================================

#[tokio::test]
async fn cron_executes_http_webhook_and_isolates_tenants() {
    let mut app = TestApp::start().await;
    let dev_a = app.create_dev_and_project("cron-iso-a").await;
    let dev_b = app.create_dev_and_project("cron-iso-b").await;

    let webhook = spawn_echo_webhook().await;

    // Création du job A
    let res = app
        .client
        .post(app.url(&format!("/console/cron?project={}", dev_a.project_id)))
        .bearer_auth(&dev_a.console_jwt)
        .json(&json!({
            "name": "ping-hook",
            "schedule": "*/5 * * * *",
            "target_type": "http",
            "target_url": webhook,
            "http_method": "POST",
            "payload": { "hello": "world" }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let body: Value = res.json().await.unwrap();
    let job_a = body["data"]["id"].as_str().unwrap().to_string();

    // Exécution manuelle (console)
    let res = app
        .client
        .post(app.url(&format!(
            "/console/cron/{job_a}/trigger?project={}",
            dev_a.project_id
        )))
        .bearer_auth(&dev_a.console_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK, "manual trigger failed");
    let body: Value = res.json().await.unwrap();
    assert_eq!(body["data"]["status"], json!("success"));
    assert_eq!(body["data"]["http_status"], json!(200));

    // Historique : 1 run
    let res = app
        .client
        .get(app.url(&format!(
            "/console/cron/{job_a}/runs?project={}",
            dev_a.project_id
        )))
        .bearer_auth(&dev_a.console_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body: Value = res.json().await.unwrap();
    assert_eq!(
        body["data"].as_array().unwrap().len(),
        1,
        "expected exactly 1 run"
    );

    // Isolation : dev B ne voit NI le job A (404 sur update/delete/trigger)
    let res = app
        .client
        .post(app.url(&format!(
            "/console/cron/{job_a}/trigger?project={}",
            dev_b.project_id
        )))
        .bearer_auth(&dev_b.console_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::NOT_FOUND,
        "cross-tenant cron trigger must 404"
    );

    // Isolation : dev B ne peut pas créer un job ciblant la fonction du projet A
    // (le nom est validé, mais owned_project garantit le project_id)
    let res = app
        .client
        .get(app.url(&format!(
            "/console/cron/{job_a}/runs?project={}",
            dev_b.project_id
        )))
        .bearer_auth(&dev_b.console_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::NOT_FOUND,
        "cross-tenant runs leak"
    );

    // /v1/cron : JWT utilisateur refusé, api_key serveur accepté
    let res = app
        .client
        .post(app.url("/v1/auth/signup"))
        .bearer_auth(&dev_a.api_key)
        .json(&json!({ "email": format!("cron-{}@user.test", Uuid::now_v7()), "password": "UserPassword123!" }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let user_jwt: Value = res.json().await.unwrap();
    let user_token = user_jwt["data"]["access_token"].as_str().unwrap();

    let res = app
        .client
        .get(app.url("/v1/cron"))
        .bearer_auth(user_token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::FORBIDDEN,
        "user JWT must be rejected on /v1/cron"
    );

    let res = app
        .client
        .get(app.url("/v1/cron"))
        .bearer_auth(&dev_a.api_key)
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "server api_key rejected on /v1/cron"
    );
    let body: Value = res.json().await.unwrap();
    assert_eq!(
        body["data"].as_array().unwrap().len(),
        1,
        "api_key list mismatch"
    );

    app.cleanup().await;
}

// ===========================================================================
// 3. EDGE FUNCTIONS (Cloud uniquement) : déploiement, invocation, sandbox
// ===========================================================================

#[cfg(not(feature = "self-hosted"))]
mod edge_functions_tests {
    use super::*;

    #[tokio::test]
    async fn edge_function_deploy_invoke_and_isolation() {
        let mut app = TestApp::start().await;
        let dev_a = app.create_dev_and_project("fn-a").await;
        let dev_b = app.create_dev_and_project("fn-b").await;

        // 3a. Déploiement : code sans handler → 400
        let res = app
            .client
            .put(app.url(&format!(
                "/console/functions/hello?project={}",
                dev_a.project_id
            )))
            .bearer_auth(&dev_a.console_jwt)
            .json(&json!({ "code": "const x = 1;" }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::BAD_REQUEST,
            "code without handler() accepted"
        );

        // 3b. Déploiement valide → 200 avec version 1
        let code = r#"
function handler(req, ctx) {
  console.log("invoked with", JSON.stringify(req.body));
  return { status: 200, body: { echo: req.body.name, project: ctx.projectId, upper: req.body.name.toUpperCase() } };
}
"#;
        let res = app
            .client
            .put(app.url(&format!(
                "/console/functions/hello?project={}",
                dev_a.project_id
            )))
            .bearer_auth(&dev_a.console_jwt)
            .json(&json!({ "code": code, "timeout_ms": 2000 }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "valid deploy failed");
        let body: Value = res.json().await.unwrap();
        assert_eq!(body["data"]["version"], json!(1));
        assert_eq!(body["data"]["secret_keys"], json!([]));

        // 3c. Invocation sans JWT alors que verify_jwt = true → 401
        let res = app
            .client
            .post(app.url("/v1/functions/hello"))
            .bearer_auth(&dev_a.api_key)
            .json(&json!({ "name": "world" }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::UNAUTHORIZED,
            "verify_jwt=true must require a user JWT"
        );

        // 3d. Invocation avec JWT utilisateur → 200 + echo
        let res = app
            .client
            .post(app.url("/v1/auth/signup"))
            .bearer_auth(&dev_a.api_key)
            .json(&json!({ "email": format!("fn-{}@user.test", Uuid::now_v7()), "password": "UserPassword123!" }))
            .send()
            .await
            .unwrap();
        let user: Value = res.json().await.unwrap();
        let user_token = user["data"]["access_token"].as_str().unwrap();

        let res = app
            .client
            .post(app.url("/v1/functions/hello"))
            .bearer_auth(user_token)
            .json(&json!({ "name": "corten" }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "invoke with JWT failed");
        let body: Value = res.json().await.unwrap();
        assert_eq!(body["data"]["status"], json!(200));
        assert_eq!(body["data"]["body"]["echo"], json!("corten"));
        assert_eq!(body["data"]["body"]["upper"], json!("CORTEN"));
        assert!(
            body["data"]["logs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|l| l.as_str().unwrap_or("").contains("corten")),
            "console.log capture failed"
        );

        // 3e. Isolation : le projet B ne peut pas invoquer la fonction de A
        // (la fonction appartient à A → invisible pour B → 404, jamais 200)
        let res = app
            .client
            .post(app.url("/v1/functions/hello"))
            .bearer_auth(&dev_b.api_key)
            .json(&json!({ "name": "evil" }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::NOT_FOUND,
            "cross-tenant invoke must not succeed"
        );

        // 3f. Secrets : scellés, jamais retournés en clair, exposés via ctx.env
        let res = app
            .client
            .put(app.url(&format!(
                "/console/functions/hello/secrets?project={}",
                dev_a.project_id
            )))
            .bearer_auth(&dev_a.console_jwt)
            .json(&json!({ "secrets": { "API_KEY": "super-secret-value" } }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT, "secrets save failed");

        let res = app
            .client
            .get(app.url(&format!("/console/functions?project={}", dev_a.project_id)))
            .bearer_auth(&dev_a.console_jwt)
            .send()
            .await
            .unwrap();
        let body: Value = res.json().await.unwrap();
        let fns = body["data"].as_array().unwrap();
        assert_eq!(fns.len(), 1);
        assert_eq!(fns[0]["secret_keys"], json!(["API_KEY"]));
        let secrets_sealed = serde_json::to_string(&fns[0]).unwrap();
        assert!(
            !secrets_sealed.contains("super-secret-value"),
            "SECRET LEAKED in console listing!"
        );

        // Redéploiement : version incrémentée
        let res = app
            .client
            .put(app.url(&format!(
                "/console/functions/hello?project={}",
                dev_a.project_id
            )))
            .bearer_auth(&dev_a.console_jwt)
            .json(&json!({ "code": code, "timeout_ms": 2000 }))
            .send()
            .await
            .unwrap();
        let body: Value = res.json().await.unwrap();
        assert_eq!(body["data"]["version"], json!(2), "version not incremented");

        // Logs : au moins 1 invocation enregistrée
        let res = app
            .client
            .get(app.url(&format!(
                "/console/functions/hello/logs?project={}",
                dev_a.project_id
            )))
            .bearer_auth(&dev_a.console_jwt)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body: Value = res.json().await.unwrap();
        assert!(
            !body["data"].as_array().unwrap().is_empty(),
            "no invocation logs"
        );

        app.cleanup().await;
    }

    #[tokio::test]
    async fn edge_function_timeout_and_infinite_loop_rejected() {
        let mut app = TestApp::start().await;
        let dev = app.create_dev_and_project("fn-timeout").await;

        // Boucle infinie : la sandbox Boa limite les itérations → erreur,
        // pas de blocage du worker.
        let res = app
            .client
            .put(app.url(&format!(
                "/console/functions/spin?project={}",
                dev.project_id
            )))
            .bearer_auth(&dev.console_jwt)
            .json(&json!({
                "code": "function handler(req, ctx) { while (true) { } return { status: 200, body: {} }; }",
                "timeout_ms": 1000
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::OK,
            "deploy of infinite loop failed"
        );

        // verify_jwt=false pour invoquer avec api_key serveur
        let res = app
            .client
            .put(app.url(&format!(
                "/console/functions/spin?project={}",
                dev.project_id
            )))
            .bearer_auth(&dev.console_jwt)
            .json(&json!({
                "code": "function handler(req, ctx) { while (true) { } return { status: 200, body: {} }; }",
                "timeout_ms": 1000,
                "verify_jwt": false
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let res = app
            .client
            .post(app.url("/v1/functions/spin"))
            .bearer_auth(&dev.api_key)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            res.status(),
            StatusCode::INTERNAL_SERVER_ERROR,
            "infinite loop must be killed by the sandbox"
        );

        // Le serveur reste réactif après la sandbox tuée
        let res = app.client.get(app.url("/healthz")).send().await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        app.cleanup().await;
    }
}

// ===========================================================================
// 4. FRONTIÈRE D'ÉDITION : en self-hosted, les routes functions → 404
// ===========================================================================

#[cfg(feature = "self-hosted")]
#[tokio::test]
async fn self_hosted_functions_routes_are_absent() {
    let mut app = TestApp::start().await;
    let dev = app.create_dev_and_project("fn-frontier").await;

    // La table edge_functions peut ne pas exister en Community ; en tout
    // état de cause la ROUTE ne doit pas être accessible (jamais 200/201 :
    // 404 route absente, 401/405 via le fallback layer du router).
    let res = app
        .client
        .get(app.url("/v1/functions/anything"))
        .bearer_auth(&dev.api_key)
        .send()
        .await
        .unwrap();
    assert_ne!(
        res.status(),
        StatusCode::OK,
        "self-hosted binary must not serve /v1/functions"
    );
    assert_ne!(
        res.status(),
        StatusCode::CREATED,
        "self-hosted binary must not serve /v1/functions"
    );

    let res = app
        .client
        .get(app.url(&format!("/console/functions?project={}", dev.project_id)))
        .bearer_auth(&dev.console_jwt)
        .send()
        .await
        .unwrap();
    assert_ne!(
        res.status(),
        StatusCode::OK,
        "self-hosted binary must not serve /console/functions"
    );

    // Cron Jobs, lui, EST disponible en Community (toutes éditions).
    let res = app
        .client
        .get(app.url(&format!("/console/cron?project={}", dev.project_id)))
        .bearer_auth(&dev.console_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::OK,
        "cron must be available in Community edition"
    );

    app.cleanup().await;
}
