//! Suite de tests d'intrusion multi-tenant (isolation stricte par `project_id`,
//! étanchéité niveau 1 console / niveau 2 utilisateurs finaux, règles DATA,
//! conversations privées, push, storage et WebSocket temps réel).
//!
//! Exécutée automatiquement en CI sur le job `Tests (édition cloud)`.

use corten_server::{crypto, gateway, mailer, realtime, AppState, Config};
use futures::{SinkExt, StreamExt};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::net::SocketAddr;
use std::time::Duration;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use uuid::Uuid;

struct TestApp {
    addr: SocketAddr,
    client: Client,
    db: PgPool,
    config: Config,
    created_developers: Vec<Uuid>,
}

struct DevSession {
    developer_id: Uuid,
    console_jwt: String,
    project_id: Uuid,
    api_key: String,
}

struct UserSession {
    user_id: Uuid,
    access_token: String,
    refresh_token: String,
}

impl TestApp {
    async fn start(with_listener: bool) -> Self {
        let database_url = std::env::var("DATABASE_URL")
            .or_else(|_| std::env::var("CORTEN_DATABASE_URL"))
            .unwrap_or_else(|_| "postgres://corten:corten@localhost:5432/corten".into());

        let db = PgPoolOptions::new()
            .max_connections(5)
            .acquire_timeout(Duration::from_secs(5))
            .connect(&database_url)
            .await
            .expect("connect to postgres for multi-tenant tests");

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

        if with_listener {
            realtime::spawn_listener(&state)
                .await
                .expect("spawn realtime listener");
            // Laisse au listener le temps d'établir LISTEN doc_change.
            tokio::time::sleep(Duration::from_millis(200)).await;
        }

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
            config,
            created_developers: Vec::new(),
        }
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    fn ws_url(&self, path: &str) -> String {
        format!("ws://{}{}", self.addr, path)
    }

    /// Inscrit un développeur, l'active, le connecte et lui crée un projet.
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
        let developer_id: Uuid = sqlx::query_scalar("SELECT id FROM developers WHERE email = $1")
            .bind(&email)
            .fetch_one(&self.db)
            .await
            .unwrap();
        self.created_developers.push(developer_id);

        // Activation du compte développeur (équivalent du clic sur le lien e-mail).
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
        let project_id: Uuid = body["data"]["id"].as_str().unwrap().parse().unwrap();
        let api_key = body["data"]["api_key"].as_str().unwrap().to_string();

        DevSession {
            developer_id,
            console_jwt,
            project_id,
            api_key,
        }
    }

    async fn signup_user(&self, api_key: &str, label: &str) -> UserSession {
        let email = format!("{label}-{}@user.test", Uuid::now_v7());
        let res = self
            .client
            .post(self.url("/v1/auth/signup"))
            .bearer_auth(api_key)
            .json(&json!({
                "email": email,
                "password": "UserPassword123!",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "user signup failed");
        let body: Value = res.json().await.unwrap();
        UserSession {
            user_id: body["data"]["user_id"].as_str().unwrap().parse().unwrap(),
            access_token: body["data"]["access_token"].as_str().unwrap().to_string(),
            refresh_token: body["data"]["refresh_token"].as_str().unwrap().to_string(),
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

// ===========================================================================
// 1. AUTH : étanchéité refresh cross-projet, niveaux 1/2, sessions
// ===========================================================================

#[tokio::test]
async fn auth_cross_tenant_and_level_isolation() {
    let mut app = TestApp::start(false).await;
    let dev_a = app.create_dev_and_project("auth-a").await;
    let dev_b = app.create_dev_and_project("auth-b").await;

    let user_a1 = app.signup_user(&dev_a.api_key, "u-a1").await;
    let user_a2 = app.signup_user(&dev_a.api_key, "u-a2").await;

    // 1a. Refresh cross-projet : le refresh_token de User A1 ne doit JAMAIS
    //     permettre d'obtenir un JWT sur Projet B.
    let res = app
        .client
        .post(app.url("/v1/auth/refresh"))
        .bearer_auth(&dev_b.api_key)
        .json(&json!({ "refresh_token": user_a1.refresh_token }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::UNAUTHORIZED,
        "CRITICAL: refresh token from project A accepted under project B api_key"
    );

    // Le refresh token légitime de A1 fonctionne toujours sur Projet A.
    let res = app
        .client
        .post(app.url("/v1/auth/refresh"))
        .bearer_auth(&dev_a.api_key)
        .json(&json!({ "refresh_token": user_a1.refresh_token }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // 1b. Confusion de niveaux (niveau 1 console <-> niveau 2 utilisateur).
    let res = app
        .client
        .get(app.url("/v1/docs?collection=todos"))
        .bearer_auth(&dev_a.console_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::UNAUTHORIZED,
        "console JWT must be rejected on /v1/*"
    );

    let res = app
        .client
        .get(app.url("/console/projects"))
        .bearer_auth(&user_a1.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::UNAUTHORIZED,
        "user JWT must be rejected on /console/*"
    );

    // 1c. Sessions : User A2 ne peut pas révoquer une session de User A1.
    let sessions_a1: Value = app
        .client
        .get(app.url("/v1/auth/sessions"))
        .bearer_auth(&user_a1.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let session_id = sessions_a1["data"][0]["id"].as_str().unwrap();

    let res = app
        .client
        .delete(app.url(&format!("/v1/auth/sessions/{session_id}")))
        .bearer_auth(&user_a2.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::NOT_FOUND,
        "user A2 must not revoke user A1 session"
    );

    app.cleanup().await;
}

// ===========================================================================
// 2. DATA & RULES : isolation cross-projet + owner_id sur PUT/DELETE + read:false
// ===========================================================================

#[tokio::test]
async fn data_and_rules_isolation() {
    let mut app = TestApp::start(false).await;
    let dev_a = app.create_dev_and_project("data-a").await;
    let dev_b = app.create_dev_and_project("data-b").await;

    let user_a1 = app.signup_user(&dev_a.api_key, "da1").await;
    let user_a2 = app.signup_user(&dev_a.api_key, "da2").await;
    let user_b1 = app.signup_user(&dev_b.api_key, "db1").await;

    // User A1 crée un document dans Projet A.
    let res = app
        .client
        .post(app.url("/v1/docs"))
        .bearer_auth(&user_a1.access_token)
        .json(&json!({ "collection": "notes", "data": { "secret": "projet-a" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);
    let doc_a1: Value = res.json().await.unwrap();
    let doc_id = doc_a1["data"]["id"].as_str().unwrap();

    // 2a. Intrusion cross-projet (avec JWT B1 et api_key B) : tout est 404 ou vide.
    for token in [&user_b1.access_token, &dev_b.api_key] {
        let get_one = app
            .client
            .get(app.url(&format!("/v1/docs/{doc_id}")))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(get_one.status(), StatusCode::NOT_FOUND);

        let list_res = app
            .client
            .get(app.url("/v1/docs?collection=notes"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        if list_res.status() == StatusCode::OK {
            let list: Value = list_res.json().await.unwrap();
            assert_eq!(list["data"].as_array().unwrap().len(), 0);
        } else {
            assert_eq!(list_res.status(), StatusCode::FORBIDDEN);
        }

        let put = app
            .client
            .put(app.url(&format!("/v1/docs/{doc_id}")))
            .bearer_auth(token)
            .json(&json!({ "data": { "secret": "pwned" } }))
            .send()
            .await
            .unwrap();
        assert_eq!(put.status(), StatusCode::NOT_FOUND);

        let del = app
            .client
            .delete(app.url(&format!("/v1/docs/{doc_id}")))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(del.status(), StatusCode::NOT_FOUND);
    }

    // 2b. Règles inter-utilisateurs (défaut : allow write: owner == auth.uid) :
    //     User A2 ne doit pouvoir ni modifier ni SUPPRIMER le doc de User A1.
    let put_a2 = app
        .client
        .put(app.url(&format!("/v1/docs/{doc_id}")))
        .bearer_auth(&user_a2.access_token)
        .json(&json!({ "data": { "secret": "tampered" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_a2.status(), StatusCode::FORBIDDEN);

    let del_a2 = app
        .client
        .delete(app.url(&format!("/v1/docs/{doc_id}")))
        .bearer_auth(&user_a2.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        del_a2.status(),
        StatusCode::FORBIDDEN,
        "non-owner user must not delete another user's document"
    );

    // Le document de A1 est toujours intact.
    let check_a1 = app
        .client
        .get(app.url(&format!("/v1/docs/{doc_id}")))
        .bearer_auth(&user_a1.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(check_a1.status(), StatusCode::OK);

    // 2c. Règle restrictive `allow read: false` / `allow write: false` sur `secrets` (Projet A).
    //     On crée d'abord le doc (règle par défaut), puis on verrouille la collection.
    let created_secret_res = app
        .client
        .post(app.url("/v1/docs"))
        .bearer_auth(&user_a1.access_token)
        .json(&json!({ "collection": "secrets", "data": { "k": "v" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(created_secret_res.status(), StatusCode::CREATED);
    let created_secret: Value = created_secret_res.json().await.unwrap();
    let secret_id = created_secret["data"]["id"].as_str().unwrap();

    let set_rule = app
        .client
        .put(app.url(&format!("/console/rules?project={}", dev_a.project_id)))
        .bearer_auth(&dev_a.console_jwt)
        .json(&json!({
            "collection": "secrets",
            "rule_text": "allow read: false\nallow write: false"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(set_rule.status(), StatusCode::NO_CONTENT);

    // User A1 (pourtant propriétaire du doc) est bloqué en lecture, écriture et suppression (403).
    assert_eq!(
        app.client
            .post(app.url("/v1/docs"))
            .bearer_auth(&user_a1.access_token)
            .json(&json!({ "collection": "secrets", "data": { "k": "new" } }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.client
            .get(app.url("/v1/docs?collection=secrets"))
            .bearer_auth(&user_a1.access_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.client
            .get(app.url(&format!("/v1/docs/{secret_id}")))
            .bearer_auth(&user_a1.access_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.client
            .delete(app.url(&format!("/v1/docs/{secret_id}")))
            .bearer_auth(&user_a1.access_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Projet B sur la même collection `secrets` n'est pas affecté par la règle de Projet A.
    let res_b = app
        .client
        .post(app.url("/v1/docs"))
        .bearer_auth(&user_b1.access_token)
        .json(&json!({ "collection": "secrets", "data": { "k": "b-ok" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(res_b.status(), StatusCode::CREATED);

    app.cleanup().await;
}

// ===========================================================================
// 3. CONSOLE & ADMIN : isolation entre développeurs + garde is_admin
// ===========================================================================

#[tokio::test]
async fn console_and_admin_isolation() {
    let mut app = TestApp::start(false).await;
    let dev_a = app.create_dev_and_project("cons-a").await;
    let dev_b = app.create_dev_and_project("cons-b").await;

    // Liste des projets de Dev B ne contient pas Projet A.
    let list_b: Value = app
        .client
        .get(app.url("/console/projects"))
        .bearer_auth(&dev_b.console_jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ids: Vec<&str> = list_b["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["id"].as_str())
        .collect();
    assert!(!ids.contains(&dev_a.project_id.to_string().as_str()));

    // Toutes les actions console de Dev B sur Projet A doivent renvoyer 404.
    let pa = dev_a.project_id;
    assert_eq!(
        app.client
            .post(app.url(&format!("/console/projects/{pa}/rotate-key")))
            .bearer_auth(&dev_b.console_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app.client
            .delete(app.url(&format!("/console/projects/{pa}")))
            .bearer_auth(&dev_b.console_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app.client
            .get(app.url(&format!("/console/rules?project={pa}")))
            .bearer_auth(&dev_b.console_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app.client
            .put(app.url(&format!("/console/rules?project={pa}")))
            .bearer_auth(&dev_b.console_jwt)
            .json(&json!({ "collection": "x", "rule_text": "allow read: true;" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app.client
            .get(app.url(&format!("/console/push/vapid?project={pa}")))
            .bearer_auth(&dev_b.console_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app.client
            .get(app.url(&format!("/console/push/credentials?project={pa}")))
            .bearer_auth(&dev_b.console_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app.client
            .put(app.url(&format!("/console/push/credentials?project={pa}")))
            .bearer_auth(&dev_b.console_jwt)
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // Route cloud `/console/projects/{id}/usage` : 401 sans JWT, 404 pour Dev B.
    #[cfg(not(feature = "self-hosted"))]
    {
        assert_eq!(
            app.client
                .get(app.url(&format!("/console/projects/{pa}/usage")))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED,
            "usage endpoint must be behind console_auth_middleware"
        );
        assert_eq!(
            app.client
                .get(app.url(&format!("/console/projects/{pa}/usage")))
                .bearer_auth(&dev_b.console_jwt)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
    }

    // Sessions console : Dev B ne peut pas révoquer la session console de Dev A.
    let sessions_a: Value = app
        .client
        .get(app.url("/console/auth/sessions"))
        .bearer_auth(&dev_a.console_jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sid = sessions_a["data"][0]["id"].as_str().unwrap();
    assert_eq!(
        app.client
            .delete(app.url(&format!("/console/auth/sessions/{sid}")))
            .bearer_auth(&dev_b.console_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // Admin KYC : un développeur normal reçoit 403 Forbidden.
    assert_eq!(
        app.client
            .get(app.url("/console/admin/kyc"))
            .bearer_auth(&dev_a.console_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.client
            .post(app.url(&format!("/console/admin/kyc/{}/review", dev_b.developer_id)))
            .bearer_auth(&dev_a.console_jwt)
            .json(&json!({ "status": "verified" }))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    app.cleanup().await;
}

// ===========================================================================
// 4. MESSAGING, PUSH & STORAGE : isolation cross-projet et inter-utilisateurs
// ===========================================================================

#[tokio::test]
async fn messaging_push_and_storage_isolation() {
    let mut app = TestApp::start(false).await;
    let dev_a = app.create_dev_and_project("mps-a").await;
    let dev_b = app.create_dev_and_project("mps-b").await;

    let user_a1 = app.signup_user(&dev_a.api_key, "ma1").await;
    let user_a2 = app.signup_user(&dev_a.api_key, "ma2").await;
    let user_a3 = app.signup_user(&dev_a.api_key, "ma3").await;
    let user_b1 = app.signup_user(&dev_b.api_key, "mb1").await;

    // --- MESSAGING ---
    // Impossible d'inclure un utilisateur d'un autre projet dans une conversation.
    let cross_conv = app
        .client
        .post(app.url("/v1/conversations"))
        .bearer_auth(&user_a1.access_token)
        .json(&json!({ "participants": [user_b1.user_id] }))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_conv.status(), StatusCode::BAD_REQUEST);

    // Conversation légitime entre A1 et A2.
    let conv: Value = app
        .client
        .post(app.url("/v1/conversations"))
        .bearer_auth(&user_a1.access_token)
        .json(&json!({ "participants": [user_a2.user_id] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conv_id = conv["data"]["id"].as_str().unwrap();

    // Non-participant du même projet (A3) ET utilisateur d'un autre projet (B1) → 404.
    for intruder in [&user_a3.access_token, &user_b1.access_token] {
        assert_eq!(
            app.client
                .get(app.url(&format!("/v1/conversations/{conv_id}/messages")))
                .bearer_auth(intruder)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            app.client
                .post(app.url(&format!("/v1/conversations/{conv_id}/messages")))
                .bearer_auth(intruder)
                .json(&json!({ "data": { "text": "intrusion" } }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
    }

    // --- PUSH ---
    // User A1 enregistre un device sur Projet A.
    let reg = app
        .client
        .post(app.url("/v1/devices"))
        .bearer_auth(&user_a1.access_token)
        .json(&json!({
            "platform": "android",
            "token": "fcm-token-a1",
            "app_id": "com.example.a"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg.status(), StatusCode::NO_CONTENT);

    let device_a1_id: Uuid = sqlx::query_scalar("SELECT id FROM devices WHERE user_id = $1")
        .bind(user_a1.user_id)
        .fetch_one(&app.db)
        .await
        .unwrap();

    // User A2 ne peut pas supprimer le device de User A1.
    assert_eq!(
        app.client
            .delete(app.url(&format!("/v1/devices/{device_a1_id}")))
            .bearer_auth(&user_a2.access_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // Projet B tente d'envoyer un push en ciblant user_a1 (du Projet A) :
    // 0 job ne doit être inséré pour user_a1 !
    let push_res = app
        .client
        .post(app.url("/v1/push"))
        .bearer_auth(&dev_b.api_key)
        .json(&json!({
            "user_ids": [user_a1.user_id],
            "title": "Phishing",
            "body": "Cross-tenant push attempt"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(push_res.status(), StatusCode::ACCEPTED);

    let leaked_jobs: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM push_jobs WHERE project_id = $1 AND user_id = $2")
            .bind(dev_b.project_id)
            .bind(user_a1.user_id)
            .fetch_one(&app.db)
            .await
            .unwrap();
    assert_eq!(
        leaked_jobs, 0,
        "CRITICAL: project B must not enqueue push jobs targeting users of project A"
    );

    // --- STORAGE ---
    // Upload metadata-only (S3=None) sur Projet A pour tester les guards d'accès.
    let boundary = "----CortenMultiTenantBoundary";
    let multipart_body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"secret.txt\"\r\nContent-Type: text/plain\r\n\r\nsecret-content-project-a\r\n--{boundary}--\r\n"
    );
    let up = app
        .client
        .post(app.url("/v1/storage/upload"))
        .bearer_auth(&dev_a.api_key)
        .header(
            reqwest::header::CONTENT_TYPE,
            format!("multipart/form-data; boundary={boundary}"),
        )
        .body(multipart_body)
        .send()
        .await
        .unwrap();
    assert_eq!(up.status(), StatusCode::CREATED);
    let up_body: Value = up.json().await.unwrap();
    let file_id: Uuid = up_body["data"]["file_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    // Projet B ne peut pas lire avec son api_key ni son JWT (404).
    for token in [&dev_b.api_key, &user_b1.access_token] {
        assert_eq!(
            app.client
                .get(app.url(&format!("/v1/storage/files/{file_id}")))
                .bearer_auth(token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
    }

    // Un token HMAC forgé avec la clé dérivée du Projet B est rejeté (401).
    let key_b = crypto::project_key(&app.config.encryption_master_key, dev_b.project_id);
    let forged_token = crypto::sign_file_token(&key_b, &file_id, 3600);
    assert_eq!(
        app.client
            .get(app.url(&format!("/v1/storage/files/{file_id}?token={forged_token}")))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Projet B ne peut pas supprimer le fichier du Projet A (404).
    assert_eq!(
        app.client
            .delete(app.url(&format!("/v1/storage/files/{file_id}")))
            .bearer_auth(&dev_b.api_key)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    app.cleanup().await;
}

// ===========================================================================
// 5. REALTIME WebSocket : isolation cross-projet + conversations privées
// ===========================================================================

#[tokio::test]
async fn realtime_websocket_cross_tenant_and_private_conv_isolation() {
    let mut app = TestApp::start(true).await;
    let dev_a = app.create_dev_and_project("rt-a").await;
    let dev_b = app.create_dev_and_project("rt-b").await;

    let user_a1 = app.signup_user(&dev_a.api_key, "rta1").await;
    let user_a2 = app.signup_user(&dev_a.api_key, "rta2").await;
    let user_a3 = app.signup_user(&dev_a.api_key, "rta3").await;
    let user_b1 = app.signup_user(&dev_b.api_key, "rtb1").await;

    // Conversation privée A1 <-> A2 (A3 n'en fait pas partie).
    let conv: Value = app
        .client
        .post(app.url("/v1/conversations"))
        .bearer_auth(&user_a1.access_token)
        .json(&json!({ "participants": [user_a2.user_id] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conv_id = conv["data"]["id"].as_str().unwrap();
    let conv_channel = format!("conv:{conv_id}");

    // Connexion de 3 WebSockets : A1 (légitime), A3 (même projet, non participant), B1 (autre projet).
    let (mut ws_a1, _) = tokio_tungstenite::connect_async(
        app.ws_url(&format!("/v1/realtime?token={}", user_a1.access_token)),
    )
    .await
    .expect("ws A1 connect");
    let (mut ws_a3, _) = tokio_tungstenite::connect_async(
        app.ws_url(&format!("/v1/realtime?token={}", user_a3.access_token)),
    )
    .await
    .expect("ws A3 connect");
    let (mut ws_b1, _) = tokio_tungstenite::connect_async(
        app.ws_url(&format!("/v1/realtime?token={}", user_b1.access_token)),
    )
    .await
    .expect("ws B1 connect");

    // Abonnements sur la même collection `todos` et sur `conv:{conv_id}`.
    for (ws, chans) in [
        (&mut ws_a1, vec!["todos", conv_channel.as_str()]),
        (&mut ws_a3, vec![conv_channel.as_str()]),
        (&mut ws_b1, vec!["todos", conv_channel.as_str()]),
    ] {
        for ch in chans {
            ws.send(WsMsg::Text(
                json!({ "type": "subscribe", "collection": ch })
                    .to_string()
                    .into(),
            ))
            .await
            .unwrap();
            // Les événements `presence` peuvent intercaler : lire jusqu'à l'ack.
            let ack_json = next_ws_json(ws, "subscribed").await;
            assert_eq!(ack_json["collection"], ch);
        }
    }

    // --- Scénario A : document créé sur Projet A → reçu par A1, JAMAIS par B1 ---
    let res = app
        .client
        .post(app.url("/v1/docs"))
        .bearer_auth(&user_a1.access_token)
        .json(&json!({ "collection": "todos", "data": { "text": "confidentiel-a" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);

    let ev_a1_json = next_ws_json(&mut ws_a1, "event").await;
    assert_eq!(ev_a1_json["collection"], "todos");
    assert_eq!(ev_a1_json["op"], "created");

    // Présence : B1 peut recevoir des événements presence de son propre
    // projet — un leak = un message type "event".
    no_doc_event_leak(&mut ws_b1).await;

    // --- Scénario B : message privé dans conv_a → reçu par A1, JAMAIS par A3 ni B1 ---
    let msg_res = app
        .client
        .post(app.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&user_a1.access_token)
        .json(&json!({ "data": { "text": "chut entre A1 et A2" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(msg_res.status(), StatusCode::CREATED);

    // Boucle jusqu'au message privé : des événements "created" dupliqués
    // peuvent arriver (hub singleton partagé entre les TestApps du même
    // processus, chaque listener publie les NOTIFICATIONS de la base
    // commune) — on ne retient que l'op attendu.
    let ev_msg_a1_json = loop {
        let ev = next_ws_json(&mut ws_a1, "event").await;
        if ev["op"] == "message" {
            break ev;
        }
    };
    assert_eq!(ev_msg_a1_json["collection"], conv_channel);

    no_doc_event_leak(&mut ws_a3).await;

    app.cleanup().await;
}

// ===========================================================================
// 6. PUSH PAR RÈGLES : déclencheurs DATA + conversations, isolation par projet
// ===========================================================================

#[tokio::test]
async fn push_rule_triggers_data_and_messaging() {
    let mut app = TestApp::start(false).await;
    let dev_a = app.create_dev_and_project("rule-a").await;
    let dev_b = app.create_dev_and_project("rule-b").await;

    let user_a1 = app.signup_user(&dev_a.api_key, "ra1").await;
    let user_a2 = app.signup_user(&dev_a.api_key, "ra2").await;
    let user_b1 = app.signup_user(&dev_b.api_key, "rb1").await;

    // Dev A configure un déclencheur sur `tasks` (création) et sur `conversations`.
    for (collection, event, title, body) in [
        (
            "tasks",
            "created",
            "Nouvelle tâche : {{title}}",
            "Créée par le projet {{collection}} (doc {{doc_id}})",
        ),
        ("conversations", "any", "💬 {{text}}", "Nouveau message"),
    ] {
        let res = app
            .client
            .put(app.url(&format!(
                "/console/push/triggers?project={}",
                dev_a.project_id
            )))
            .bearer_auth(&dev_a.console_jwt)
            .json(&json!({
                "collection": collection,
                "event": event,
                "title_template": title,
                "body_template": body,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT, "set trigger failed");
    }

    // User A1 crée un doc `tasks` → job source='rule' pour A1 avec titre rendu.
    let res = app
        .client
        .post(app.url("/v1/docs"))
        .bearer_auth(&user_a1.access_token)
        .json(&json!({ "collection": "tasks", "data": { "title": "Réviser le deck" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::CREATED);

    let (job_title, job_user, job_source): (String, Uuid, String) = sqlx::query_as(
        "SELECT title, user_id, source FROM push_jobs WHERE project_id = $1 AND source = 'rule'",
    )
    .bind(dev_a.project_id)
    .fetch_one(&app.db)
    .await
    .unwrap();
    assert_eq!(job_title, "Nouvelle tâche : Réviser le deck");
    assert_eq!(job_user, user_a1.user_id);
    assert_eq!(job_source, "rule");

    // Isolation : la création d'un doc `tasks` dans le projet B (sans trigger)
    // ne crée AUCUN job, et le trigger de A ne fuit pas sur B.
    let res_b = app
        .client
        .post(app.url("/v1/docs"))
        .bearer_auth(&user_b1.access_token)
        .json(&json!({ "collection": "tasks", "data": { "title": "Projet B" } }))
        .send()
        .await
        .unwrap();
    assert_eq!(res_b.status(), StatusCode::CREATED);
    let b_jobs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM push_jobs WHERE project_id = $1")
        .bind(dev_b.project_id)
        .fetch_one(&app.db)
        .await
        .unwrap();
    assert_eq!(b_jobs, 0, "project B must have no rule-triggered jobs");

    // Dev B ne voit/gère pas les triggers de Dev A (404 sur GET, DELETE).
    assert_eq!(
        app.client
            .get(app.url(&format!(
                "/console/push/triggers?project={}",
                dev_a.project_id
            )))
            .bearer_auth(&dev_b.console_jwt)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // Messaging : message de A1 dans une conv avec A2 → jobs pour A2 (pas A1).
    let conv: Value = app
        .client
        .post(app.url("/v1/conversations"))
        .bearer_auth(&user_a1.access_token)
        .json(&json!({ "participants": [user_a2.user_id] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conv_id = conv["data"]["id"].as_str().unwrap();

    app.client
        .post(app.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&user_a1.access_token)
        .json(&json!({ "data": { "text": "Salut !" } }))
        .send()
        .await
        .unwrap();

    let msg_jobs: Vec<(String, Uuid)> = sqlx::query_as(
        "SELECT title, user_id FROM push_jobs WHERE project_id = $1 AND source = 'rule' AND title LIKE '💬 %'",
    )
    .bind(dev_a.project_id)
    .fetch_all(&app.db)
    .await
    .unwrap();
    assert_eq!(
        msg_jobs.len(),
        1,
        "only ONE rule job (recipient, not sender)"
    );
    assert_eq!(msg_jobs[0].0, "💬 Salut !");
    assert_eq!(msg_jobs[0].1, user_a2.user_id);

    app.cleanup().await;
}

// ===========================================================================
// 7. PRÉSENCE + ACCUSÉS DE RÉCEPTION : WS Presence, read/receipts, isolation
// ===========================================================================

#[tokio::test]
async fn messaging_presence_and_receipts_isolation() {
    let mut app = TestApp::start(true).await;
    let dev_a = app.create_dev_and_project("pr-a").await;
    let dev_b = app.create_dev_and_project("pr-b").await;

    let user_a1 = app.signup_user(&dev_a.api_key, "pa1").await;
    let user_a2 = app.signup_user(&dev_a.api_key, "pa2").await;
    let user_a3 = app.signup_user(&dev_a.api_key, "pa3").await;
    let user_b1 = app.signup_user(&dev_b.api_key, "pb1").await;

    // A2 se connecte EN PREMIER, puis A1 : A2 doit recevoir l'événement
    // Presence (online) de A1 par WebSocket.
    let (mut ws_a2, _) = tokio_tungstenite::connect_async(
        app.ws_url(&format!("/v1/realtime?token={}", user_a2.access_token)),
    )
    .await
    .expect("ws A2 connect");
    let (mut ws_a1, _) = tokio_tungstenite::connect_async(
        app.ws_url(&format!("/v1/realtime?token={}", user_a1.access_token)),
    )
    .await
    .expect("ws A1 connect");

    let pres_ev = tokio::time::timeout(Duration::from_secs(2), ws_a2.next())
        .await
        .expect("A2 must receive A1 presence event")
        .unwrap()
        .unwrap();
    let pres_json: Value = serde_json::from_str(&pres_ev.into_text().unwrap()).unwrap();
    assert_eq!(pres_json["type"], "presence");
    assert_eq!(pres_json["user_id"], user_a1.user_id.to_string());
    assert_eq!(pres_json["online"], true);

    // Snapshot REST : A1 et A2 en ligne ; B1 (autre projet) ignoré.
    let snap: Value = app
        .client
        .get(app.url(&format!(
            "/v1/presence?user_ids={},{},{}",
            user_a1.user_id, user_a2.user_id, user_b1.user_id
        )))
        .bearer_auth(&user_a2.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let entries = snap["data"].as_array().unwrap();
    assert_eq!(entries.len(), 2, "cross-project user must not appear");
    for e in entries {
        assert_eq!(e["online"], true);
    }

    // Isolation : B1 interroge la présence de A1 → liste vide.
    let snap_b: Value = app
        .client
        .get(app.url(&format!("/v1/presence?user_ids={}", user_a1.user_id)))
        .bearer_auth(&user_b1.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(snap_b["data"].as_array().unwrap().len(), 0);

    // Conversation A1 <-> A2 ; A1 envoie un message ; les deux s'abonnent
    // au canal privé (pour recevoir les receipts).
    let conv: Value = app
        .client
        .post(app.url("/v1/conversations"))
        .bearer_auth(&user_a1.access_token)
        .json(&json!({ "participants": [user_a2.user_id] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let conv_id = conv["data"]["id"].as_str().unwrap();
    let conv_channel = format!("conv:{conv_id}");

    for ws in [&mut ws_a1, &mut ws_a2] {
        ws.send(WsMsg::Text(
            json!({ "type": "subscribe", "collection": conv_channel })
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
        let ack_json = next_ws_json(ws, "subscribed").await;
        assert_eq!(ack_json["collection"], conv_channel);
    }

    app.client
        .post(app.url(&format!("/v1/conversations/{conv_id}/messages")))
        .bearer_auth(&user_a1.access_token)
        .json(&json!({ "data": { "text": "tu as lu ?" } }))
        .send()
        .await
        .unwrap();

    // A2 marque la conversation lue → 204.
    assert_eq!(
        app.client
            .post(app.url(&format!("/v1/conversations/{conv_id}/read")))
            .bearer_auth(&user_a2.access_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );

    // A1 (émetteur) consulte ses receipts : le message est lu par A2.
    let receipts: Value = app
        .client
        .get(app.url(&format!("/v1/conversations/{conv_id}/receipts")))
        .bearer_auth(&user_a1.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let recs = receipts["data"].as_array().unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0]["user_id"], user_a2.user_id.to_string());
    assert!(recs[0]["read_at"].is_string());
    assert!(recs[0]["delivered_at"].is_string());

    // A2 (destinataire) ne voit AUCUN receipt (seuls ceux de SES messages).
    let receipts_a2: Value = app
        .client
        .get(app.url(&format!("/v1/conversations/{conv_id}/receipts")))
        .bearer_auth(&user_a2.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(receipts_a2["data"].as_array().unwrap().len(), 0);

    // Événement temps réel `receipt` reçu par A1 (abonné au canal privé).
    // L'événement `message` précède : on lit jusqu'au `receipt`.
    let rec_json = loop {
        let ev = tokio::time::timeout(Duration::from_secs(3), ws_a1.next())
            .await
            .expect("A1 must receive receipt event")
            .unwrap()
            .unwrap();
        let json: Value = serde_json::from_str(&ev.into_text().unwrap()).unwrap();
        if json["type"] == "event" && json["op"] == "receipt" {
            break json;
        }
    };
    assert_eq!(rec_json["doc"]["user_id"], user_a2.user_id.to_string());

    // Non-participant (A3) et cross-projet (B1) : mark_read → 404.
    for token in [&user_a3.access_token, &user_b1.access_token] {
        assert_eq!(
            app.client
                .post(app.url(&format!("/v1/conversations/{conv_id}/read")))
                .bearer_auth(token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            app.client
                .get(app.url(&format!("/v1/conversations/{conv_id}/receipts")))
                .bearer_auth(token)
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
    }

    // Re-marquer lu : idempotent (pas de doublon de receipts).
    app.client
        .post(app.url(&format!("/v1/conversations/{conv_id}/read")))
        .bearer_auth(&user_a2.access_token)
        .send()
        .await
        .unwrap();
    let receipts2: Value = app
        .client
        .get(app.url(&format!("/v1/conversations/{conv_id}/receipts")))
        .bearer_auth(&user_a1.access_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(receipts2["data"].as_array().unwrap().len(), 1);

    app.cleanup().await;
}

// ---------------------------------------------------------------------------
// Helpers WebSocket : lecture filtrée (presence intercalée) + détection de leak
// ---------------------------------------------------------------------------

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Lit les messages WS jusqu'au premier du type demandé (les événements
/// `presence` intercalés sont ignorés).
async fn next_ws_json(ws: &mut WsStream, expected_type: &str) -> Value {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(3), ws.next())
            .await
            .expect("timeout waiting for WS message")
            .expect("WS stream ended")
            .expect("WS frame error");
        let json: Value = serde_json::from_str(&msg.into_text().unwrap()).unwrap();
        if json["type"] == expected_type {
            return json;
        }
    }
}

/// Échoue si un message de type "event" (document/message/receipt) arrive
/// dans la fenêtre — les événements `presence` du même projet sont acceptés.
async fn no_doc_event_leak(ws: &mut WsStream) {
    loop {
        match tokio::time::timeout(Duration::from_millis(350), ws.next()).await {
            Err(_) => return, // rien reçu : OK
            Ok(Some(Ok(msg))) => {
                let json: Value = serde_json::from_str(&msg.into_text().unwrap()).unwrap();
                assert_ne!(
                    json["type"], "event",
                    "CRITICAL: cross-tenant doc event received"
                );
            }
            Ok(Some(Err(_))) | Ok(None) => return, // fermé/erreur
        }
    }
}

// ===========================================================================
// 8. OAUTH GITHUB : gardes du flow Authorization Code
// ===========================================================================

#[tokio::test]
async fn oauth_github_guards() {
    let mut app = TestApp::start(false).await;
    let dev_a = app.create_dev_and_project("gh-a").await;

    // Code manquant → 400 explicite (pas 500).
    let res = app
        .client
        .post(app.url("/v1/auth/oauth/github"))
        .bearer_auth(&dev_a.api_key)
        .json(&json!({ "device_name": "test", "platform": "web" }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        res.status(),
        StatusCode::BAD_REQUEST,
        "missing code must be a clean 400"
    );

    // Code vide → 400.
    let res = app
        .client
        .post(app.url("/v1/auth/oauth/github"))
        .bearer_auth(&dev_a.api_key)
        .json(&json!({ "code": "   ", "device_name": "test", "platform": "web" }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    // api_key invalide → rejet avant tout échange GitHub.
    let res = app
        .client
        .post(app.url("/v1/auth/oauth/github"))
        .bearer_auth("corten_totally_wrong_key")
        .json(&json!({ "code": "abc123" }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    // Google/Apple : id_token devenu obligatoire et distinct (aucune
    // confusion possible avec le flow GitHub).
    let res = app
        .client
        .post(app.url("/v1/auth/oauth/google"))
        .bearer_auth(&dev_a.api_key)
        .json(&json!({ "code": "abc123", "device_name": "test", "platform": "web" }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);

    app.cleanup().await;
}
