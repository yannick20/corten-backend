//! Module REALTIME : hub WebSocket (ADR #5 — bidirectionnel, pas SSE).
//!
//! V1 : `tokio::sync::broadcast` local (ADR #6) alimenté par le listener
//! PostgreSQL LISTEN doc_change. V2 : Redis pub/sub sans changer l'API
//! interne du hub.
//!
//! Le temps réel ne stocke rien : les abonnements vivent en mémoire et sont
//! reconstruits à la reconnexion des clients si l'instance redémarre.

use crate::gateway::RequireAuth;
use crate::AppState;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Extension, State};
use axum::response::Response;
use corten_core::realtime::ClientMessage;
use corten_core::realtime::ServerMessage;
use corten_core::ApiError;
use futures::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc, RwLock};

/// Message diffusé par le listener PostgreSQL.
#[derive(Debug, Clone)]
pub struct DocChange {
    pub project_id: uuid::Uuid,
    pub collection: String,
    pub op: String,
    pub doc: serde_json::Value,
    /// Présent sur les canaux privés (`conv:{id}`) : seuls ces utilisateurs
    /// (ou une api_key serveur-à-serveur) reçoivent l'événement.
    pub participants: Option<Vec<uuid::Uuid>>,
}

/// Changement de présence (cahier §2.4 : en ligne / absent).
/// État VIVANT en mémoire — diffusé inter-instances via Redis pub/sub
/// quand un Redis est configuré (mode multi-instances).
#[derive(Debug, Clone)]
pub struct PresenceChange {
    pub project_id: uuid::Uuid,
    pub user_id: uuid::Uuid,
    pub online: bool,
}

/// Événement sérialisé sur le canal Redis `corten:realtime`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RealtimeEvent {
    #[serde(rename_all = "snake_case")]
    DocChange {
        project_id: uuid::Uuid,
        collection: String,
        op: String,
        doc: serde_json::Value,
        participants: Option<Vec<uuid::Uuid>>,
    },
    #[serde(rename_all = "snake_case")]
    Presence {
        project_id: uuid::Uuid,
        user_id: uuid::Uuid,
        online: bool,
    },
}

/// Canal Redis unique : un seul topic, le `kind` fait le filtrage.
pub const REDIS_CHANNEL: &str = "corten:realtime";

#[derive(Clone)]
pub struct Hub {
    /// Diffusion de tous les changements ; chaque WebSocket filtre selon
    /// le projet (isolation tenant) et ses abonnements.
    changes: broadcast::Sender<DocChange>,
    /// Diffusion des changements de présence du projet.
    presence: broadcast::Sender<PresenceChange>,
    /// Connexions simultanées par projet (suivi ws_peak + console).
    connections: Arc<RwLock<HashMap<uuid::Uuid, usize>>>,
    /// Présence par utilisateur : nombre de connexions ouvertes
    /// (multi-onglets : offline seulement à 0).
    presence_users: Arc<RwLock<HashMap<(uuid::Uuid, uuid::Uuid), usize>>>,
}

impl Hub {
    pub fn new() -> Self {
        let (changes, _) = broadcast::channel(4096);
        let (presence, _) = broadcast::channel(1024);
        Self {
            changes,
            presence,
            connections: Arc::new(RwLock::new(HashMap::new())),
            presence_users: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<DocChange> {
        self.changes.subscribe()
    }

    pub fn subscribe_presence(&self) -> broadcast::Receiver<PresenceChange> {
        self.presence.subscribe()
    }

    pub fn publish(&self, change: DocChange) {
        let _ = self.changes.send(change); // Err = aucun abonné : normal
    }

    pub fn publish_presence(&self, change: PresenceChange) {
        let _ = self.presence.send(change);
    }

    pub async fn conn_open(&self, project_id: uuid::Uuid) {
        *self
            .connections
            .write()
            .await
            .entry(project_id)
            .or_default() += 1;
    }

    pub async fn conn_count(&self, project_id: uuid::Uuid) -> usize {
        self.connections
            .read()
            .await
            .get(&project_id)
            .copied()
            .unwrap_or(0)
    }

    /// L'utilisateur ouvre une connexion WS (true s'il vient de passer
    /// en ligne — première connexion, multi-onglets géré).
    pub async fn user_online(&self, project_id: uuid::Uuid, user_id: uuid::Uuid) -> bool {
        let mut map = self.presence_users.write().await;
        let count = map.entry((project_id, user_id)).or_default();
        *count += 1;
        *count == 1
    }

    /// L'utilisateur ferme une connexion WS (true s'il vient de passer
    /// hors ligne — dernière connexion fermée).
    pub async fn user_offline(&self, project_id: uuid::Uuid, user_id: uuid::Uuid) -> bool {
        let mut map = self.presence_users.write().await;
        let key = (project_id, user_id);
        match map.get_mut(&key) {
            Some(count) => {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    map.remove(&key);
                    true
                } else {
                    false
                }
            }
            None => false,
        }
    }

    /// Statut en ligne des utilisateurs demandés (dans le projet).
    pub async fn presence_of(
        &self,
        project_id: uuid::Uuid,
        user_ids: &[uuid::Uuid],
    ) -> HashMap<uuid::Uuid, bool> {
        let map = self.presence_users.read().await;
        user_ids
            .iter()
            .map(|u| (*u, map.contains_key(&(project_id, *u))))
            .collect()
    }

    pub async fn conn_close(&self, project_id: uuid::Uuid) {
        let mut map = self.connections.write().await;
        if let Some(count) = map.get_mut(&project_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&project_id);
            }
        }
    }
}

impl Default for Hub {
    fn default() -> Self {
        Self::new()
    }
}

pub fn hub() -> Hub {
    // Singleton (V1 mono-instance, ADR #2).
    use std::sync::OnceLock;
    static HUB: OnceLock<Hub> = OnceLock::new();
    HUB.get_or_init(Hub::new).clone()
}

/// Task dédiée : LISTEN doc_change → publish dans le hub.
/// Connexion Postgres SÉPARÉE du pool (un listener bloque sa connexion).
///
/// La tâche d'écoute POSSÈDE le client et la connexion : les garder en vie
/// est indispensable — la suppression du client ferme la connexion et coupe
/// l'écoute (bug qui a laissé le temps réel silencieux en production).
/// En cas de perte de la liaison, on se reconnecte (backoff 1 s).
pub async fn spawn_listener(state: &AppState) -> anyhow::Result<()> {
    let redis_url = state.config.redis_url.clone();
    // Shardé : un listener PAR base (global + chaque shard) — les
    // NOTIFY doc_change partent de la base qui porte les documents.
    let mut urls = vec![state.config.database_url.clone()];
    if let Ok(spec) = std::env::var("CORTEN_SHARDS") {
        urls.extend(
            spec.split(',')
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .map(String::from),
        );
    }
    for url in urls {
        let redis_url = redis_url.clone();
        tokio::spawn(async move {
            loop {
                if let Err(e) = listen_forever(&url, redis_url.as_deref()).await {
                    tracing::error!(error = %e, "postgres listener stopped — reconnecting in 1s");
                } else {
                    tracing::warn!("postgres listener connection closed — reconnecting in 1s");
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
        });
    }
    Ok(())
}

/// Ouvre une connexion, s'abonne à `doc_change` et publie chaque notification
/// dans le hub. Retourne quand la liaison est perdue.
///
/// Ordre impératif : la connexion doit être LUE en permanence pendant que le
/// client parle. Une tâche dédiée pilote donc la connexion et remonte les
/// notifications dans un canal ; le `LISTEN` est émis depuis le client une
/// fois ce lecteur en place (sinon sa réponse n'est jamais consommée).
/// Le client reste en vie jusqu'à la fin : sa suppression ferme la liaison.
async fn listen_forever(url: &str, redis_url: Option<&str>) -> anyhow::Result<()> {
    let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls).await?;

    // Mode multi-instances : si un Redis est configuré, les événements
    // doc_change passent par Redis pub/sub (toutes les instances les
    // reçoivent via leur abonné) au lieu d'un publish hub local direct.
    let mut redis_publish: Option<redis::aio::ConnectionManager> = match redis_url {
        Some(url) => {
            let client = redis::Client::open(url)?;
            let manager = redis::aio::ConnectionManager::new(client).await?;
            tracing::info!("redis bridge enabled — doc_change relayed via pub/sub");
            Some(manager)
        }
        None => None,
    };

    let (tx, mut rx) = mpsc::unbounded_channel::<tokio_postgres::Notification>();
    let reader = tokio::spawn(async move {
        // Pilotée via poll_message : c'est la façon d'intercepter les
        // notifications (l'impl `Future` les ignore).
        let mut connection = std::pin::pin!(connection);
        loop {
            let msg = std::future::poll_fn(|cx| connection.as_mut().poll_message(cx)).await;
            match msg {
                Some(Ok(tokio_postgres::AsyncMessage::Notification(n))) => {
                    if tx.send(n).is_err() {
                        break; // émetteur parti
                    }
                }
                Some(Ok(_)) => { /* Notice : ignoré */ }
                Some(Err(e)) => {
                    tracing::error!(error = %e, "postgres listener error");
                    break;
                }
                None => break,
            }
        }
    });

    client.batch_execute("LISTEN doc_change").await?;
    tracing::info!("LISTEN doc_change established");

    while let Some(n) = rx.recv().await {
        if n.channel() != "doc_change" {
            continue;
        }
        match serde_json::from_str::<serde_json::Value>(n.payload()) {
            Ok(payload) => {
                let (Some(project_id), Some(collection), Some(op)) = (
                    payload["project_id"].as_str().and_then(|s| s.parse().ok()),
                    payload["collection"].as_str(),
                    payload["op"].as_str(),
                ) else {
                    tracing::warn!("invalid doc_change payload");
                    continue;
                };
                let participants: Option<Vec<uuid::Uuid>> =
                    payload.get("participants").and_then(|v| {
                        v.as_array().map(|arr| {
                            arr.iter()
                                .filter_map(|item| item.as_str().and_then(|s| s.parse().ok()))
                                .collect()
                        })
                    });
                let change = DocChange {
                    project_id,
                    collection: collection.to_string(),
                    op: op.to_string(),
                    doc: payload["doc"].clone(),
                    participants,
                };
                match &mut redis_publish {
                    // Multi-instances : publier sur Redis — l'abonné du
                    // bridge le republie dans le hub de CHAQUE instance.
                    Some(conn) => {
                        let event = RealtimeEvent::DocChange {
                            project_id: change.project_id,
                            collection: change.collection.clone(),
                            op: change.op.clone(),
                            doc: change.doc.clone(),
                            participants: change.participants.clone(),
                        };
                        let payload = serde_json::to_string(&event).unwrap_or_default();
                        if let Err(e) = redis::cmd("PUBLISH")
                            .arg(REDIS_CHANNEL)
                            .arg(&payload)
                            .query_async::<i64>(conn)
                            .await
                        {
                            tracing::error!(error = %e, "redis publish doc_change failed");
                            *conn = conn.clone(); // refresh manager
                        }
                    }
                    // Mono-instance : diffusion locale directe (comportement V1).
                    None => hub().publish(change),
                }
            }
            Err(e) => tracing::warn!(error = %e, "invalid doc_change payload"),
        }
    }

    reader.abort();
    drop(client);
    Ok(())
}

/// GET /v1/realtime — upgrade en WebSocket.
pub async fn ws_handler(
    ws: WebSocketUpgrade,
    Extension(ctx): Extension<RequireAuth>,
    State(state): State<AppState>,
) -> Result<Response, ApiError> {
    let project_id = ctx.0.project_id;
    let user_id = ctx.0.user_id;
    let hub = hub();
    // Connexion PUBLISH dédiée (clone ConnectionManager) si Redis est
    // configuré — sinon diffusion hub locale (mono-instance).
    let redis_publish: Option<redis::aio::ConnectionManager> = match &state.config.redis_url {
        Some(url) => match redis::Client::open(url.as_str()) {
            Ok(client) => match redis::aio::ConnectionManager::new(client).await {
                Ok(manager) => Some(manager),
                Err(e) => {
                    tracing::error!(error = %e, "redis bridge connect failed");
                    None
                }
            },
            Err(e) => {
                tracing::error!(error = %e, "redis bridge url invalid");
                None
            }
        },
        None => None,
    };

    Ok(ws.on_upgrade(move |socket| async move {
        hub.conn_open(project_id).await;

        // Présence : passage en ligne diffusé au projet (première connexion).
        let went_online = match user_id {
            Some(u) => hub.user_online(project_id, u).await,
            None => false,
        };
        if went_online {
            if let Some(u) = user_id {
                let change = PresenceChange {
                    project_id,
                    user_id: u,
                    online: true,
                };
                match &redis_publish {
                    // Multi-instances : relayer via Redis (toutes les
                    // instances diffusent la présence à leurs clients).
                    Some(conn) => {
                        let payload = serde_json::to_string(&RealtimeEvent::Presence {
                            project_id: change.project_id,
                            user_id: change.user_id,
                            online: change.online,
                        })
                        .unwrap_or_default();
                        if let Err(e) = redis::cmd("PUBLISH")
                            .arg(REDIS_CHANNEL)
                            .arg(&payload)
                            .query_async::<i64>(&mut conn.clone())
                            .await
                        {
                            tracing::error!(error = %e, "redis publish presence failed");
                        }
                    }
                    None => hub.publish_presence(change),
                }
            }
        }

        handle_socket(socket, project_id, user_id, hub.clone()).await;

        if let Some(u) = user_id {
            if hub.user_offline(project_id, u).await {
                let change = PresenceChange {
                    project_id,
                    user_id: u,
                    online: false,
                };
                match &redis_publish {
                    Some(conn) => {
                        let payload = serde_json::to_string(&RealtimeEvent::Presence {
                            project_id: change.project_id,
                            user_id: change.user_id,
                            online: change.online,
                        })
                        .unwrap_or_default();
                        let mut c = conn.clone();
                        if let Err(e) = redis::cmd("PUBLISH")
                            .arg(REDIS_CHANNEL)
                            .arg(&payload)
                            .query_async::<i64>(&mut c)
                            .await
                        {
                            tracing::error!(error = %e, "redis publish presence failed");
                        }
                    }
                    None => hub.publish_presence(change),
                }
            }
        }
        hub.conn_close(project_id).await;
    }))
}

/// Ouvre une connexion pub/sub Redis pour la diffusion inter-instances.
async fn open_redis_pubsub(url: &str) -> anyhow::Result<redis::aio::PubSub> {
    let client = redis::Client::open(url)?;
    let mut pubsub = client.get_async_pubsub().await?;
    pubsub.subscribe(REDIS_CHANNEL).await?;
    Ok(pubsub)
}

/// Publie un événement temps réel sur le canal Redis.
pub async fn publish_redis_event(url: &str, event: &RealtimeEvent) -> anyhow::Result<()> {
    let client = redis::Client::open(url)?;
    let mut conn = client.get_connection_manager().await?;
    let payload = serde_json::to_string(event)?;
    let _: () = redis::cmd("PUBLISH")
        .arg(REDIS_CHANNEL)
        .arg(&payload)
        .query_async(&mut conn)
        .await?;
    Ok(())
}

/// Task dédiée : abonné Redis → publish dans le hub LOCAL.
/// Chaque instance reçoit tous les événements (les siens ET ceux des
/// autres instances) et diffuse uniquement à ses clients WS locaux.
pub async fn spawn_redis_subscriber(state: &AppState) -> anyhow::Result<()> {
    let Some(url) = state.config.redis_url.clone() else {
        return Ok(()); // mono-instance : pas de bridge Redis
    };
    tokio::spawn(async move {
        // Dédoublonnage : chaque instance ayant un listener PG publie la même
        // notification sur Redis — on ne traite qu'une copie (hash du payload,
        // fenêtre glissante bornée).
        let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
        loop {
            match open_redis_pubsub(&url).await {
                Ok(mut pubsub) => {
                    tracing::info!("redis bridge subscribed — multi-instance realtime enabled");
                    let mut stream = pubsub.on_message();
                    while let Some(msg) = stream.next().await {
                        let payload: String = match msg.get_payload() {
                            Ok(p) => p,
                            Err(e) => {
                                tracing::warn!(error = %e, "redis bridge payload error");
                                continue;
                            }
                        };
                        // Dédoublonnage : N instances = N copies identiques.
                        let hash = {
                            use std::hash::Hasher;
                            let mut h = std::collections::hash_map::DefaultHasher::new();
                            std::hash::Hash::hash(&payload, &mut h);
                            h.finish()
                        };
                        if !seen.insert(hash) {
                            continue;
                        }
                        if seen.len() > 8192 {
                            seen.clear(); // fenêtre glissante brute, suffisante
                        }
                        match serde_json::from_str::<RealtimeEvent>(&payload) {
                            Ok(RealtimeEvent::DocChange {
                                project_id,
                                collection,
                                op,
                                doc,
                                participants,
                            }) => hub().publish(DocChange {
                                project_id,
                                collection,
                                op,
                                doc,
                                participants,
                            }),
                            Ok(RealtimeEvent::Presence {
                                project_id,
                                user_id,
                                online,
                            }) => hub().publish_presence(PresenceChange {
                                project_id,
                                user_id,
                                online,
                            }),
                            Err(e) => {
                                tracing::warn!(error = %e, "redis bridge invalid event")
                            }
                        }
                    }
                    tracing::warn!("redis bridge stream closed — reconnecting in 1s");
                }
                Err(e) => {
                    tracing::error!(error = %e, "redis bridge connection failed");
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    });
    Ok(())
}

async fn handle_socket(
    socket: WebSocket,
    project_id: uuid::Uuid,
    user_id: Option<uuid::Uuid>,
    hub: Hub,
) {
    // Abonnements partagés entre la boucle de réception et la tâche d'émission.
    let subscriptions: Arc<RwLock<HashSet<String>>> = Arc::new(RwLock::new(HashSet::new()));

    // Canal des messages à envoyer (acks + événements filtrés).
    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();

    let (mut sender, mut receiver) = socket.split();
    let mut changes = hub.subscribe();
    let mut presence_changes = hub.subscribe_presence();

    // Tâche d'émission unique : acks (mpsc) + événements (broadcast) + présence.
    let subs = subscriptions.clone();
    let send_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                ack = rx.recv() => {
                    let Some(ack) = ack else { break };
                    if sender.send(ack).await.is_err() {
                        break;
                    }
                }
                change = changes.recv() => {
                    let Ok(change) = change else { break };
                    // Règle d'or multi-tenant : ne JAMAIS diffuser hors du projet.
                    if change.project_id != project_id {
                        continue;
                    }
                    // Canaux privés (ex. conv:{id}) : seuls les participants
                    // (ou une api_key serveur-à-serveur) reçoivent l'événement.
                    if let Some(ref participants) = change.participants {
                        if let Some(uid) = user_id {
                            if !participants.contains(&uid) {
                                continue;
                            }
                        }
                    }
                    if !subs.read().await.contains(&change.collection) {
                        continue;
                    }
                    let event = ServerMessage::Event {
                        collection: change.collection,
                        op: change.op,
                        doc: change.doc,
                    };
                    if sender
                        .send(Message::Text(
                            serde_json::to_string(&event).unwrap_or_default().into(),
                        ))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                pc = presence_changes.recv() => {
                    let Ok(pc) = pc else { break };
                    // Présence : diffusée à tout le projet, sans abonnement.
                    if pc.project_id != project_id {
                        continue;
                    }
                    let msg = ServerMessage::Presence {
                        user_id: pc.user_id,
                        online: pc.online,
                    };
                    if sender
                        .send(Message::Text(
                            serde_json::to_string(&msg).unwrap_or_default().into(),
                        ))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    // Boucle de réception : Subscribe / Unsubscribe.
    while let Some(Ok(msg)) = receiver.next().await {
        match msg {
            Message::Text(text) => match serde_json::from_str::<ClientMessage>(&text) {
                Ok(ClientMessage::Subscribe { collection }) => {
                    subscriptions.write().await.insert(collection.clone());
                    let ack = serde_json::to_string(&ServerMessage::Subscribed { collection })
                        .unwrap_or_default();
                    let _ = tx.send(Message::Text(ack.into()));
                }
                Ok(ClientMessage::Unsubscribe { collection }) => {
                    subscriptions.write().await.remove(&collection);
                    let ack = serde_json::to_string(&ServerMessage::Unsubscribed { collection })
                        .unwrap_or_default();
                    let _ = tx.send(Message::Text(ack.into()));
                }
                Err(_) => { /* message invalide : ignoré */ }
            },
            Message::Close(_) => break,
            _ => {}
        }
    }

    send_task.abort();
}
