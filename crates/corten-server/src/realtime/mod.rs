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
/// État VIVANT en mémoire (V1 mono-instance) — Redis pub/sub en V2 sans
/// changer l'API interne.
#[derive(Debug, Clone)]
pub struct PresenceChange {
    pub project_id: uuid::Uuid,
    pub user_id: uuid::Uuid,
    pub online: bool,
}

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
    let url = state.config.database_url.clone();
    tokio::spawn(async move {
        loop {
            if let Err(e) = listen_forever(&url).await {
                tracing::error!(error = %e, "postgres listener stopped — reconnecting in 1s");
            } else {
                tracing::warn!("postgres listener connection closed — reconnecting in 1s");
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    });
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
async fn listen_forever(url: &str) -> anyhow::Result<()> {
    let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls).await?;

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
                hub().publish(DocChange {
                    project_id,
                    collection: collection.to_string(),
                    op: op.to_string(),
                    doc: payload["doc"].clone(),
                    participants,
                });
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
    State(_state): State<AppState>,
) -> Result<Response, ApiError> {
    let project_id = ctx.0.project_id;
    let user_id = ctx.0.user_id;
    let hub = hub();

    Ok(ws.on_upgrade(move |socket| async move {
        hub.conn_open(project_id).await;

        // Présence : passage en ligne diffusé au projet (première connexion).
        let went_online = match user_id {
            Some(u) => hub.user_online(project_id, u).await,
            None => false,
        };
        if went_online {
            if let Some(u) = user_id {
                hub.publish_presence(PresenceChange {
                    project_id,
                    user_id: u,
                    online: true,
                });
            }
        }

        handle_socket(socket, project_id, user_id, hub.clone()).await;

        if let Some(u) = user_id {
            if hub.user_offline(project_id, u).await {
                hub.publish_presence(PresenceChange {
                    project_id,
                    user_id: u,
                    online: false,
                });
            }
        }
        hub.conn_close(project_id).await;
    }))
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
