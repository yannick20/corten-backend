// Todo App — exemple d'utilisation de l'API Corten.
//
// Démontre, sans framework :
//   1. Inscription / login utilisateur final (/v1/auth/*) avec JWT
//   2. CRUD de documents (/v1/docs) — collection "todos"
//   3. Temps réel (/v1/realtime WebSocket) : subscribe + événements live
//   4. Rafraîchissement du token sur 401 (refresh rotation)
//
// Configuration : l'api_key du projet et l'URL du serveur sont demandées
// au premier lancement, stockées en localStorage.

"use strict";

// ---------------------------------------------------------------------------
// État global
// ---------------------------------------------------------------------------

const state = {
  apiKey: null,      // api_key du PROJET (serveur → serveur)
  apiUrl: "http://localhost:8080",
  accessToken: null,  // JWT de l'UTILISATEUR final (15 min)
  refreshToken: null, // 30 jours
  ws: null,
  todos: new Map(),   // id → {id, text, done}
};

const COLLECTION = "todos";

// ---------------------------------------------------------------------------
// Utilitaires
// ---------------------------------------------------------------------------

const $ = (id) => document.getElementById(id);

function authHeaders() {
  return { "Authorization": "Bearer " + state.accessToken };
}

function apiHeaders(json = true) {
  const h = { ...authHeaders() };
  if (json) h["Content-Type"] = "application/json";
  return h;
}

/// Appel API avec rafraîchissement automatique du token sur 401.
async function api(method, path, body, isRetry = false) {
  const res = await fetch(state.apiUrl + path, {
    method,
    headers: apiHeaders(!!body),
    body: body ? JSON.stringify(body) : undefined,
  });

  if (res.status === 401 && !isRetry && state.refreshToken) {
    const ok = await refreshTokens();
    if (ok) return api(method, path, body, true);
  }

  if (!res.ok) {
    let detail = "";
    try { detail = (await res.json()).message || ""; } catch (_) {}
    throw new Error(`${res.status} ${res.statusText} ${detail}`);
  }
  if (res.status === 204) return null;
  return res.json();
}

// ---------------------------------------------------------------------------
// Étape 0 : configuration (api_key + URL)
// ---------------------------------------------------------------------------

function saveConfig() {
  const key = $("in-api").value.trim();
  const url = $("in-api-url").value.trim() || "http://localhost:8080";
  if (!key.startsWith("corten_")) {
    alert("L'api_key doit commencer par corten_");
    return;
  }
  localStorage.setItem("corten_api_key", key);
  localStorage.setItem("corten_api_url", url.replace(/\/$/, ""));
  // Mettre à jour l'état en mémoire : sans cela, la page envoie
  // `Bearer null` jusqu'au prochain rechargement.
  state.apiKey = key;
  state.apiUrl = url.replace(/\/$/, "");
  showAuthPanel();
}

// ---------------------------------------------------------------------------
// Étape 1 : compte utilisateur final (module AUTH)
// ---------------------------------------------------------------------------

async function signup() {
  try {
    // L'api_key identifie le PROJET ; l'utilisateur est créé DANS ce projet.
    const res = await fetch(state.apiUrl + "/v1/auth/signup", {
      method: "POST",
      headers: { "Authorization": "Bearer " + state.apiKey, "Content-Type": "application/json" },
      body: JSON.stringify({
        email: $("in-email").value,
        password: $("in-password").value,
        // Métadonnées de session (liste des appareils)
        device_name: "Todo app · navigateur",
        platform: "web",
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || res.statusText);
    storeTokens(data.data);
    showTodosPanel();
  } catch (e) { $("auth-error").textContent = e.message; }
}

async function login() {
  try {
    const res = await fetch(state.apiUrl + "/v1/auth/login", {
      method: "POST",
      headers: { "Authorization": "Bearer " + state.apiKey, "Content-Type": "application/json" },
      body: JSON.stringify({
        email: $("in-email").value,
        password: $("in-password").value,
        device_name: "Todo app · navigateur",
        platform: "web",
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || res.statusText);
    storeTokens(data.data);
    showTodosPanel();
  } catch (e) { $("auth-error").textContent = e.message; }
}

function storeTokens(tokenPair) {
  state.accessToken = tokenPair.access_token;
  state.refreshToken = tokenPair.refresh_token;
  localStorage.setItem("corten_refresh", tokenPair.refresh_token);
}

async function refreshTokens() {
  try {
    const res = await fetch(state.apiUrl + "/v1/auth/refresh", {
      method: "POST",
      headers: { "Authorization": "Bearer " + state.apiKey, "Content-Type": "application/json" },
      body: JSON.stringify({ refresh_token: state.refreshToken, platform: "web" }),
    });
    const data = await res.json();
    if (!res.ok) { logout(); return false; }
    storeTokens(data.data);
    return true;
  } catch { return false; }
}

function logout() {
  // Révoque le refresh token côté serveur (idempotent).
  fetch(state.apiUrl + "/v1/auth/logout", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh_token: state.refreshToken }),
  }).catch(() => {});
  localStorage.removeItem("corten_refresh");
  location.reload();
}

// ---------------------------------------------------------------------------
// Étape 2 : documents (module DATA) — collection "todos"
// ---------------------------------------------------------------------------

async function loadTodos() {
  const res = await api("GET", `/v1/docs?collection=${COLLECTION}&limit=100`);
  state.todos.clear();
  for (const doc of res.data) {
    state.todos.set(doc.id, { id: doc.id, text: doc.data.text, done: doc.data.done });
  }
  render();
}

async function addTodo(event) {
  event.preventDefault();
  const text = $("in-todo").value.trim();
  if (!text) return false;
  $("in-todo").value = "";
  // Le temps réel fait vivre l'UI : pas besoin de réponse ici, l'événement
  // "created" arrive par le WebSocket.
  await api("POST", "/v1/docs", { collection: COLLECTION, data: { text, done: false } });
  return false;
}

async function toggleTodo(id) {
  const todo = state.todos.get(id);
  if (!todo) return;
  const doc = await api("GET", `/v1/docs/${id}`);
  await api("PUT", `/v1/docs/${id}`, { data: { ...doc.data.data, done: !todo.done } });
}

async function deleteTodo(id) {
  await api("DELETE", `/v1/docs/${id}`);
}

// ---------------------------------------------------------------------------
// Étape 3 : temps réel (module REALTIME — WebSocket)
// ---------------------------------------------------------------------------

function connectRealtime() {
  // Le JWT passe par le sous-protocole WebSocket (header interdit en WS
  // navigateur) : corten-server l'accepte via le query param standard de
  // la V1 — ici on le transmet dans l'URL du handshake.
  const url = state.apiUrl.replace(/^http/, "ws")
    + `/v1/realtime?token=${encodeURIComponent(state.accessToken)}`;

  state.ws = new WebSocket(url);

  state.ws.onopen = () => {
    state.ws.send(JSON.stringify({ type: "subscribe", collection: COLLECTION }));
    setWsStatus(true);
  };

  state.ws.onmessage = (ev) => {
    const msg = JSON.parse(ev.data);
    if (msg.type === "subscribed") return;
    if (msg.type === "event") {
      const { op, doc } = msg;
      if (op === "created") state.todos.set(doc.id, { id: doc.id, ...doc.data });
      if (op === "updated") state.todos.set(doc.id, { id: doc.id, ...doc.data });
      if (op === "deleted") state.todos.delete(doc.id);
      render();
    }
  };

  state.ws.onclose = () => {
    setWsStatus(false);
    // Reconnexion avec backoff — le token est rafraîchi avant de retenter.
    setTimeout(async () => {
      if (await refreshTokens()) connectRealtime();
    }, 2000);
  };
}

function setWsStatus(live) {
  $("ws-status").classList.toggle("live", live);
  $("ws-label").textContent = live
    ? `temps réel : connecté (${COLLECTION})`
    : "temps réel : déconnecté — reconnexion…";
}

// ---------------------------------------------------------------------------
// Rendu
// ---------------------------------------------------------------------------

function render() {
  const ul = $("todos");
  ul.innerHTML = "";
  [...state.todos.values()]
    .sort((a, b) => (a.done - b.done))
    .forEach((t) => {
      const li = document.createElement("li");
      if (t.done) li.classList.add("done");
      li.innerHTML = `
        <input type="checkbox" class="check" ${t.done ? "checked" : ""} />
        <span class="text"></span>
        <button class="del" title="Supprimer">✕</button>`;
      li.querySelector(".text").textContent = t.text;
      li.querySelector(".check").onchange = () => toggleTodo(t.id);
      li.querySelector(".del").onclick = () => deleteTodo(t.id);
      ul.appendChild(li);
    });
}

// ---------------------------------------------------------------------------
// Navigation entre panels
// ---------------------------------------------------------------------------

function showConfigPanel() {
  $("panel-config").hidden = false;
  $("panel-auth").hidden = true;
  $("panel-todos").hidden = true;
}

function showAuthPanel() {
  $("panel-config").hidden = true;
  $("panel-auth").hidden = false;
  $("panel-todos").hidden = true;
}

async function showTodosPanel() {
  $("panel-config").hidden = true;
  $("panel-auth").hidden = true;
  $("panel-todos").hidden = false;
  await loadTodos();
  connectRealtime();
}

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------

(async function boot() {
  state.apiKey = localStorage.getItem("corten_api_key");
  state.apiUrl = (localStorage.getItem("corten_api_url") || state.apiUrl).replace(/\/$/, "");

  const params = new URLSearchParams(location.search);
  if (params.get("api_key")) localStorage.setItem("corten_api_key", params.get("api_key"));
  if (params.get("api")) localStorage.setItem("corten_api_url", params.get("api").replace(/\/$/, ""));
  state.apiKey = localStorage.getItem("corten_api_key") || state.apiKey;
  state.apiUrl = (localStorage.getItem("corten_api_url") || state.apiUrl).replace(/\/$/, "");

  if (!state.apiKey) { showConfigPanel(); return; }

  // Session existante ? On reprend le refresh token.
  const refresh = localStorage.getItem("corten_refresh");
  if (refresh) {
    state.refreshToken = refresh;
    if (await refreshTokens()) { showTodosPanel(); return; }
  }
  showAuthPanel();
})();
