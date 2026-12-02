# Corten Backend

Backend-as-a-Service temps réel en Rust — implémentation du cahier des
charges (§2) et de l'architecture technique (ADR #1-6).

## Stack

| Composant | Choix | Réf. |
|---|---|---|
| Serveur HTTP | **Axum** + tower middlewares | arch. §1 |
| Documents | **PostgreSQL JSONB** (90 % de Firestore sans réinventer un moteur) | ADR #1 |
| Temps réel | **WebSocket + tokio broadcast**, alimenté par `LISTEN/NOTIFY` | ADR #5, #6 |
| Auth | **Argon2id + JWT** (access 15 min / refresh 30 j) | cahier §2.2 |
| Chiffrement | **HKDF par projet + AES-256-GCM** | ADR #4 |
| Quotas | **Redis** (compteurs par période, reset daily/monthly) | cahier §2.2 |
| Storage | **MinIO** (octets chiffrés côté application) | arch. §1 |

## Organisation

```
corten-backend/
├── Cargo.toml                # workspace
├── crates/
│   ├── corten-server/       # binaire : gateway + AUTH + DATA + REALTIME + PUSH + STORAGE
│   │   └── src/
│   │       ├── main.rs      # config, AppState, migrations, boot
│   │       ├── gateway/     # auth JWT/api_key, quotas Redis, CORS
│   │       ├── auth/        # signup/login/refresh (Argon2, JWT)
│   │       ├── data/        # CRUD JSONB + pg_notify('doc_change')
│   │       ├── realtime/    # hub WebSocket (broadcast), LISTEN listener
│   │       ├── push/        # multi-plateforme (workers V2)
│   │       ├── storage/     # upload chiffré, quotas hard (402)
│   │       └── crypto.rs    # HKDF, AES-256-GCM, HMAC URLs signées
│   └── corten-core/         # types partagés (contrats futurs SDK/worker)
├── migrations/              # schéma complet du MCD (UUID v7, plans seedés)
└── docker-compose.yml       # corten-server + Postgres + Redis + MinIO + Caddy
```

## API (v1)

| Méthode | Route | Auth | Description |
|---|---|---|---|
| POST | `/v1/auth/signup` | api_key | Inscription utilisateur final |
| POST | `/v1/auth/login` | api_key | Connexion → JWT + refresh |
| POST | `/v1/auth/refresh` | api_key | Rotation du refresh token |
| POST | `/v1/auth/oauth/google` | api_key | Connexion Google (ID token) |
| POST | `/v1/auth/oauth/apple` | api_key | Sign in with Apple (ID token) |
| POST | `/v1/auth/logout` | refresh token | Révoque le refresh token courant (idempotent) |
| POST | `/v1/auth/logout-all` | JWT | Révoque toutes les sessions de l'utilisateur |
| GET | `/v1/auth/sessions` | JWT | Liste des sessions actives (appareils) |
| DELETE | `/v1/auth/sessions/:id` | JWT | Révocation ciblée d'une session |
| POST | `/v1/auth/password` | JWT | Changement de mot de passe (vérifie l'ancien, révoque toutes les sessions) |
| POST | `/v1/auth/forgot` | api_key | Demande un e-mail de réinitialisation (toujours 204 — anti-énumération) |
| POST | `/v1/auth/reset` | token e-mail | Réinitialise le mot de passe (token à usage unique, 30 min, révoque les sessions) |
| POST | `/v1/docs` | JWT/api_key | Créer un document |
| GET | `/v1/docs?collection=…` | JWT/api_key | Lister : filtres `f.champ=v`, `f.champ.in=a,b`, `f.champ.lt/gt/lte/gte=<n>`, `f.champ.contains=t`, tri `sort=champ[:asc\|desc]` |
| GET/PUT/DELETE | `/v1/docs/:id` | JWT/api_key | Lire / remplacer / supprimer |
| POST | `/v1/push` | JWT/api_key | Notification multi-plateforme (file + workers) |
| POST | `/v1/devices` | JWT | Enregistrer un appareil push (token chiffré) |
| DELETE | `/v1/devices/{id}` | JWT | Désenregistrer un appareil |
| POST | `/v1/storage/upload` | JWT/api_key | Fichier chiffré (AES-256-GCM) → MinIO + URL signée |
| GET | `/v1/storage/files/{id}?token=…` | URL signée ou JWT | Lecture (déchliffrée côté serveur) |
| DELETE | `/v1/storage/files/{id}` | JWT/api_key | Suppression S3 + base |
| GET (WS) | `/v1/realtime` | JWT/api_key | Subscribe/Unsubscribe + events |

### Quotas (édition cloud)

Chaque requête traverse le middleware quotas : compteur Redis
`q:{project}:{période}` — jour courant pour Free (reset **minuit UTC**),
mois courant pour Pro (reset le **1er**). Dépassement :
- requêtes API → `429 Too Many Requests` + en-tête `Retry-After`
- stockage / push → `402 Payment Required` (écritures refusées,
  **lectures jamais bloquées**)

Les limites vivent en **base** (table `plans`), pas dans le code :
ajuster une offre ne nécessite pas de redéploiement.

### Édition self-hosted

Même binaire, feature compilée :

```bash
cargo build --release --features self-hosted
```

Le middleware quotas devient un no-op, le worker de consolidation est
désactivé, Redis devient optionnel. Aucune fourche du code (arch. §3.5).

## Démarrage

### Développement local

```bash
# Infra (ports externes personnalisables via .env)
docker compose up -d postgres redis minio
# + PgAdmin (opt-in) : http://localhost:5050
docker compose --profile tools up -d pgadmin

# Migrations
DATABASE_URL=postgres://corten:corten@localhost:5433/corten sqlx migrate run

# Serveur
CORTEN_DATABASE_URL=postgres://corten:corten@localhost:5433/corten \
CORTEN_REDIS_URL=redis://localhost:6380 \
CORTEN_JWT_SECRET=dev-secret \
CORTEN_ENCRYPTION_MASTER_KEY=dev-master \
cargo run
```

### Production (compose complet)

```bash
cp .env.example .env   # renseigner les secrets + les ports externes
docker compose up -d   # ajouter --profile tools pour PgAdmin
docker compose --profile tools up -d    # tout, avec PgAdmin
docker compose --profile tools down    # tout arrêter
```

### Ports externes (défauts, tous configurables dans .env)

| Service | Port externe | Notes |
|---|---|---|
| corten-server | `8080` | API + WebSocket |
| PostgreSQL | `5433` | évite le conflit avec un Postgres local |
| PgAdmin | `5050` | profil `tools`, connexion pré-configurée |
| Redis | `6380` | évite un Redis local |
| MinIO API S3 | `9002` | |
| Console MinIO | `9003` | |
| Caddy HTTP/HTTPS | `80` / `443` | TLS 1.3, wss→ws |

## Configuration

Variables `CORTEN_*` (fichier `corten.toml` ou environnement — clés plates) :

| Variable | Défaut | Description |
|---|---|---|
| `CORTEN_BIND` | `0.0.0.0:8080` | Adresse d'écoute |
| `CORTEN_DATABASE_URL` | `postgres://corten:corten@localhost:5432/corten` | Postgres |
| `CORTEN_REDIS_URL` | — | Redis (requis en cloud pour les quotas) |
| `CORTEN_JWT_SECRET` | dev | Secret de signature des access tokens |
| `CORTEN_ENCRYPTION_MASTER_KEY` | dev | Clé maîtresse HKDF (dérivation par projet) |
| `CORTEN_ACCESS_TOKEN_TTL_SECS` | `900` | Durée de l'access token |
| `CORTEN_REFRESH_TOKEN_TTL_DAYS` | `30` | Durée du refresh token |
| `CORTEN_OAUTH_GOOGLE_CLIENTS` | — | Client IDs Google autorisés (séparés par `,`) — [guide](#oauth--obtenir-les-credentials) |
| `CORTEN_OAUTH_APPLE_CLIENTS` | — | Client IDs Apple (Services ID) autorisés (`,`) — [guide](#oauth--obtenir-les-credentials) |
| `CORTEN_OAUTH_GITHUB_CLIENT_ID` | — | OAuth App GitHub (client ID) — [guide](#oauth--obtenir-les-credentials) |
| `CORTEN_OAUTH_GITHUB_CLIENT_SECRET` | — | Secret de l'OAuth App GitHub (jamais exposé au client) |
| `CORTEN_VAPID_SUBJECT` | `mailto:admin@corten.dev` | Contact émetteur VAPID (`mailto:` ou `https:`, RFC 8292) |
| `CORTEN_RESEND_API_KEY` | — | Clé API Resend — absente → e-mails en mode LOG (dev sans envoi) |
| `CORTEN_MAIL_FROM` | `Corten <no-reply@corten.dev>` | Expéditeur des e-mails |
| `CORTEN_APP_RESET_URL` | `https://app.corten.dev/reset` | Page de reset de l'app cliente (token appendé) |

## OAuth — obtenir les credentials

Les trois fournisseurs sont optionnels : sans variables, les endpoints
`/v1/auth/oauth/*` répondent une erreur propre, le reste de l'API fonctionne.

### Google (`CORTEN_OAUTH_GOOGLE_CLIENTS`)

Flux **ID token** (Google Identity Services — vérification JWT côté Corten) :

1. [Google Cloud Console](https://console.cloud.google.com/apis/credentials) → *Create credentials* → *OAuth client ID* → **Web application**.
2. *Authorized JavaScript origins* : l'origine de ton frontend (ex. `http://localhost:4321`).
3. Copier le **Client ID** (finissant par `.apps.googleusercontent.com`).
4. `.env` : `CORTEN_OAUTH_GOOGLE_CLIENTS=<client-id-1>,<client-id-2>`
5. Côté frontend : bouton Google Sign-In → récupérer l'`id_token` (credential JWT) → `POST /v1/auth/oauth/google` avec `{"id_token": "..."}`.

### Apple (`CORTEN_OAUTH_APPLE_CLIENTS`)

Flux **ID token** (Sign in with Apple) :

1. [Apple Developer](https://developer.apple.com/account/resources/identifiers/list) → *Identifiers* → **Services ID** (*Continue* → configure *Sign in with Apple*).
2. *Return URLs* : l'URL de callback de ton frontend.
3. Copier le **Services ID** (ex. `com.example.app.signin`).
4. `.env` : `CORTEN_OAUTH_APPLE_CLIENTS=<services-id>`
5. Côté frontend : bouton Apple → récupérer le `identityToken` de `ASAuthorization` → `POST /v1/auth/oauth/apple` avec `{"id_token": "..."}`.

### GitHub (`CORTEN_OAUTH_GITHUB_CLIENT_ID` + `CORTEN_OAUTH_GITHUB_CLIENT_SECRET`)

Flux **Authorization Code** (GitHub n'émet pas d'ID token) :

1. [GitHub OAuth Apps](https://github.com/settings/developers) → *New OAuth App*.
2. *Authorization callback URL* : l'URL de callback de ton frontend (ex. `http://localhost:4321/auth/github`).
3. Copier le **Client ID**, puis *Generate a new client secret*.
4. `.env` :
   ```bash
   CORTEN_OAUTH_GITHUB_CLIENT_ID=Ov23li...
   CORTEN_OAUTH_GITHUB_CLIENT_SECRET=...
   ```
5. Côté frontend : rediriger vers
   `https://github.com/login/oauth/authorize?client_id=<ID>&scope=read:user user:email`,
   récupérer le `?code=` dans le callback → `POST /v1/auth/oauth/github` avec `{"code": "..."}`.

**Sécurité** : le `client_secret` ne quitte jamais le serveur Corten —
c'est lui qui fait l'échange `code → access_token` avec GitHub.

## Accès aux conteneurs (dev)

Ports, identifiants et commandes de chaque service : [`ACCESS.md`](ACCESS.md).

## Exemple

[`examples/todo-app/`](examples/todo-app/) — une todo-list temps réel
sans framework : inscription, login JWT, CRUD de documents et
synchronisation WebSocket entre onglets. Le point d'entrée idéal pour
comprendre l'API en 10 minutes.

## Notes d'implémentation V1

- **Isolation multi-tenant** : `project_id` sur chaque requête SQL
  (jamais d'index sans `project_id` en tête — règle d'or du MCD), et le hub
  temps réel filtre les diffusions par projet.
- **Frontière d'édition** : le binaire Community (self-hosted) couvre
  AUTH + DATA + MESSAGING + REALTIME + STORAGE. **PUSH** et
  **chiffrement par collection** sont réservés au **cloud/Enterprise** :
  le module `push` n'y est pas compilé (routes absentes → 404, gardé
  par `tests/edition_frontier.rs` et le job CI Community).
- **api_key** : stockée en hash SHA-256, jamais en clair.
- **Listener LISTEN/NOTIFY** : connexion Postgres dédiée hors pool sqlx,
  pilotée par `poll_message` (l'impl `Future` ignore les notifications).
- **PUSH / écriture S3** : les interfaces sont en place ; les workers
  sortants (APNs token .p8, FCM v1, Web Push VAPID) et l'écriture MinIO se
  branchent avec les credentials développeur (phase d'intégration).
- **V2 prévu** : Redis pub/sub pour le hub multi-instances, extraction des
  workers PUSH, sharding par projet (arch. §5).

