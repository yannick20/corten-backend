# Todo App — exemple complet Corten

Une todo-list temps réel construite sur Corten : inscription utilisateur,
CRUD de documents, et **synchronisation live** entre tous les navigateurs
connectés (ouvrez deux onglets, cochez une case dans l'un, elle se coche
dans l'autre).

Pas de build tooling, pas de framework : un fichier HTML + un peu de JS
qui parlent directement à l'API REST et au WebSocket de Corten.

## Démarrer Corten

```bash
# 1. Infra + serveur (depuis la racine du repo)
docker compose --profile tools up -d postgres redis
DATABASE_URL=postgres://corten:corten@localhost:5433/corten sqlx migrate run

CORTEN_DATABASE__URL=postgres://corten:corten@localhost:5433/corten \
CORTEN_REDIS__URL=redis://localhost:6380 \
CORTEN_JWT__SECRET=dev-secret \
CORTEN_ENCRYPTION__MASTER__KEY=dev-master \
cargo run
# → corten-server écoute sur http://localhost:8080
```

## 2. Créer un projet et récupérer son api_key

Le plus simple : `psql` pour insérer le développeur, puis l'API console
(le signup console développeur arrive avec `dev/console/auth`).

```bash
# Développeur console (statut actif, e-mail vérifié — dev local)
psql postgres://corten:corten@localhost:5433/corten -c "
INSERT INTO developers (id, email, password_hash, name, status, verify_compte)
VALUES (gen_random_uuid(), 'dev@corten.dev', 'dev-local-no-login', 'Local Dev', 'active', true);"

# Puis via l'API console — remplace <DEV_JWT> : en attendant les endpoints
# console signup/login, générez le JWT avec le middleware console_auth.
# Raccourci dev : créez le projet directement en SQL et fabriquez la clé.
API_KEY="corten_$(openssl rand -base64 32 | tr -d '/+=' )"
API_KEY_HASH=$(printf '%s' "$API_KEY" | shasum -a 256 | cut -d' ' -f1)

psql postgres://corten:corten@localhost:5433/corten -c "
INSERT INTO projects (id, developer_id, name, api_key_hash)
SELECT gen_random_uuid(), id, 'todo-app', '$API_KEY_HASH' FROM developers LIMIT 1;
INSERT INTO subscriptions (id, project_id, plan_code, status, period_start, period_end)
SELECT gen_random_uuid(), p.id, 'free', 'active', now(), now() + interval '30 days'
FROM projects p WHERE p.name = 'todo-app';"

echo "Votre API_KEY (gardez-la) : $API_KEY"
```

## 3. Lancer l'app

```bash
API_KEY="$API_KEY" python3 -m http.server 4321 --directory examples/todo-app
# ou simplement ouvrez index.html et collez l'api_key dans le champ
```

Ouvrez **deux fenêtres** sur http://localhost:4321 — ajoutez une todo dans
l'une, elle apparaît instantanément dans l'autre (WebSocket `onSnapshot`).

Le serveur de dev résout les chemins sans extension (`/reset` →
`reset.html`) : les liens de réinitialisation envoyés par e-mail
(`CORTEN_APP_RESET_URL=http://localhost:4321/reset`) fonctionnent tels quels.

## Ce que démontre l'exemple

| Fonctionnalité Corten | Où dans le code |
|---|---|
| Inscription / login utilisateur final (`/v1/auth/signup`, `/v1/auth/login`) | `app.js` — étape 1 et 2 |
| JWT access token + refresh | `app.js` — stockage localStorage, rafraîchissement 401 |
| CRUD documents JSONB (`/v1/docs`) | `app.js` — add/toggle/delete |
| **Temps réel** (`/v1/realtime` WebSocket, protocole subscribe/event) | `app.js` — `connectRealtime()` |
| Quotas (plan Free : 100k req/jour) | visible dans les headers `Retry-After` si dépassé |

## Ports & config

L'app prend l'URL du serveur dans `?api=` (défaut `http://localhost:8080`).
CORS est permissif en V1 — l'app fonctionne donc servie depuis n'importe
quel origin.
