# Accès aux conteneurs (dev local)

Référence rapide des services lancés par `docker compose` — ports externes
personnalisables via `.env` (valeurs par défaut ci-dessous).

| Service | Conteneur | Accès externe | Identifiants |
|---|---|---|---|
| **PostgreSQL** | `corten-postgres` | `localhost:5433` | user `corten` / mdp `corten` / base `corten` |
| **PgAdmin** | `corten-pgadmin` | http://localhost:5050 | `admin@corten.dev` / `corten-admin` |
| **Redis** | `corten-redis` | `localhost:6380` | sans auth |
| **MinIO API (S3)** | `corten-minio` | `localhost:9002` | `corten` / `corten-secret` |
| **Console MinIO** | `corten-minio` | http://localhost:9003 | `corten` / `corten-secret` |
| **corten-server** | (build compose) | http://localhost:8080 | api_key du projet (cf. console) |
| **Caddy** | `corten-caddy` | `:443` (TLS) | reverse proxy → corten-server |

> En prod, tous ces credentials se changent dans `.env`
> (`PGADMIN_PASSWORD`, `MINIO_PASSWORD`, `CORTEN_JWT_SECRET`,
> `CORTEN_MASTER_KEY`) — jamais en dur dans le compose.

---

## PostgreSQL (5433)

```bash
# Shell SQL
psql postgres://corten:corten@localhost:5433/corten

# Exemples utiles
psql postgres://corten:corten@localhost:5433/corten -c "\dt"           # tables
psql postgres://corten:corten@localhost:5433/corten -c "SELECT * FROM plans;"

# Migrations (depuis la racine du repo)
sqlx migrate run --database-url postgres://corten:corten@localhost:5433/corten
```

Dans PgAdmin : serveur **Corten** pré-configuré (host `postgres`,
port 5432 interne) — clic droit → Connect, mot de passe `corten`.

## PgAdmin (5050)

Login : `admin@corten.dev` / `corten-admin`.
Le serveur `Corten` est déjà déclaré (`pgadmin/servers.json`).

## Redis (6380)

```bash
redis-cli -p 6380
> KEYS q:*                 # compteurs de quotas
> GET q:<project_id>:2026-11-30
```

Le serveur s'y connecte via `CORTEN_REDIS_URL=redis://localhost:6380`
(en self-hosted, Redis est optionnel).

## MinIO (9002 API / 9003 console)

```bash
# mc client (alias une fois)
docker exec corten-minio mc alias set local http://localhost:9000 corten corten-secret

# Vérifier qu'un fichier est bien chiffré (octets illisibles)
docker exec corten-minio mc cat local/corten/<project_id>/<uuid>/<name>.enc | head -c 64 | od -c

# Lister les objets d'un projet
docker exec corten-minio mc ls --recursive local/corten/<project_id>/
```

Bucket : `corten` (créé au boot par corten-server si absent).
Les octets sont **chiffrés côté application** (AES-256-GCM, clé projet) —
MinIO ne stocke que du scellé.

## corten-server (8080)

En dev, lancé hors compose :

```bash
CORTEN_DATABASE_URL=postgres://corten:corten@localhost:5433/corten \
CORTEN_REDIS_URL=redis://localhost:6380 \
CORTEN_JWT_SECRET=dev-secret \
CORTEN_ENCRYPTION_MASTER_KEY=dev-master \
CORTEN_RESEND_API_KEY=re_…          # optionnel : absent → e-mails en LOG
CORTEN_S3_ENDPOINT=http://localhost:9002 \
CORTEN_S3_BUCKET=corten \
CORTEN_S3_ACCESS_KEY=corten \
CORTEN_S3_SECRET_KEY=corten-secret \
cargo run
```

Health check : `curl http://localhost:8080/healthz` → `ok`.

---

## Commandes compose

```bash
docker compose up -d                        # core (postgres, redis, minio)
docker compose --profile tools up -d        # + pgadmin
docker compose ps                           # état
docker compose logs -f corten-postgres      # logs d'un service
docker compose down                         # arrêter (garde les volumes)
docker compose down -v                      # ⚠️ efface les données
```
