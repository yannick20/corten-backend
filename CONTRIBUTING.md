# Contribuer à Corten

Merci de contribuer ! Corten est un Backend-as-a-Service temps réel en Rust —
l'édition Community (ce repo) est auto-hébergeable via `docker compose up`.

## Setup de développement

```bash
# Infra (Postgres 5433, Redis 6380, MinIO 9002/9003, PgAdmin 5050)
docker compose --profile tools up -d

# Migrations
DATABASE_URL=postgres://corten:corten@localhost:5433/corten sqlx migrate run

# Build + run (édition cloud)
CORTEN_DATABASE__URL=postgres://corten:corten@localhost:5433/corten \
CORTEN_REDIS__URL=redis://localhost:6380 \
CORTEN_JWT__SECRET=dev-secret CORTEN_ENCRYPTION__MASTER__KEY=dev-master \
cargo run
```

**Macros sqlx** : les requêtes sont compilées contre le **cache versionné
`.sqlx/`** (mode offline). En local :

```bash
export DATABASE_URL=postgres://corten:corten@localhost:5433/corten
export SQLX_OFFLINE=true   # utilise le cache, pas de base requise
```

Si vous ajoutez/modifiez une requête SQL, régénérez le cache et committez-le :

```bash
cargo sqlx prepare --workspace --database-url postgres://corten:corten@localhost:5433/corten
```

## Organisation des branches

```
dev/<module>/<feature>  →  module/<module>  →  pre-prod  →  main
```

- **Développez** sur `dev/<module>/<feature>` (ex: `dev/data/query-operators`)
- **PR** vers votre branche module (`module/data`)
- Le module intègre ensuite vers `pre-prod` (recette) puis `main`

Migrations : numérotez à la suite (`0007_…`, `0008_…`) — en cas de conflit
de numéro lors du merge, renumérotez et rebasez.

## Avant chaque PR

```bash
cargo fmt
cargo clippy -- -D warnings          # édition cloud
cargo check --features self-hosted   # édition Community doit compiler
cargo test
```

La CI (GitHub Actions) rejoue ces vérifications sur les deux éditions avec
un Postgres de service — faites-les passer en local d'abord.

## Conventions

- **Frontière d'édition** (cahier §2.2.1) — règle importante :
  - Cœur (`/v1/*`) : TOUTES les éditions, jamais bridé
  - Console basique (projets, api_key) : TOUTES les éditions
  - Console avancée (usage, plans, facturation) : **cloud uniquement** —
    endpoint derrière `#[cfg(not(feature = "self-hosted"))]` et route
    montée conditionnellement dans `gateway/mod.rs` (404 en Community,
    pas un if runtime)
  - SSO/SAML, sauvegardes managées : **Enterprise** — features Cargo
    `enterprise-sso` / `managed-backups`
  - Toute nouvelle fonctionnalité cloud-only DOIT être derrière un
    `#[cfg]` explicite ; le test `tests/edition_frontier.rs` et le job
    CI self-hosted vérifient la frontière
- **Rust** : commentaires `//!` pour la doc de module, anglais ou français
  acceptés (le projet est francophone d'origine, les identifiants en anglais)
- **Isolation multi-tenant** : toute requête SQL doit filtrer par
  `project_id` (règle d'or du MCD — jamais d'index sans `project_id` en tête)
- **Secrets** : jamais de secret en dur ; l'api_key et les refresh tokens ne
  sont stockés que hashés
- **Sécurité** : les requêtes SQL construites dynamiquement doivent binder
  les valeurs ($1, $2…) — les noms de champs insérés sont validés
  alphanumériques

## Où contribuer en premier

Bon premier ticket pour un nouveau contributeur :
- Documentation et exemples (`docs/`)
- SDKs tiers (le crate Rust officiel est en V2 — les bindings Dart/Go/Python
  de la communauté sont bienvenues sur `sdk/`)
- Le module PUSH : workers Web Push (VAPID) — APNs/FCM nécessitent des
  credentials que seuls les mainteneurs possèdent
- Reproduire un bug avec un test qui échoue

## Signaler une vulnérabilité

**N'ouvrez pas d'issue publique** — voir [SECURITY.md](SECURITY.md).

## Licence

En contribuant, vous acceptez que vos contributions soient sous
[Apache-2.0](LICENSE).
