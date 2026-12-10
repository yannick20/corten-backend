# Corten — Roadmap publique

> État au **v1.5.0** (10 déc. 2026). Backend Rust/Axum — BaaS temps réel
> open-source (cloud + édition Community self-hosted).
> Historique des releases : [v1.1.0](https://github.com/yannick20/corten-backend/releases/tag/v1.1.0)
> → [v1.2.0](https://github.com/yannick20/corten-backend/releases/tag/v1.2.0)
> → [v1.3.0](https://github.com/yannick20/corten-backend/releases/tag/v1.3.0)
> → [v1.4.0](https://github.com/yannick20/corten-backend/releases/tag/v1.4.0)
> → [v1.5.0](https://github.com/yannick20/corten-backend/releases/tag/v1.5.0)

---

## ✅ V1 — Plateforme cœur (livré)

- [x] Documents JSONB temps réel : CRUD + sécurité rules (deny-by-default) + LISTEN/NOTIFY + hub WebSocket
- [x] Requêtes avancées : `==`, `in`, `<`/`<=`/`>`/`>=`, `contains`, ILIKE, tri JSONB, pagination
- [x] AUTH utilisateurs finaux : Argon2id + JWT rotatifs + sessions révocables + OAuth (Google, Apple, GitHub)
- [x] STORAGE : upload/download chiffré AES-256-GCM, URLs signées HMAC, MinIO/S3
- [x] PUSH : Web Push VAPID + APNs HTTP/2 + FCM v1 via credentials développeur + déclencheurs par règles
- [x] Console développeur : projets + api_key, dashboard usage, équipe & RBAC
- [x] Quotas freemium (Redis, reset daily/monthly, 429/402)
- [x] Édition Community self-hosted (`--features self-hosted`, frontière de compilation testée)
- [x] Edge Functions (sandbox Boa) + Cron Jobs — v1.1.0
- [x] Messaging & présence (conversations, `conv:{id}` canaux privés, receipts)

## ✅ V2 — Échelle & plateforme (livré v1.2 → v1.5)

- [x] **v1.2.0** — Aire admin V2 : KYC review (pièces déchiffrées), développeurs (blocage/fiche), plans éditables, contact inquiries, statistics & metrics
- [x] **v1.2.0** — 2FA développeur : email + TOTP (RFC 6238, QR), login bloquant
- [x] **v1.2.0** — Multi-instances : Redis pub/sub pour le hub WebSocket (zéro sticky session)
- [x] **v1.2.0** — Workers PUSH extraits : `CORTEN_PUSH_QUEUE=redis` (consumer groups, fallback PG)
- [x] **v1.3.0** — Throttling anti brute-force (login 5/15 min par IP+email, challenge 2FA, signup) — Redis, fallback mémoire
- [x] **v1.3.0** — Audit log **append-only** (UPDATE/DELETE neutres en base) + endpoint/page admin
- [x] **v1.3.0** — Rotation de la master key zéro downtime (`CORTEN_ENCRYPTION_MASTER_KEYS=a,b`)
- [x] **v1.3.0** — Recovery codes 2FA (10 codes à usage unique, hashés, régénération protégée)
- [x] **v1.4.0** — **Sharding PostgreSQL** par `project_id` : `CORTEN_SHARDS`, documents/files/messaging sur shards, global pour console/users, purge applicative, listener temps réel par shard
- [x] **v1.5.0** — **Webhooks sortants signés HMAC-SHA256** : delivery async, retry ×5 backoff exponentiel, dead-letter, SSRF guard, rotation de secret, audit
- [x] **v1.5.0** — Module `webhooks` dans les SDK officiels : [@corten/sdk](https://github.com/yannick20/corten-sdk), [corten-sdk](https://github.com/yannick20/corten-sdk-python), [corten_sdk_flutter](https://github.com/yannick20/corten-sdk-flutter) (v1.5.0 chacun)

## ⬜ V2 — En cours / suivants

- [ ] **Facturation Stripe** : plans Pro/Business self-service, checkout + webhooks Stripe, usage-based add-ons
- [ ] **Rééquilibrage de shards** : déplacement d'un tenant entre shards sans downtime (complément du sharding v1.4.0)
- [ ] **2FA — appareils de confiance** : "se souvenir de cet appareil" (30 j), step-up MFA sur actions sensibles
- [ ] **SDK Rust officiel** (`corten-sdk-rust`)
- [ ] **KYC développeurs** : revue automatisée (vérification d'identité provider)
- [x] **In-App Messaging** : campagnes ciblées affichées dans l'app (cartes/bannières), déclenchées par app_open ou événement data, fréquence plafonnée, stats impressions/clics — sans permission notifications (v1.6.0)

## 💡 Idées (non planifiées)

- Multi-région Anycast
- Functions as a Service (exécution WASM)
- Sauvegardes managées (cloud, PITR)
- SDKs communautaires : Go, Swift
