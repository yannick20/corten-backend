# Roadmap publique

Ce que l'équipe construit, dans l'ordre. Les dates sont indicatives ;
les contributions sur ces sujets sont bienvenues (voir CONTRIBUTING.md).

## V1 — Plateforme cœur (en cours)

- [x] Documents JSONB temps réel (CRUD + LISTEN/NOTIFY + hub WebSocket)
- [x] AUTH utilisateurs finaux : password Argon2 + JWT + sessions/appareils
- [x] OAuth Google & Sign in with Apple (ID token, JWKS)
- [x] Quotas freemium (Redis, reset daily/monthly, 429/402)
- [x] Édition self-hosted (`--features self-hosted`, sans metering)
- [ ] Règles de sécurité déclaratives par collection (évaluation + console)
- [ ] Opérateurs de requête avancés (`in`, `<`, `>`, `contains`, tri)
- [ ] STORAGE : lecture via URLs signées + écriture MinIO
- [ ] PUSH : workers Web Push (VAPID) ; APNs/FCM via credentials développeur
- [ ] Console : création de projet + génération api_key + dashboard usage

## V2 — Échelle et monétisation

- [ ] Facturation Stripe (plans Pro/Business self-service)
- [ ] SDK Rust officiel (`corten-sdk`)
- [ ] Multi-instances : Redis pub/sub pour le hub temps réel
- [ ] Extraction des workers PUSH (file d'attente Redis)
- [ ] Sharding Postgres par projet
- [ ] KYC développeurs : revue automatisée

## Idées (non planifiées)

- SDKs communautaires : Flutter, Go, Python, Swift
- Multi-région Anycast
- Functions as a Service (exécution WASM)
- Sauvegardes managées (cloud)
