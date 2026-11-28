# Security Policy

## Versions supportées

| Version | Support |
|---|---|
| main / dernières releases | ✅ |
| versions antérieures | ❌ |

## Signaler une vulnérabilité

**N'ouvrez pas d'issue GitHub publique pour un problème de sécurité.**

Écrivez à **security@corten.dev** en décrivant :

1. Le composant concerné (gateway, module AUTH, DATA, crypto, quotas…)
2. Les étapes pour reproduire (PoC, requêtes HTTP, payloads)
3. L'impact estimé (fuite de données inter-tenants, contournement d'auth,
   contournement de quotas, injection SQL…)

**Engagements** :

- Accusé de réception sous **72 h**
- Évaluation et statut sous **7 jours**
- Correctif des vulnérabilités critiques avant disclosure
- Credit public au rapporteur dans le changelog (sauf souhait contraire)

### Périmètre

Sont notamment sensibles (le design a des garanties à tester) :

- **Isolation multi-tenant** : toute fuite de données entre `project_id`
  est une vulnérabilité critique — y compris via les diffusions temps réel
  (le hub WebSocket filtre par projet)
- **Auth** : les access tokens (JWT HS256) et refresh tokens (rotation) ;
  les api_key projet (hash SHA-256)
- **Chiffrement** : dérivation HKDF par projet + AES-256-GCM (documents
  chiffrés, fichiers, tokens push)
- **Quotas** : un contournement par redémarrage de compteur est un bug,
  pas une vulnérabilité — ouvrez une issue classique

### Non-périmètre

- Attaques nécessitant un accès physique au serveur ou les credentials
  du développeur (JWT secret, master key) fuités par lui-même
- Les dépendances : reportez-les directement à l'advisory GitHub
  (`gh advisory list`), on suit les updates
