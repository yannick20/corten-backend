# Observabilité Corten sur Kubernetes

Prometheus + Grafana provisionnés (datasource + dashboard « Corten Overview »).

## Déploiement

```bash
kubectl apply -f k8s/observability/
```

Accès :
- Grafana    : NodePort 30301 (`http://<node>:30301`) — admin / `GF_SECURITY_ADMIN_PASSWORD`
- Prometheus : NodePort 30090 (`http://<node>:30090`)

## Cible de scrape

`prometheus-configmap.yaml` contient deux jobs :
- `corten-server` → Service `corten-server.corten.svc.cluster.local:8080` (Corten dans le cluster)
- `corten-server-external` → `host.docker.internal:8080` (Corten hors cluster — adapter l'IP/DNS)

## Dashboard

Panels : QPS, p95/p99 (histogramme `corten_http_request_duration_seconds`), codes de réponse, top chemins, pool DB (`corten_db_pool_size`), temps réel (`corten_realtime_*`).

## Alertes e-mail (notification)

SMTP Resend déjà configuré dans le Deployment (`GF_SMTP_*`). Pour les
notifications :

1. Grafana → **Alerting → Contact points → Add contact point**
   - Type : Email ; adresse : ton e-mail → Save
2. **Alerting → Notification policies** → New child policy
   - Filter : `severity = critical|warning` → contact point créé → Save
3. **Alerting → Alert rules → Add alert rule**
   - Data source : Prometheus ; requêtes exemples :
     - Injoignable : `up{job=~"corten-server.*"} < 1` (for 2m, critical)
     - Erreurs 5xx > 5 % : `100 * sum(rate(corten_http_requests_total{status=~"5.."}[5m])) / sum(rate(corten_http_requests_total[5m])) > 5` (for 5m)
     - Brute-force login : `sum(rate(corten_http_requests_total{path="/console/auth/login",status=~"4.."}[10m])) > 20` (for 5m)

(Le provisioning fichier de l'alerting Grafana est volontairement évité :
ordre de chargement policies/contact-points non garanti entre versions.)
