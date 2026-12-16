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
