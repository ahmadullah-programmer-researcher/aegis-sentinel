# Google Cloud Platform (GCP) Production Deployment Guide

## Recommended Cost-Optimized Architecture
1. **Google Kubernetes Engine (GKE Autopilot):** Runs `aegis-backend` and `aegis-frontend` pods with automatic node scaling and non-root container enforcement.
2. **Cloud SQL for PostgreSQL 16:** Managed regional PostgreSQL instance connected via the Cloud SQL Auth Proxy sidecar.
3. **Memorystore for Redis:** Managed Redis 7 instance for rate-limiting counters and WebSocket pub/sub state.
4. **Secret Manager:** Stores `SECRET_KEY`, database credentials, and threat intelligence API keys (`OTX_API_KEY`, `ABUSEIPDB_API_KEY`).
5. **Cloud Storage (GCS):** Stores encrypted PCAP forensic captures and serialized ML model artifacts (`aegis_ensemble_*.joblib`) with lifecycle retention policies.

## Deployment Commands
```bash
# 1. Build & push images to Artifact Registry
gcloud builds submit --tag us-central1-docker.pkg.dev/$PROJECT_ID/aegis/backend:1.0.0 -f infrastructure/docker/Dockerfile.backend .
gcloud builds submit --tag us-central1-docker.pkg.dev/$PROJECT_ID/aegis/frontend:1.0.0 -f infrastructure/docker/Dockerfile.frontend .

# 2. Apply Kubernetes manifests
kubectl apply -f infrastructure/kubernetes/namespace-and-config.yaml
kubectl apply -f infrastructure/kubernetes/backend-deployment.yaml
kubectl apply -f infrastructure/kubernetes/frontend-ingress.yaml
```
