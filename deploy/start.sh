#!/usr/bin/env bash
set -euo pipefail

DEPLOY_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DEPLOY_DIR"

echo "[1/3] Bootstrapping local Ed25519 keys & .env (idempotent)..."
python3 bootstrap.py

echo "[2/3] Building & starting Aegis stack (loopback-only)..."
docker compose -f docker-compose.yml up -d --build --wait

echo "[3/3] Running post-boot health & Control Plane node sync smoke check..."
python3 smoke_check.py --env-file "$DEPLOY_DIR/.env"

echo ""
echo "Aegis Zero-Trust Stack ONLINE:"
echo "  Control Plane UI : http://127.0.0.1:8090/ui"
echo "  Action Firewall  : http://127.0.0.1:8081/"
echo "  RAG Ingest API   : http://127.0.0.1:8082/health"
echo "  Tenant Vault API : http://127.0.0.1:8083/health"
echo ""
echo "Stop stack with: docker compose -f \"$DEPLOY_DIR/docker-compose.yml\" down"
