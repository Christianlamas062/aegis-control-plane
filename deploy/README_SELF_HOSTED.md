# Aegis Zero-Trust — Self-Hosted Deployment Guide

Deploy the complete 4-service Aegis security stack (**Action Firewall**, **RAG Ingest**, **Tenant Vault**, and **Control Plane**) locally in under two minutes with strict loopback port bindings and automated cryptographic key generation.

```bash
mkdir aegis-stack && cd aegis-stack
for repo in aegis-action-firewall aegis-rag-ingest aegis-tenant-vault aegis-control-plane; do
  git clone "https://github.com/Christianlamas062/${repo}.git"
done
cd aegis-control-plane/deploy && ./start.sh
```

---

## Step 1 — Prerequisites
- **Docker Engine / Docker Desktop** with Compose v2 (`docker compose version`)
- **Python 3.11+** with `cryptography` installed (used only once during bootstrap)
- All 4 sibling repositories present under the same parent workspace folder:
  - `aegis-action-firewall`
  - `aegis-rag-ingest`
  - `aegis-tenant-vault`
  - `aegis-control-plane`

---

## Step 2 — One-Command Launch

**Windows (PowerShell):**
```powershell
cd aegis-control-plane/deploy
./start.ps1
```

**Linux / macOS:**
```bash
cd aegis-control-plane/deploy
chmod +x start.sh
./start.sh
```

What this automatically does:
1. **`bootstrap.py`** generates `.env` (Admin token, Console token, S2S HMAC secret, 32-byte Vault Master KEK) and fresh Ed25519 keypairs under `deploy/keys/` without printing secrets to the console.
2. **`docker compose up -d --build --wait`** builds slim non-root (`appuser`, UID `10001`) containers, enforces `service_healthy` startup ordering, and mounts telemetry volumes read-only (`:ro`) into the Control Plane.
3. **`smoke_check.py`** verifies `/health` on all 4 containers, triggers `/api/v1/sync`, and confirms every node reports `ONLINE`.

---

## Step 3 — Access & Teardown

All services bind strictly to `127.0.0.1`:

| Service | Host Loopback Endpoint | Role |
|---|---|---|
| **Control Plane UI & API** | `http://127.0.0.1:8090/ui` | Unified Telemetry, Traces & Governance (`AEGIS_CONTROL_PLANE_ADMIN_TOKEN`) |
| **Action Firewall Console** | `http://127.0.0.1:8081/` | SQL/HTTP Z3 Arbitrator & HITL Sandbox (`AEGIS_CONSOLE_TOKEN`) |
| **RAG Ingest Gateway** | `http://127.0.0.1:8082/health` | Anti-SSRF, DOM/Unicode Decontamination & Biba Downgrade |
| **Tenant Vault Broker** | `http://127.0.0.1:8083/health` | Ed25519 Lease Checkout, Biba Ratchet & AES-256-GCM Vault |

To inspect your generated login token when needed, read `AEGIS_CONTROL_PLANE_ADMIN_TOKEN` from `deploy/.env`.

**Stop containers (preserve SQLite WAL volumes):**
```bash
docker compose -f aegis-control-plane/deploy/docker-compose.yml down
```

**Full reset (wipe persisted SQLite volumes):**
```bash
docker compose -f aegis-control-plane/deploy/docker-compose.yml down -v
```
