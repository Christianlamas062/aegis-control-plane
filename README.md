# Aegis Control Plane (`aegis-control-plane`)

**Zero-Trust Multi-Node Control Plane & Telemetry Optimizer** unifying `aegis-rag-ingest`, `aegis-tenant-vault`, `aegis-action-firewall`, `aegis-mail-triage`, and `reddit_sentinel`.

---

## Key Architectural & Security Guarantees

- **Multi-Node Topology (`sqlite_ro`, `http_pull`, `http_push`):**
  - Incremental cursor sync (`sync_cursors`) with `UNIQUE(node_id, source_event_id)` deduplication inside `MirrorStorePort` (`SqliteMirrorStore` SQLite WAL V1, swappable to PostgreSQL in V2).
  - Strict `?mode=ro` + `PRAGMA query_only=ON` read-only ledger inspection (`sqlite_ro`), refusing `*.enc.db` vault blobs cleanly.
- **S2S HMAC-SHA256 Node Authentication:**
  - Every `http_pull`, `http_push` (`/api/v1/ingest/telemetry`), and upstream Kill-Switch/HITL dispatch signs `{node_id}:{timestamp}:{method}:{path}:{sha256(body)}` within a 60s anti-replay window.
- **Fail-Closed Auth, RBAC & Zero-CDN CSP:**
  - Startup requires `AEGIS_CONTROL_PLANE_ADMIN_TOKEN` and `AEGIS_S2S_SIGNING_SECRET` (`>= 24` chars).
  - Supports `ADMIN` and tenant-scoped `AUDITOR_READONLY` (`403` on all `POST` mutations).
  - Local static assets (`aegis.css`, `aegis-partial.js` using `DOMParser` instead of `innerHTML`) served under strict `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'`.

---

## Quickstart & Verification

```bash
pip install -e .

# Run full offline test suite
pytest -v

# Run Multi-Node Offline Demo (sqlite_ro + http_pull + http_push)
python scripts/demo_control_plane.py

# Launch Control Plane UI & API (http://127.0.0.1:8100/ui)
aegis-control-plane --host 127.0.0.1 --port 8100
```

---

## Quickstart Self-Hosted (One-Command Docker)

Deploy the entire 4-service Aegis Zero-Trust stack (`aegis-action-firewall`, `aegis-rag-ingest`, `aegis-tenant-vault`, `aegis-control-plane`) on loopback `127.0.0.1` (`:8081`, `:8082`, `:8083`, `:8090`) with automated Ed25519 key generation and least-privilege `:ro` telemetry mounts.

See **[deploy/README_SELF_HOSTED.md](deploy/README_SELF_HOSTED.md)** for full details:

```powershell
# Windows (PowerShell)
cd deploy
./start.ps1
```

```bash
# Linux / macOS
cd deploy
chmod +x start.sh && ./start.sh
```

Stop cleanly with `docker compose -f deploy/docker-compose.yml down`.

---

## Cross-Runtime Interoperability (RFC 8785 JCS + Ed25519)

Cross-runtime causal handoffs (`outbound_request` → `downstream_receipt` → `host_forensic_bundle`) are verified deterministically between Python and TypeScript via [tests/test_cross_runtime_handoff_jcs.py](../aegis-tenant-vault/tests/test_cross_runtime_handoff_jcs.py):

- **Strict RFC 8785 Canonicalization (`canonicalize_jcs`):** UTF-16 code-unit lexicographic key ordering, compact `,` / `:` separators, and explicit rejection of `float`, `NaN`, and `Infinity`.
- **Role-Bound Ed25519 Verification:** Causal SHA-256 digest binding across request, downstream receipt (`downstream_mcp_executor`), and host forensic bundle (`host_vault_broker`), enforcing deterministic `SignerRoleMismatchError` protection against role-swap attacks.
