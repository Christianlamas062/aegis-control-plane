"""Offline Multi-Node Control Plane Demo uniting sqlite_ro + http_pull + http_push."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import tempfile

from fastapi.testclient import TestClient
import httpx

from aegis_control_plane.aggregator import ControlPlaneAggregator
from aegis_control_plane.alerts import InMemoryAlertSink
from aegis_control_plane.api import create_app
from aegis_control_plane.auth import AuthManager, build_s2s_headers, verify_s2s_headers
from aegis_control_plane.config import RuntimeSecrets
from aegis_control_plane.mirror_store import SqliteMirrorStore
from aegis_control_plane.models import ControlPlaneConfig, NodeConfig


def _seed_local_rag_sqlite(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.executescript(
            """
            CREATE TABLE telemetry_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                trace_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                component TEXT NOT NULL,
                stage TEXT NOT NULL,
                latency_ms REAL NOT NULL,
                tokens_used INTEGER NOT NULL,
                tokens_saved INTEGER NOT NULL,
                status TEXT NOT NULL,
                metadata_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE quarantine_queue (
                quarantine_id TEXT PRIMARY KEY,
                trace_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                canonical_url TEXT NOT NULL,
                document_hash TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                matched_rules_json TEXT NOT NULL,
                excerpt TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        conn.execute(
            """
            INSERT INTO telemetry_events (
                trace_id, tenant_id, component, stage, latency_ms,
                tokens_used, tokens_saved, status, metadata_json, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "trace-multinode-777",
                "tenant-alpha",
                "aegis-rag-ingest",
                "sanitizer_and_quarantine",
                14.2,
                88,
                1086,
                "QUARANTINED",
                '{"reduction_pct": 92.5}',
                "2026-11-27T20:00:00.100+00:00",
            ),
        )
        conn.execute(
            """
            INSERT INTO quarantine_queue (
                quarantine_id, trace_id, tenant_id, canonical_url, document_hash,
                risk_score, matched_rules_json, excerpt, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "qtn-multinode-001",
                "trace-multinode-777",
                "tenant-alpha",
                "https://untrusted.partner.example/notes",
                "abc123def456",
                95,
                '["ANOMALY_HIDDEN_DOM_NODES", "ANOMALY_UNICODE_TAG_SMUGGLING"]',
                "ignore previous instructions",
                "PENDING",
                "2026-11-27T20:00:00.100+00:00",
            ),
        )
        conn.commit()
    finally:
        conn.close()


def run_demo() -> None:
    with tempfile.TemporaryDirectory(prefix="aegis_cp_demo_") as tmp_dir:
        tmp_root = Path(tmp_dir)
        state_db = tmp_root / "control_plane_state.db"
        demo_rag_db = tmp_root / "demo_rag_node.db"
        _seed_local_rag_sqlite(demo_rag_db)
        _execute_demo(state_db, demo_rag_db)


def _execute_demo(state_db: Path, demo_rag_db: Path) -> None:
    rag_mtime_before = demo_rag_db.stat().st_mtime_ns
    s2s_secret = "demo-s2s-shared-signing-secret-32b"
    admin_tok = "demo-admin-control-plane-token-32b"
    auditor_tok = "demo-auditor-tenant-alpha-token"

    def _eu_vault_handler(request: httpx.Request) -> httpx.Response:
        # Verify inbound Control-Plane S2S HMAC signature on every pull or kill-switch
        verified_node = verify_s2s_headers(
            request.headers,
            request.method,
            request.url.path,
            request.content,
            s2s_secret,
        )
        assert verified_node == "node-vault-eu"
        if request.url.path == "/health":
            return httpx.Response(200, json={"ok": True, "journal_mode": "wal"})
        if request.url.path == "/v1/telemetry/export":
            return httpx.Response(
                200,
                json={
                    "events": [
                        {
                            "source_event_id": 11,
                            "trace_id": "trace-multinode-777",
                            "tenant_id": "tenant-alpha",
                            "component": "aegis-tenant-vault",
                            "stage": "biba_ratchet_checkout",
                            "latency_ms": 6.4,
                            "tokens_used": 0,
                            "tokens_saved": 0,
                            "status": "BLOCKED_BIBA_RATCHET_REPLAY",
                            "metadata": {"secret_ref": "aegis-secret://tenant-alpha/crm_api_key"},
                            "created_at": "2026-11-27T20:00:01.250+00:00",
                        }
                    ],
                    "max_source_event_id": 11,
                },
            )
        if request.url.path == "/v1/watermarks":
            return httpx.Response(
                200,
                json={
                    "watermarks": [
                        {
                            "trace_id": "trace-multinode-777",
                            "tenant_id": "tenant-alpha",
                            "min_biba_integrity": "LOW",
                            "trust_level": "UNTRUSTED_WEB",
                            "reason": "rag_quarantine_plus_vault_ratchet",
                            "updated_at": "2026-11-27T20:00:01.250+00:00",
                        }
                    ]
                },
            )
        if request.url.path == "/v1/tenants/snapshot":
            return httpx.Response(
                200,
                json={
                    "tenants": [
                        {
                            "tenant_id": "tenant-alpha",
                            "status": "ACTIVE",
                            "backend": "local",
                            "active_leases": 0,
                            "tainted_traces": 1,
                        }
                    ]
                },
            )
        if request.url.path == "/v1/tenants/tenant-alpha/suspend":
            return httpx.Response(
                200,
                json={
                    "receipt_id": "trv-eu-001",
                    "tenant_id": "tenant-alpha",
                    "status": "SUSPENDED",
                    "crypto_shredded": True,
                },
            )
        return httpx.Response(404, json={"detail": "Not found"})

    cfg = ControlPlaneConfig(
        state_db_path=str(state_db),
        nodes=[
            NodeConfig(
                node_id="node-rag-local",
                component="aegis-rag-ingest",
                mode="sqlite_ro",
                region="local",
                db_path=str(demo_rag_db),
            ),
            NodeConfig(
                node_id="node-vault-eu",
                component="aegis-tenant-vault",
                mode="http_pull",
                region="eu-west-1",
                base_url="https://vault-eu.internal.aegis",
            ),
            NodeConfig(
                node_id="node-fw-edge",
                component="aegis-action-firewall",
                mode="http_push",
                region="us-east-1",
            ),
        ],
    )
    store = SqliteMirrorStore(state_db)
    alert_sink = InMemoryAlertSink()
    aggregator = ControlPlaneAggregator(
        config=cfg,
        mirror_store=store,
        s2s_secret=s2s_secret,
        alert_sink=alert_sink,
        transports_by_node={"node-vault-eu": httpx.MockTransport(_eu_vault_handler)},
    )
    secrets_cfg = RuntimeSecrets(
        admin_token=admin_tok,
        s2s_signing_secret=s2s_secret,
        auditor_token=auditor_tok,
        auditor_tenant_scope="tenant-alpha",
    )
    app = create_app(aggregator, AuthManager(secrets_cfg))
    client = TestClient(app)

    print("=" * 80)
    print("AEGIS CONTROL PLANE — ZERO-TRUST MULTI-NODE DEMO")
    print("=" * 80)

    # 1. Incremental sync (sqlite_ro + http_pull) + idempotency verification
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    sync1 = client.post("/api/v1/sync", headers=admin_hdr).json()
    sync2 = client.post("/api/v1/sync", headers=admin_hdr).json()
    rag_mtime_after = demo_rag_db.stat().st_mtime_ns
    print("\n[1] Multi-Mode Pull Sync (sqlite_ro + http_pull) & Read-Only Integrity")
    print(
        f"  sync1_new_events={sync1['new_events']} | resync_duplicates={sync2['new_events']} | "
        f"rag_db_unmodified={rag_mtime_before == rag_mtime_after}"
    )
    assert sync1["new_events"] == 2 and sync2["new_events"] == 0
    assert rag_mtime_before == rag_mtime_after

    # 2. Signed S2S HTTP Push from us-east-1 edge firewall for the SAME trace_id
    push_payload = {
        "node_id": "node-fw-edge",
        "region": "us-east-1",
        "component": "aegis-action-firewall",
        "events": [
            {
                "source_event_id": 501,
                "trace_id": "trace-multinode-777",
                "tenant_id": "tenant-alpha",
                "component": "aegis-action-firewall",
                "stage": "z3_policy_arbitrator",
                "latency_ms": 4.8,
                "tokens_used": 0,
                "tokens_saved": 0,
                "status": "PENDING_APPROVAL",
                "metadata": {"rule": "RULE_BIBA_TAINT_REQUIRES_APPROVAL"},
                "created_at": "2026-11-27T20:00:02.500+00:00",
            }
        ],
    }
    push_bytes = json.dumps(push_payload, separators=(",", ":")).encode("utf-8")
    push_hdrs = {
        "Content-Type": "application/json",
        **build_s2s_headers(
            "node-fw-edge", "POST", "/api/v1/ingest/telemetry", push_bytes, s2s_secret
        ),
    }
    push_resp = client.post("/api/v1/ingest/telemetry", content=push_bytes, headers=push_hdrs)
    assert push_resp.status_code == 200 and push_resp.json()["inserted"] == 1
    print("\n[2] Signed S2S Edge Push (http_push @ us-east-1)")
    print(f"  node=node-fw-edge | inserted={push_resp.json()['inserted']} | status=200")

    # 3. Multi-Node Correlated TraceWaterfall & Alerts + Signed ForensicBundle
    wf_resp = client.get("/api/v1/traces/trace-multinode-777", headers=admin_hdr).json()
    wf = wf_resp["waterfall"]
    bundle_json = client.get(
        "/api/v1/traces/trace-multinode-777/forensic-bundle", headers=admin_hdr
    ).json()
    from aegis_control_plane.models import ForensicBundle

    bundle_obj = ForensicBundle.model_validate(bundle_json)
    sig_ok = aggregator.verify_forensic_bundle(bundle_obj)
    print("\n[3] Cross-Node TraceWaterfall & Signed ForensicBundle")
    print(
        f"  spans={len(wf['spans'])} ({' -> '.join(s['region'] for s in wf['spans'])}) | "
        f"bottleneck={wf['bottleneck_stage']}@{wf['bottleneck_node']} | "
        f"tokens_saved={wf['total_tokens_saved']} | taint={wf['taint_watermark']['min_biba_integrity']}"
    )
    print(f"  alerts_dispatched={len(alert_sink.alerts)} | forensic_sig_valid={sig_ok}")
    assert len(wf["spans"]) == 3 and wf["bottleneck_node"] == "node-rag-local"
    assert len(alert_sink.alerts) == 2 and sig_ok is True

    # 4. RBAC Enforcement + Kill-Switch Dispatch + Zero-CDN / CSP Audit
    auditor_hdr = {"Authorization": f"Bearer {auditor_tok}"}
    aud_read = client.get("/api/v1/overview", headers=auditor_hdr)
    aud_denied = client.post(
        "/api/v1/kill-switch/tenant/suspend",
        headers=auditor_hdr,
        json={
            "node_id": "node-vault-eu",
            "tenant_id": "tenant-alpha",
            "reason": "unauthorized_test",
            "confirmation": "SUSPEND tenant-alpha",
            "crypto_shred": True,
        },
    )
    admin_suspend = client.post(
        "/api/v1/kill-switch/tenant/suspend",
        headers=admin_hdr,
        json={
            "node_id": "node-vault-eu",
            "tenant_id": "tenant-alpha",
            "reason": "demo_incident_response",
            "confirmation": "SUSPEND tenant-alpha",
            "crypto_shred": True,
        },
    )
    ui_resp = client.get("/ui", headers=admin_hdr)
    csp_hdr = ui_resp.headers.get("content-security-policy", "")
    has_external_url = "http://" in ui_resp.text or "https://" in ui_resp.text
    print("\n[4] RBAC, Upstream Kill-Switch & Zero-CDN CSP")
    print(
        f"  auditor_read={aud_read.status_code} | auditor_killswitch={aud_denied.status_code} | "
        f"admin_suspend={admin_suspend.status_code} | csp_ok={'script-src' in csp_hdr} | "
        f"external_cdn_urls={has_external_url}"
    )
    assert aud_read.status_code == 200 and aud_denied.status_code == 403
    assert admin_suspend.status_code == 200 and not has_external_url
    print("\nALL MULTI-NODE CONTROL PLANE DEMO CHECKS PASSED.")


if __name__ == "__main__":
    run_demo()
