"""Tests for fail-closed secrets, RBAC tenant scoping, CSRF, S2S skew/HMAC, Kill-Switch & PolicyEditor."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import time

from fastapi.testclient import TestClient
import httpx
import pytest
import yaml

from aegis_control_plane.aggregator import ControlPlaneAggregator
from aegis_control_plane.api import create_app
from aegis_control_plane.auth import (
    AuthManager,
    InvalidS2SSignatureError,
    build_s2s_headers,
    verify_s2s_headers,
)
from aegis_control_plane.config import (
    RuntimeSecrets,
    StartupConfigError,
    load_runtime_secrets,
)
from aegis_control_plane.mirror_store import SqliteMirrorStore
from aegis_control_plane.models import (
    ControlPlaneConfig,
    EditablePolicyConfig,
    NodeConfig,
    NumericRange,
    SourceTelemetryEvent,
    TelemetryBatchIngestRequest,
)
from aegis_control_plane.policy_editor import PolicyEditError


def test_fail_closed_startup_secrets_and_s2s_skew_tamper(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AEGIS_CONTROL_PLANE_ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("AEGIS_S2S_SIGNING_SECRET", raising=False)
    with pytest.raises(StartupConfigError):
        load_runtime_secrets(allow_ephemeral_dev_keys=False)

    monkeypatch.setenv("AEGIS_CONTROL_PLANE_ADMIN_TOKEN", "short")
    monkeypatch.setenv("AEGIS_S2S_SIGNING_SECRET", "also-short")
    with pytest.raises(StartupConfigError):
        load_runtime_secrets(allow_ephemeral_dev_keys=False)

    monkeypatch.delenv("AEGIS_CONTROL_PLANE_ADMIN_TOKEN", raising=False)
    monkeypatch.delenv("AEGIS_S2S_SIGNING_SECRET", raising=False)
    dev_secrets = load_runtime_secrets(allow_ephemeral_dev_keys=True)
    assert len(dev_secrets.admin_token) >= 24
    assert len(dev_secrets.s2s_signing_secret) >= 24

    now = int(time.time())
    hdrs = build_s2s_headers("node-1", "POST", "/api/v1/ingest/telemetry", b"{}", dev_secrets.s2s_signing_secret, now_ts=now)
    assert verify_s2s_headers(hdrs, "POST", "/api/v1/ingest/telemetry", b"{}", dev_secrets.s2s_signing_secret, now_ts=now + 10) == "node-1"

    # Expired (>60s) or tampered payload fails
    with pytest.raises(InvalidS2SSignatureError):
        verify_s2s_headers(hdrs, "POST", "/api/v1/ingest/telemetry", b"{}", dev_secrets.s2s_signing_secret, now_ts=now + 65)
    with pytest.raises(InvalidS2SSignatureError):
        verify_s2s_headers(hdrs, "POST", "/api/v1/ingest/telemetry", b'{"tampered":1}', dev_secrets.s2s_signing_secret, now_ts=now)


def test_rbac_csrf_kill_switch_confirmation_and_safe_policy_editor(tmp_path: Path) -> None:
    policy_yaml = tmp_path / "ingest_policy.yaml"
    policy_yaml.write_text(
        yaml.safe_dump({"quarantine_risk_threshold": 60, "max_redirects": 3, "blocked_domains": ["localhost"]}),
        encoding="utf-8",
    )
    evil_path_cfg = EditablePolicyConfig(
        node_id="rag-node",
        file_path=str(tmp_path / "../escape.yaml"),
        allowed_keys=["quarantine_risk_threshold"],
    )
    valid_policy_cfg = EditablePolicyConfig(
        node_id="rag-node",
        file_path=str(policy_yaml),
        allowed_keys=["quarantine_risk_threshold", "max_redirects"],
        numeric_ranges={"quarantine_risk_threshold": NumericRange(min_value=20, max_value=95)},
    )

    s2s_secret = "s2s-secret-key-for-rbac-tests-32b"
    admin_tok = "admin-token-for-rbac-tests-32bytes"
    auditor_tok = "auditor-token-tenant-alpha"

    upstream_calls: list[str] = []

    def vault_transport(request: httpx.Request) -> httpx.Response:
        upstream_calls.append(request.url.path)
        verify_s2s_headers(request.headers, request.method, request.url.path, request.content, s2s_secret)
        return httpx.Response(200, json={"receipt_id": "trv-1", "status": "SUSPENDED"})

    cfg = ControlPlaneConfig(
        state_db_path=str(tmp_path / "cp_rbac.db"),
        nodes=[
            NodeConfig(
                node_id="edge-node",
                component="aegis-action-firewall",
                mode="http_push",
                region="edge",
            ),
            NodeConfig(
                node_id="rag-node",
                component="aegis-rag-ingest",
                mode="http_pull",
                base_url="https://rag.internal",
            ),
            NodeConfig(
                node_id="vault-node",
                component="aegis-tenant-vault",
                mode="http_pull",
                base_url="https://vault.internal",
            ),
        ],
        editable_policies={
            "rag-policy": valid_policy_cfg,
            "evil-policy": evil_path_cfg,
        },
    )
    store = SqliteMirrorStore(tmp_path / "cp_rbac.db")
    agg = ControlPlaneAggregator(
        config=cfg,
        mirror_store=store,
        s2s_secret=s2s_secret,
        transports_by_node={"vault-node": httpx.MockTransport(vault_transport)},
    )
    now_utc = datetime.now(timezone.utc)
    agg.ingest_pushed_batch(
        "edge-node",
        TelemetryBatchIngestRequest(
            node_id="edge-node",
            region="edge",
            component="aegis-action-firewall",
            events=[
                SourceTelemetryEvent(
                    source_event_id=1,
                    trace_id="trace-alpha",
                    tenant_id="tenant-alpha",
                    component="aegis-action-firewall",
                    stage="z3",
                    latency_ms=3.0,
                    status="COMMIT",
                    created_at=(now_utc - timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                ),
                SourceTelemetryEvent(
                    source_event_id=2,
                    trace_id="trace-beta",
                    tenant_id="tenant-beta",
                    component="aegis-action-firewall",
                    stage="z3",
                    latency_ms=3.0,
                    status="DENY",
                    created_at=(now_utc - timedelta(minutes=4)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                ),
            ],
        ),
    )

    auth_mgr = AuthManager(
        RuntimeSecrets(
            admin_token=admin_tok,
            s2s_signing_secret=s2s_secret,
            auditor_token=auditor_tok,
            auditor_tenant_scope="tenant-alpha",
        )
    )
    client = TestClient(create_app(agg, auth_mgr))

    # Unauthenticated -> 401
    assert client.get("/api/v1/overview").status_code == 401

    # AUDITOR_READONLY scoped to tenant-alpha
    aud_hdr = {"Authorization": f"Bearer {auditor_tok}"}
    ov_aud = client.get("/api/v1/overview", headers=aud_hdr)
    assert ov_aud.status_code == 200
    assert ov_aud.json()["kpis"]["total_events"] == 1
    assert client.get("/api/v1/traces/trace-beta", headers=aud_hdr).status_code == 403
    assert client.post("/api/v1/sync", headers=aud_hdr).status_code == 403
    assert (
        client.post(
            "/api/v1/kill-switch/tenant/suspend",
            headers=aud_hdr,
            json={
                "node_id": "vault-node",
                "tenant_id": "tenant-alpha",
                "reason": "test",
                "confirmation": "SUSPEND tenant-alpha",
            },
        ).status_code
        == 403
    )

    # Browser login sets HttpOnly cookie & enforces CSRF on cookie POSTs
    login_client = TestClient(create_app(agg, auth_mgr))
    login_resp = login_client.post("/login", data={"token": admin_tok}, follow_redirects=False)
    assert login_resp.status_code == 303
    assert "httponly" in login_resp.headers["set-cookie"].lower()
    assert "samesite=strict" in login_resp.headers["set-cookie"].lower()

    # Cookie POST without CSRF header rejected 403
    assert login_client.post("/api/v1/sync").status_code == 403

    # Kill-switch without exact confirmation phrase rejected 422
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}
    bad_ks = client.post(
        "/api/v1/kill-switch/tenant/suspend",
        headers=admin_hdr,
        json={
            "node_id": "vault-node",
            "tenant_id": "tenant-alpha",
            "reason": "incident",
            "confirmation": "wrong phrase",
        },
    )
    assert bad_ks.status_code == 422

    # Valid Kill-Switch dispatches signed S2S POST and records operator_audit_log
    ok_ks = client.post(
        "/api/v1/kill-switch/tenant/suspend",
        headers=admin_hdr,
        json={
            "node_id": "vault-node",
            "tenant_id": "tenant-alpha",
            "reason": "compromised_key",
            "confirmation": "SUSPEND tenant-alpha",
            "crypto_shred": True,
        },
    )
    assert ok_ks.status_code == 200
    assert "/v1/tenants/tenant-alpha/suspend" in upstream_calls
    audit_recs = client.get("/api/v1/operator-audit", headers=admin_hdr).json()["records"]
    assert any(r["action"] == "KILL_SWITCH_TENANT_SUSPEND" and r["status"] == "SUCCEEDED" for r in audit_recs)

    # SafePolicyEditor blocks traversal, non-whitelisted keys, out-of-range, booleans
    with pytest.raises(PolicyEditError):
        agg.policy_editor.update_policy(
            principal=auth_mgr.authenticate_raw_token(admin_tok),
            policy_name="evil-policy",
            updates={"quarantine_risk_threshold": 50},
        )
    assert (
        client.post(
            "/api/v1/policies/rag-policy",
            headers=admin_hdr,
            json={"updates": {"blocked_domains": 1}},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/policies/rag-policy",
            headers=admin_hdr,
            json={"updates": {"quarantine_risk_threshold": 5}},
        ).status_code
        == 422
    )

    # Honest RESTART_REQUIRED when no reload_endpoint configured + .bak preserved
    pol_ok = client.post(
        "/api/v1/policies/rag-policy",
        headers=admin_hdr,
        json={"updates": {"quarantine_risk_threshold": 75}},
    )
    assert pol_ok.status_code == 200
    assert pol_ok.json()["reload_status"] == "RESTART_REQUIRED"
    assert policy_yaml.with_suffix(".yaml.bak").is_file()
    assert yaml.safe_load(policy_yaml.read_text(encoding="utf-8"))["quarantine_risk_threshold"] == 75
