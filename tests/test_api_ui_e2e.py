"""End-to-end API, Zero-CDN HTML, strict CSP header & SQLite WAL checks."""

from __future__ import annotations

from pathlib import Path
import re

from fastapi.testclient import TestClient

from aegis_control_plane.aggregator import ControlPlaneAggregator
from aegis_control_plane.api import STRICT_CSP_HEADER, create_app
from aegis_control_plane.auth import AuthManager
from aegis_control_plane.config import RuntimeSecrets
from aegis_control_plane.mirror_store import SqliteMirrorStore
from aegis_control_plane.models import (
    ControlPlaneConfig,
    NodeConfig,
    SourceTelemetryEvent,
    TelemetryBatchIngestRequest,
)


def test_ui_routes_strict_csp_zero_cdn_and_wal_mode(tmp_path: Path) -> None:
    s2s_secret = "ui-e2e-s2s-secret-minimum-24b"
    admin_tok = "ui-e2e-admin-token-minimum-24b"
    state_db = tmp_path / "control_plane_state.db"

    cfg = ControlPlaneConfig(
        state_db_path=str(state_db),
        nodes=[
            NodeConfig(
                node_id="edge-1",
                component="aegis-rag-ingest",
                mode="http_push",
                region="us-east-1",
            )
        ],
    )
    store = SqliteMirrorStore(state_db)
    assert store.get_journal_mode() == "wal"

    agg = ControlPlaneAggregator(config=cfg, mirror_store=store, s2s_secret=s2s_secret)
    agg.ingest_pushed_batch(
        "edge-1",
        TelemetryBatchIngestRequest(
            node_id="edge-1",
            region="us-east-1",
            component="aegis-rag-ingest",
            events=[
                SourceTelemetryEvent(
                    source_event_id=1,
                    trace_id="trace-ui-1",
                    tenant_id="tenant-alpha",
                    component="aegis-rag-ingest",
                    stage="sanitize",
                    latency_ms=11.0,
                    tokens_used=80,
                    tokens_saved=420,
                    status="ACTIVE",
                    created_at="2026-11-27T12:00:00+00:00",
                )
            ],
        ),
    )

    auth_mgr = AuthManager(
        RuntimeSecrets(admin_token=admin_tok, s2s_signing_secret=s2s_secret)
    )
    client = TestClient(create_app(agg, auth_mgr))

    assert client.get("/health").json()["wal_mode"] == "wal"
    assert client.get("/static/aegis.css").status_code == 200
    assert client.get("/static/aegis-partial.js").status_code == 200

    # Login via browser flow to exercise session cookie + CSRF meta tag + UI pages
    login_res = client.post("/login", data={"token": admin_tok}, follow_redirects=False)
    assert login_res.status_code == 303

    for route in (
        "/ui",
        "/ui/traces",
        "/ui/partials/kpi-cards",
        "/ui/partials/waterfall/trace-ui-1",
        "/ui/hitl",
        "/ui/tenants",
        "/ui/policies",
        "/login",
    ):
        resp = client.get(route)
        assert resp.status_code == 200, route
        assert resp.headers.get("content-security-policy") == STRICT_CSP_HEADER
        assert resp.headers.get("x-content-type-options") == "nosniff"
        assert not re.search(r"https?://", resp.text, re.IGNORECASE), route

    # Audit every template & static file on disk for Zero-CDN, zero inline script/style, zero innerHTML
    pkg_dir = Path(__file__).resolve().parents[1] / "src" / "aegis_control_plane"
    for asset in list((pkg_dir / "templates").rglob("*.html")) + list((pkg_dir / "static").rglob("*")):
        if not asset.is_file():
            continue
        text = asset.read_text(encoding="utf-8")
        assert not re.search(r"https?://", text, re.IGNORECASE), f"External URL in {asset}"
        assert "innerHTML" not in text, f"innerHTML found in {asset}"
        if asset.suffix == ".html":
            assert "<script>" not in text.lower(), f"Inline script in {asset}"
            assert " style=" not in text.lower(), f"Inline style attribute in {asset}"
