"""Tests for cross-node waterfalls, windowed KPIs, cache TTL, alert dedup & ForensicBundle."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3

import httpx

from aegis_control_plane.aggregator import ControlPlaneAggregator
from aegis_control_plane.alerts import InMemoryAlertSink
from aegis_control_plane.mirror_store import SqliteMirrorStore
from aegis_control_plane.models import (
    ControlPlaneConfig,
    NodeConfig,
    SourceTelemetryEvent,
    TelemetryBatchIngestRequest,
)


def test_multinode_waterfall_window_cache_alerts_and_forensic_bundle(tmp_path: Path) -> None:
    now = datetime.now(timezone.utc)
    t_recent_1 = (now - timedelta(minutes=10)).isoformat(timespec="milliseconds")
    t_recent_2 = (now - timedelta(minutes=9)).isoformat(timespec="milliseconds")
    t_recent_3 = (now - timedelta(minutes=8)).isoformat(timespec="milliseconds")
    t_old = (now - timedelta(hours=72)).isoformat(timespec="milliseconds")

    rag_db = tmp_path / "rag.db"
    conn = sqlite3.connect(str(rag_db))
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.executescript(
        """
        CREATE TABLE telemetry_events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            trace_id TEXT, tenant_id TEXT, component TEXT, stage TEXT,
            latency_ms REAL, tokens_used INTEGER, tokens_saved INTEGER,
            status TEXT, metadata_json TEXT, created_at TEXT
        );
        """
    )
    conn.execute(
        """
        INSERT INTO telemetry_events (
            trace_id, tenant_id, component, stage, latency_ms,
            tokens_used, tokens_saved, status, metadata_json, created_at
        ) VALUES
        ('trace-corr-1', 't-acme', 'aegis-rag-ingest', 'dom_sanitizer', 22.5, 100, 900, 'QUARANTINED', '{}', ?),
        ('trace-ancient', 't-acme', 'aegis-rag-ingest', 'old_stage', 10.0, 50, 50, 'ACTIVE', '{}', ?)
        """,
        (t_recent_1, t_old),
    )
    conn.commit()
    conn.close()

    s2s_secret = "multinode-s2s-secret-24plus-chars"

    def eu_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/health":
            return httpx.Response(200, json={"ok": True, "journal_mode": "wal"})
        if request.url.path == "/v1/telemetry/export":
            return httpx.Response(
                200,
                json={
                    "events": [
                        {
                            "source_event_id": 5,
                            "trace_id": "trace-corr-1",
                            "tenant_id": "t-acme",
                            "component": "aegis-tenant-vault",
                            "stage": "biba_ratchet_gate",
                            "latency_ms": 4.5,
                            "tokens_used": 0,
                            "tokens_saved": 0,
                            "status": "BLOCKED_BIBA_RATCHET_REPLAY",
                            "metadata": {},
                            "created_at": t_recent_2,
                        }
                    ],
                    "max_source_event_id": 5,
                },
            )
        if request.url.path == "/v1/watermarks":
            return httpx.Response(
                200,
                json={
                    "watermarks": [
                        {
                            "trace_id": "trace-corr-1",
                            "tenant_id": "t-acme",
                            "min_biba_integrity": "LOW",
                            "trust_level": "UNTRUSTED_WEB",
                            "reason": "rag_quarantined",
                            "updated_at": t_recent_2,
                        }
                    ]
                },
            )
        return httpx.Response(404)

    cfg = ControlPlaneConfig(
        state_db_path=str(tmp_path / "cp.db"),
        cache_ttl_seconds=10.0,
        nodes=[
            NodeConfig(
                node_id="rag-local",
                component="aegis-rag-ingest",
                mode="sqlite_ro",
                region="local",
                db_path=str(rag_db),
            ),
            NodeConfig(
                node_id="vault-eu",
                component="aegis-tenant-vault",
                mode="http_pull",
                region="eu-west-1",
                base_url="https://vault.eu.internal",
            ),
            NodeConfig(
                node_id="fw-us",
                component="aegis-action-firewall",
                mode="http_push",
                region="us-east-1",
            ),
        ],
    )
    alert_sink = InMemoryAlertSink()
    store = SqliteMirrorStore(tmp_path / "cp.db")
    agg = ControlPlaneAggregator(
        config=cfg,
        mirror_store=store,
        s2s_secret=s2s_secret,
        alert_sink=alert_sink,
        transports_by_node={"vault-eu": httpx.MockTransport(eu_handler)},
    )

    agg.sync_all_nodes()
    agg.ingest_pushed_batch(
        "fw-us",
        TelemetryBatchIngestRequest(
            node_id="fw-us",
            region="us-east-1",
            component="aegis-action-firewall",
            events=[
                SourceTelemetryEvent(
                    source_event_id=12,
                    trace_id="trace-corr-1",
                    tenant_id="t-acme",
                    component="aegis-action-firewall",
                    stage="z3_smt",
                    latency_ms=6.0,
                    tokens_used=0,
                    tokens_saved=0,
                    status="DENY",
                    created_at=t_recent_3,
                )
            ],
        ),
    )

    # Correlated waterfall spans 3 nodes & 3 regions
    wf = agg.get_trace_waterfall("trace-corr-1")
    assert wf is not None
    assert len(wf.spans) == 3
    assert [s.region for s in wf.spans] == ["local", "eu-west-1", "us-east-1"]
    assert wf.bottleneck_node == "rag-local"
    assert wf.bottleneck_stage == "dom_sanitizer"
    assert wf.total_tokens_saved == 900
    assert wf.taint_watermark is not None
    assert wf.taint_watermark["min_biba_integrity"] == "LOW"

    # Window filtering excludes 72h-old event in 24h KPIs, includes it in 120h window
    snap_24 = agg.get_dashboard_snapshot(window_hours=24)
    snap_120 = agg.get_dashboard_snapshot(window_hours=120)
    assert snap_24["kpis"]["total_events"] == 3
    assert snap_120["kpis"]["total_events"] == 4

    # Alert deduplication ensures exactly 2 unique alerts dispatched even after re-sync
    assert len(alert_sink.alerts) == 2
    agg.sync_all_nodes()
    assert len(alert_sink.alerts) == 2

    # Forensic bundle signature & tamper resistance
    bundle = agg.export_forensic_bundle("trace-corr-1")
    assert bundle is not None
    assert agg.verify_forensic_bundle(bundle) is True
    tampered = bundle.model_copy(update={"trace_id": "trace-other"})
    assert agg.verify_forensic_bundle(tampered) is False
