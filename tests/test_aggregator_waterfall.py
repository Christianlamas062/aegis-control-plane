"""Tests for UTC ISO-8601 timestamp normalization, window_hours=0 (All time) & sentinel_state.db projection."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3

from fastapi.testclient import TestClient

from aegis_control_plane.aggregator import ControlPlaneAggregator
from aegis_control_plane.api import create_app
from aegis_control_plane.auth import AuthManager
from aegis_control_plane.config import RuntimeSecrets
from aegis_control_plane.mirror_store import SqliteMirrorStore
from aegis_control_plane.models import (
    ControlPlaneConfig,
    NodeConfig,
    SourceTelemetryEvent,
    TelemetryBatchIngestRequest,
)
from aegis_control_plane.sources import SqliteRoSource


def test_timestamp_normalization_and_window_hours_zero_all_time(tmp_path: Path) -> None:
    s2s_secret = "waterfall-test-s2s-secret-24b"
    admin_tok = "waterfall-test-admin-token-24b"
    state_db = tmp_path / "cp_state.db"

    now = datetime.now(timezone.utc)
    ts_offset = (now - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%S+00:00")
    ts_z = (now - timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    ts_naive = (now - timedelta(hours=4)).strftime("%Y-%m-%dT%H:%M:%S")
    ts_old = (now - timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%S+00:00")

    cfg = ControlPlaneConfig(
        state_db_path=str(state_db),
        nodes=[
            NodeConfig(
                node_id="edge-ts",
                component="aegis-action-firewall",
                mode="http_push",
                region="local",
            )
        ],
    )
    store = SqliteMirrorStore(state_db)
    agg = ControlPlaneAggregator(config=cfg, mirror_store=store, s2s_secret=s2s_secret)

    agg.ingest_pushed_batch(
        "edge-ts",
        TelemetryBatchIngestRequest(
            node_id="edge-ts",
            region="local",
            component="aegis-action-firewall",
            events=[
                SourceTelemetryEvent(
                    source_event_id=1,
                    trace_id="trc-iso-1",
                    tenant_id="tenant-alpha",
                    component="aegis-action-firewall",
                    stage="z3",
                    latency_ms=4.0,
                    status="COMMIT",
                    created_at=ts_offset,
                ),
                SourceTelemetryEvent(
                    source_event_id=2,
                    trace_id="trc-iso-2",
                    tenant_id="tenant-alpha",
                    component="aegis-action-firewall",
                    stage="z3",
                    latency_ms=5.0,
                    status="COMMIT",
                    created_at=ts_z,
                ),
                SourceTelemetryEvent(
                    source_event_id=3,
                    trace_id="trc-iso-3",
                    tenant_id="tenant-alpha",
                    component="aegis-action-firewall",
                    stage="z3",
                    latency_ms=6.0,
                    status="DENY",
                    created_at=ts_naive,
                ),
                SourceTelemetryEvent(
                    source_event_id=4,
                    trace_id="trc-iso-old",
                    tenant_id="tenant-alpha",
                    component="aegis-action-firewall",
                    stage="z3",
                    latency_ms=8.0,
                    status="COMMIT",
                    created_at=ts_old,
                ),
            ],
        ),
    )

    stored = store.query_events(window_hours=0)
    assert len(stored) == 4
    assert all(ev.created_at.endswith("Z") and len(ev.created_at) == 20 for ev in stored)

    snap_24h = agg.get_dashboard_snapshot(window_hours=24)
    snap_all = agg.get_dashboard_snapshot(window_hours=0)
    assert snap_24h["kpis"]["total_events"] == 3
    assert snap_all["kpis"]["window_hours"] == 0
    assert snap_all["kpis"]["total_events"] == 4

    client = TestClient(
        create_app(agg, AuthManager(RuntimeSecrets(admin_token=admin_tok, s2s_signing_secret=s2s_secret)))
    )
    hdrs = {"Authorization": f"Bearer {admin_tok}"}

    r24 = client.get("/api/v1/overview?window_hours=24", headers=hdrs).json()
    r0 = client.get("/api/v1/overview?window_hours=0", headers=hdrs).json()
    assert r24["kpis"]["total_events"] == 3
    assert r0["kpis"]["total_events"] == 4
    assert r0["kpis"]["window_hours"] == 0

    ui0 = client.get("/ui?window_hours=0", headers=hdrs)
    assert ui0.status_code == 200
    assert "All Time" in ui0.text


def test_sqlite_ro_projects_sentinel_seen_posts_with_rowid_cursor(tmp_path: Path) -> None:
    sentinel_db = tmp_path / "sentinel_state.db"
    conn = sqlite3.connect(str(sentinel_db))
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.executescript(
        """
        CREATE TABLE seen_posts (
            post_id TEXT PRIMARY KEY,
            subreddit TEXT NOT NULL,
            author TEXT NOT NULL,
            track TEXT NOT NULL,
            stage_reached TEXT NOT NULL,
            rejected_reason TEXT,
            llm_score INTEGER,
            created_utc REAL,
            processed_at TEXT NOT NULL
        );
        """
    )
    conn.execute(
        """
        INSERT INTO seen_posts VALUES
        ('1y6fokj', 'SaaS', 'alice', 'AEGIS_MCP', 'stage1_rejected', 'no_positive_keyword', NULL, 1795738836.0, '2026-11-27T00:21:03.220864+00:00'),
        ('1y6d0g0', 'LangChain', 'bob', 'PYTHON_B2B', 'alert_sent', NULL, 85, 1795730000.0, '2026-11-26T22:06:15.291182+00:00')
        """
    )
    conn.commit()
    conn.close()

    src = SqliteRoSource(
        NodeConfig(
            node_id="node-sentinel-local",
            component="reddit-sentinel",
            mode="sqlite_ro",
            region="local",
            db_path=str(sentinel_db),
        )
    )
    batch1 = src.pull_telemetry_since(0)
    assert len(batch1.events) == 2
    assert batch1.max_source_event_id == 2
    assert batch1.events[0].component == "reddit-sentinel"
    assert batch1.events[0].status == "FILTERED"
    assert batch1.events[1].status == "ALERT_SENT"
    assert batch1.events[1].created_at == "2026-11-26T22:06:15Z"

    # Incremental cursor strictly skips already mirrored rowids
    batch2 = src.pull_telemetry_since(batch1.max_source_event_id)
    assert batch2.events == []
    assert batch2.max_source_event_id == 2
