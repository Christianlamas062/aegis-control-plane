"""Tests for strict ?mode=ro SqliteRoSource, S2S HttpPullSource & MirrorStorePort idempotency."""

from __future__ import annotations

from pathlib import Path
import sqlite3

import httpx
import pytest

from aegis_control_plane.aggregator import ControlPlaneAggregator
from aegis_control_plane.auth import verify_s2s_headers
from aegis_control_plane.mirror_store import SqliteMirrorStore
from aegis_control_plane.models import (
    ControlPlaneConfig,
    NodeConfig,
    SourceTelemetryEvent,
    TelemetryBatchIngestRequest,
)
from aegis_control_plane.sources import HttpPullSource, SqliteRoSource


def test_sqlite_ro_enforces_readonly_refuses_enc_db_and_handles_missing(tmp_path: Path) -> None:
    enc_node = NodeConfig(
        node_id="vault-enc",
        component="aegis-tenant-vault",
        mode="sqlite_ro",
        db_path=str(tmp_path / "local_vault.enc.db"),
    )
    with pytest.raises(PermissionError):
        SqliteRoSource(enc_node)

    missing_src = SqliteRoSource(
        NodeConfig(
            node_id="missing-node",
            component="reddit-sentinel",
            mode="sqlite_ro",
            db_path=str(tmp_path / "does_not_exist.db"),
        )
    )
    health = missing_src.health_check()
    assert health.status == "OFFLINE"
    assert missing_src.pull_telemetry_since(0).events == []

    # Create valid WAL DB and verify SqliteRoSource cannot write through its read-only connection
    ro_db = tmp_path / "rag_ro_test.db"
    conn = sqlite3.connect(str(ro_db))
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute(
        """
        CREATE TABLE telemetry_events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            trace_id TEXT, tenant_id TEXT, component TEXT, stage TEXT,
            latency_ms REAL, tokens_used INTEGER, tokens_saved INTEGER,
            status TEXT, metadata_json TEXT, created_at TEXT
        )
        """
    )
    conn.execute(
        """
        INSERT INTO telemetry_events (
            trace_id, tenant_id, component, stage, latency_ms,
            tokens_used, tokens_saved, status, metadata_json, created_at
        ) VALUES ('trc-1', 't-a', 'aegis-rag-ingest', 'sanitizer', 5.5, 40, 200, 'ACTIVE', '{}', '2026-11-27T12:00:00Z')
        """
    )
    conn.commit()
    conn.close()

    src = SqliteRoSource(
        NodeConfig(
            node_id="rag-ro",
            component="aegis-rag-ingest",
            mode="sqlite_ro",
            db_path=str(ro_db),
        )
    )
    assert src.health_check().status == "ONLINE"
    batch = src.pull_telemetry_since(0)
    assert len(batch.events) == 1
    assert batch.events[0].tokens_saved == 200

    with src._open_ro() as ro_conn:
        with pytest.raises(sqlite3.OperationalError):
            ro_conn.execute("DELETE FROM telemetry_events")


def test_http_pull_s2s_and_mirror_idempotency_across_resync_and_push(tmp_path: Path) -> None:
    s2s_secret = "test-s2s-secret-minimum-24-chars"
    node_pull = NodeConfig(
        node_id="vault-remote",
        component="aegis-tenant-vault",
        mode="http_pull",
        region="eu-west-1",
        base_url="https://vault-remote.internal",
    )
    node_push = NodeConfig(
        node_id="fw-edge",
        component="aegis-action-firewall",
        mode="http_push",
        region="us-east-1",
    )

    def pull_handler(request: httpx.Request) -> httpx.Response:
        verified = verify_s2s_headers(
            request.headers, request.method, request.url.path, b"", s2s_secret
        )
        assert verified == "vault-remote"
        if request.url.path == "/health":
            return httpx.Response(200, json={"ok": True, "journal_mode": "wal"})
        if request.url.path == "/v1/telemetry/export":
            return httpx.Response(
                200,
                json={
                    "events": [
                        {
                            "source_event_id": 7,
                            "trace_id": "trc-idem-1",
                            "tenant_id": "t-a",
                            "component": "aegis-tenant-vault",
                            "stage": "checkout",
                            "latency_ms": 3.2,
                            "tokens_used": 0,
                            "tokens_saved": 0,
                            "status": "LEASE_ISSUED",
                            "metadata": {},
                            "created_at": "2026-11-27T12:00:01+00:00",
                        }
                    ],
                    "max_source_event_id": 7,
                },
            )
        return httpx.Response(404)

    store = SqliteMirrorStore(tmp_path / "cp_state.db")
    cfg = ControlPlaneConfig(state_db_path=str(tmp_path / "cp_state.db"), nodes=[node_pull, node_push])
    agg = ControlPlaneAggregator(
        config=cfg,
        mirror_store=store,
        s2s_secret=s2s_secret,
        transports_by_node={"vault-remote": httpx.MockTransport(pull_handler)},
    )

    # Pull sync once -> inserts 1; re-sync -> 0 duplicates
    s1 = agg.sync_all_nodes()
    s2 = agg.sync_all_nodes()
    assert s1["new_events"] == 1
    assert s2["new_events"] == 0
    assert store.get_cursor("vault-remote") == 7

    # Direct HttpPullSource check
    pull_src = HttpPullSource(node_pull, s2s_secret=s2s_secret, transport=httpx.MockTransport(pull_handler))
    assert pull_src.health_check().status == "ONLINE"

    # Push twice with same source_event_id -> only 1 inserted
    push_req = TelemetryBatchIngestRequest(
        node_id="fw-edge",
        region="us-east-1",
        component="aegis-action-firewall",
        events=[
            SourceTelemetryEvent(
                source_event_id=99,
                trace_id="trc-idem-1",
                tenant_id="t-a",
                component="aegis-action-firewall",
                stage="z3",
                latency_ms=4.0,
                tokens_used=0,
                tokens_saved=0,
                status="COMMIT",
                created_at="2026-11-27T12:00:02+00:00",
            )
        ],
    )
    p1 = agg.ingest_pushed_batch("fw-edge", push_req)
    p2 = agg.ingest_pushed_batch("fw-edge", push_req)
    assert p1["inserted"] == 1
    assert p2["inserted"] == 0
