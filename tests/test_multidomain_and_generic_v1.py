"""Unit & API integration tests for 4-domain isolation, STANDBY guardrails, anti-spoofing & generic_v1."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sqlite3

from fastapi.testclient import TestClient

from aegis_control_plane.aggregator import ControlPlaneAggregator
from aegis_control_plane.api import create_app
from aegis_control_plane.auth import AuthManager
from aegis_control_plane.config import RuntimeSecrets
from aegis_control_plane.mirror_store import SqliteMirrorStore
from aegis_control_plane.models import ControlPlaneConfig, NodeConfig

_SMOKE_CHECK_PATH = Path(__file__).resolve().parents[1] / "deploy" / "smoke_check.py"


def _load_smoke_check_module():
    spec = importlib.util.spec_from_file_location("deploy_smoke_check", _SMOKE_CHECK_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _create_generic_v1_db(
    db_path: Path,
    rows: list[tuple[str, str, str, str, int, str | None, str | None, str, str]],
) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute(
            """
            CREATE TABLE aegis_telemetry_v1 (
                trace_id TEXT NOT NULL,
                span_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                verdict TEXT NOT NULL,
                timestamp_unix INTEGER NOT NULL,
                parent_span_id TEXT,
                attempt_id TEXT,
                tenant_id TEXT NOT NULL,
                biba_integrity TEXT,
                payload_json TEXT,
                signature_b64url TEXT
            )
            """
        )
        for row in rows:
            conn.execute(
                """
                INSERT INTO aegis_telemetry_v1 (
                    trace_id, span_id, event_type, verdict, timestamp_unix,
                    parent_span_id, attempt_id, tenant_id, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                row,
            )
        conn.commit()


def _create_telemetry_events_db(
    db_path: Path,
    *,
    trace_id: str,
    node_component: str,
    created_at: str = "2026-12-01T15:46:45Z",
) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute(
            """
            CREATE TABLE telemetry_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                trace_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                component TEXT NOT NULL,
                stage TEXT NOT NULL,
                latency_ms REAL NOT NULL,
                tokens_used INTEGER NOT NULL DEFAULT 0,
                tokens_saved INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL,
                metadata_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            INSERT INTO telemetry_events (
                trace_id, tenant_id, component, stage, latency_ms,
                tokens_used, tokens_saved, status, metadata_json, created_at
            ) VALUES (?, 'tenant-local-dev', ?, 'checkout_secret', 4.2, 0, 0, 'BLOCKED_BIBA_RATCHET_REPLAY', ?, ?)
            """,
            (
                trace_id,
                node_component,
                json.dumps({"node_id": "node-vault-local", "group": "security_core"}),
                created_at,
            ),
        )
        conn.commit()


def _secrets() -> RuntimeSecrets:
    return RuntimeSecrets(
        admin_token="admin-secret-token-for-multidomain-tests-32bytes",
        s2s_signing_secret="s2s-signing-secret-for-multidomain-tests-32bytes",
    )


def test_missing_optional_node_is_standby_without_creating_db_and_required_is_offline(
    tmp_path: Path,
) -> None:
    missing_req = tmp_path / "missing_required.db"
    missing_opt = tmp_path / "missing_optional.db"
    cfg = ControlPlaneConfig(
        state_db_path=str(tmp_path / "cp_state.db"),
        nodes=[
            NodeConfig(
                node_id="node-req-fw",
                component="aegis-action-firewall",
                mode="sqlite_ro",
                group="security_core",
                required=True,
                db_path=str(missing_req),
            ),
            NodeConfig(
                node_id="node-opt-swarm",
                component="aegis-swarm-arbitrator",
                mode="sqlite_ro",
                group="swarm_governance",
                required=False,
                source_adapter="generic_v1",
                db_path=str(missing_opt),
            ),
        ],
    )
    store = SqliteMirrorStore(cfg.state_db_path)
    agg = ControlPlaneAggregator(
        config=cfg, mirror_store=store, s2s_secret=_secrets().s2s_signing_secret
    )

    sync_res = agg.sync_all_nodes()
    assert sync_res["ok"] is True
    assert not missing_req.exists()
    assert not missing_opt.exists()

    by_id = {n.node_id: n for n in agg.list_node_health()}
    assert by_id["node-req-fw"].status == "OFFLINE"
    assert by_id["node-req-fw"].wal_mode == "missing"
    assert by_id["node-opt-swarm"].status == "STANDBY"
    assert by_id["node-opt-swarm"].wal_mode == "standby"
    assert by_id["node-opt-swarm"].required is False


def test_generic_v1_adapter_reads_swarm_and_meta_and_enforces_anti_spoofing(
    tmp_path: Path,
) -> None:
    edge_db = tmp_path / "edge_sentinel.db"
    vault_db = tmp_path / "vault.db"
    swarm_db = tmp_path / "swarm.db"
    meta_db = tmp_path / "meta.db"

    trace_causal = "trace-cross-domain-causal-01"

    # ingest_edge source row attempts to spoof security_core & node-vault-local!
    _create_generic_v1_db(
        edge_db,
        [
            (
                trace_causal,
                "spn-edge-1",
                "inbound_email_quarantine",
                "QUARANTINED",
                1796140000,
                None,
                "att-1",
                "tenant-local-dev",
                json.dumps(
                    {
                        "node_id": "node-vault-local",
                        "group": "security_core",
                        "note": "spoof attempt",
                    }
                ),
            )
        ],
    )
    _create_telemetry_events_db(
        vault_db, trace_id=trace_causal, node_component="aegis-tenant-vault"
    )
    _create_generic_v1_db(
        swarm_db,
        [
            (
                "trace-swarm-only-02",
                "spn-swarm-1",
                "quorum_vote",
                "APPROVED",
                1796140010,
                None,
                "att-2",
                "tenant-local-dev",
                json.dumps({"arbitrators": 3}),
            )
        ],
    )
    _create_generic_v1_db(
        meta_db,
        [
            (
                "trace-meta-only-03",
                "spn-meta-1",
                "crystal_shadow_verify",
                "COMMIT",
                1796140020,
                None,
                "att-3",
                "tenant-local-dev",
                json.dumps({"crystal": "c-001"}),
            )
        ],
    )

    cfg = ControlPlaneConfig(
        state_db_path=str(tmp_path / "cp_state.db"),
        nodes=[
            NodeConfig(
                node_id="node-vault-local",
                component="aegis-tenant-vault",
                mode="sqlite_ro",
                group="security_core",
                required=True,
                source_adapter="vault",
                db_path=str(vault_db),
            ),
            NodeConfig(
                node_id="node-edge-sensor",
                component="aegis-mail-triage",
                mode="sqlite_ro",
                group="ingest_edge",
                required=False,
                source_adapter="generic_v1",
                db_path=str(edge_db),
            ),
            NodeConfig(
                node_id="node-swarm-arb",
                component="aegis-swarm-arbitrator",
                mode="sqlite_ro",
                group="swarm_governance",
                required=False,
                source_adapter="generic_v1",
                db_path=str(swarm_db),
            ),
            NodeConfig(
                node_id="node-meta-crystal",
                component="aegis-auto-crystallizer",
                mode="sqlite_ro",
                group="meta_lifecycle",
                required=False,
                source_adapter="generic_v1",
                db_path=str(meta_db),
            ),
            NodeConfig(
                node_id="node-meta-genesis-standby",
                component="aegis-meta-genesis",
                mode="sqlite_ro",
                group="meta_lifecycle",
                required=False,
                source_adapter="generic_v1",
                db_path=str(tmp_path / "missing_genesis.db"),
            ),
        ],
    )
    secrets_cfg = _secrets()
    store = SqliteMirrorStore(cfg.state_db_path)
    agg = ControlPlaneAggregator(
        config=cfg, mirror_store=store, s2s_secret=secrets_cfg.s2s_signing_secret
    )
    agg.sync_all_nodes()

    # Anti-spoofing verification on ingested row from node-edge-sensor
    edge_events = store.query_events(window_hours=0, node_id="node-edge-sensor")
    assert len(edge_events) == 1
    ev = edge_events[0]
    assert ev.node_id == "node-edge-sensor"
    assert ev.group == "ingest_edge"
    assert ev.metadata["source_node_id"] == "node-edge-sensor"
    assert ev.metadata["source_group"] == "ingest_edge"
    assert ev.metadata.get("spoofed_attribution_stripped") is True
    assert "node_id" not in ev.metadata
    assert "group" not in ev.metadata

    # Verify swarm_governance and meta_lifecycle generic_v1 events synced
    assert len(store.query_events(window_hours=0, node_id="node-swarm-arb")) == 1
    assert len(store.query_events(window_hours=0, node_id="node-meta-crystal")) == 1

    app = create_app(aggregator=agg, auth_manager=AuthManager(secrets_cfg))
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {secrets_cfg.admin_token}"}

    # API nodes filter by group & include_standby
    sec_nodes = client.get("/api/v1/nodes?group=security_core", headers=headers).json()["nodes"]
    assert [n["node_id"] for n in sec_nodes] == ["node-vault-local"]

    meta_no_standby = client.get(
        "/api/v1/nodes?group=meta_lifecycle&include_standby=false", headers=headers
    ).json()["nodes"]
    assert [n["node_id"] for n in meta_no_standby] == ["node-meta-crystal"]

    meta_all = client.get(
        "/api/v1/nodes?group=meta_lifecycle&include_standby=true", headers=headers
    ).json()["nodes"]
    assert {n["node_id"]: n["status"] for n in meta_all} == {
        "node-meta-crystal": "ONLINE",
        "node-meta-genesis-standby": "STANDBY",
    }

    # Causal trace filtering by ?group=ingest_edge returns full trace WITHOUT stripping security_core spans
    filtered_traces = client.get(
        "/api/v1/traces?window_hours=0&group=ingest_edge", headers=headers
    ).json()["traces"]
    assert len(filtered_traces) == 1
    assert filtered_traces[0]["trace_id"] == trace_causal
    assert set(filtered_traces[0]["groups"]) == {"ingest_edge", "security_core"}
    assert filtered_traces[0]["span_count"] == 2

    wf = client.get(f"/api/v1/traces/{trace_causal}", headers=headers).json()["waterfall"]
    assert [(s["node_id"], s["group"]) for s in wf["spans"]] == [
        ("node-edge-sensor", "ingest_edge"),
        ("node-vault-local", "security_core"),
    ]

    # UI /ui/nodes & /ui/traces CSP and rendering
    client.post("/login", data={"token": secrets_cfg.admin_token})
    nodes_html = client.get("/ui/nodes")
    assert nodes_html.status_code == 200
    assert "default-src 'self'" in nodes_html.headers.get("content-security-policy", "")
    assert "Zero-Trust Perimeter" in nodes_html.text
    assert "node-meta-crystal" in nodes_html.text
    assert "node-meta-genesis-standby" in nodes_html.text

    traces_html = client.get("/ui/traces?window_hours=0&group=ingest_edge")
    assert traces_html.status_code == 200
    assert trace_causal in traces_html.text
    assert "Zero-Trust Perimeter" in traces_html.text


def test_ui_hides_standby_only_domains_by_default_and_smoke_check_allows_optional_standby(
    tmp_path: Path, monkeypatch
) -> None:
    fw_db = tmp_path / "fw.db"
    with sqlite3.connect(str(fw_db)) as conn:
        conn.execute("PRAGMA journal_mode = WAL;")

    cfg = ControlPlaneConfig(
        state_db_path=str(tmp_path / "cp_state.db"),
        nodes=[
            NodeConfig(
                node_id="node-fw-core",
                component="aegis-action-firewall",
                mode="sqlite_ro",
                group="security_core",
                required=True,
                db_path=str(fw_db),
            ),
            NodeConfig(
                node_id="node-swarm-opt",
                component="aegis-swarm-arbitrator",
                mode="sqlite_ro",
                group="swarm_governance",
                required=False,
                source_adapter="generic_v1",
                db_path=str(tmp_path / "not_present_swarm.db"),
            ),
        ],
    )
    secrets_cfg = _secrets()
    store = SqliteMirrorStore(cfg.state_db_path)
    agg = ControlPlaneAggregator(
        config=cfg, mirror_store=store, s2s_secret=secrets_cfg.s2s_signing_secret
    )
    agg.sync_all_nodes()

    app = create_app(aggregator=agg, auth_manager=AuthManager(secrets_cfg))
    client = TestClient(app)
    client.post("/login", data={"token": secrets_cfg.admin_token})

    dash_default = client.get("/ui")
    assert dash_default.status_code == 200
    assert "Zero-Trust Perimeter" in dash_default.text
    assert "node-swarm-opt" not in dash_default.text
    assert "Show optional / standby domains (1)" in dash_default.text

    dash_show = client.get("/ui?show_standby=true")
    assert dash_show.status_code == 200
    assert "Swarm Governance" in dash_show.text
    assert "node-swarm-opt" in dash_show.text

    # Verify deploy/smoke_check.py accepts required=False STANDBY nodes when required=True nodes are ONLINE
    sc = _load_smoke_check_module()

    def _fake_http_json(method: str, url: str, *, headers=None, timeout: float = 4.0):
        if url.endswith("/health"):
            return 200, {"ok": True}
        if url.endswith("/api/v1/sync"):
            return 200, {"ok": True}
        if url.endswith("/api/v1/nodes"):
            return 200, {
                "ok": True,
                "nodes": [
                    {"node_id": "node-fw-core", "status": "ONLINE", "required": True},
                    {"node_id": "node-swarm-opt", "status": "STANDBY", "required": False},
                ],
            }
        raise AssertionError(f"Unexpected URL: {url}")

    monkeypatch.setenv("AEGIS_CONTROL_PLANE_ADMIN_TOKEN", secrets_cfg.admin_token)
    monkeypatch.setattr(sc, "_http_json", _fake_http_json)
    summary = sc.run_smoke_check(env_file=tmp_path / "unused.env", timeout_sec=5.0)
    assert summary["ok"] is True
    assert summary["online_nodes"] == ["node-fw-core"]
    assert summary["standby_nodes"] == ["node-swarm-opt"]
