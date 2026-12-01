"""Strict `?mode=ro` + `PRAGMA query_only=ON` SQLite reader across all local Aegis ledgers."""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterator

from aegis_control_plane.models import (
    DOMAIN_DISPLAY_NAMES,
    NodeConfig,
    NodeHealth,
    SourceTelemetryBatch,
    SourceTelemetryEvent,
    TenantOverview,
    UnifiedHitlItem,
)


def _norm_ts(raw: Any) -> str:
    if isinstance(raw, (int, float)) and raw > 1_000_000_000_000:
        return datetime.fromtimestamp(float(raw) / 1000.0, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    if isinstance(raw, (int, float)) and raw > 1_000_000_000:
        return datetime.fromtimestamp(float(raw), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    s = str(raw or "").strip()
    if s:
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                dt = dt.astimezone(timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class SqliteRoSource:
    """Strictly read-only SQLite source tolerant of missing files, tables, or columns."""

    def __init__(self, node: NodeConfig) -> None:
        if not node.db_path:
            raise ValueError(f"SqliteRoSource requires db_path for {node.node_id!r}")
        self.node = node
        self.db_path = Path(node.db_path)
        if self.db_path.name.lower().endswith(".enc.db"):
            raise PermissionError(
                f"Control Plane strictly refuses opening encrypted vault DBs: {self.db_path.name}"
            )

    @contextlib.contextmanager
    def _open_ro(self) -> Iterator[sqlite3.Connection]:
        resolved = self.db_path.resolve().as_posix()
        try:
            conn = sqlite3.connect(f"file:{resolved}?mode=ro", uri=True, timeout=2.0)
            conn.execute("PRAGMA query_only = ON;")
        except sqlite3.OperationalError:
            conn = sqlite3.connect(f"file:{resolved}?mode=ro&immutable=1", uri=True, timeout=2.0)
            conn.execute("PRAGMA query_only = ON;")
        conn.row_factory = sqlite3.Row
        try:
            yield conn
        finally:
            conn.close()

    @staticmethod
    def _table_names(conn: sqlite3.Connection) -> set[str]:
        return {
            str(r[0])
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table', 'view')"
            ).fetchall()
        }

    @staticmethod
    def _table_cols(conn: sqlite3.Connection, table: str) -> set[str]:
        return {str(r[1]) for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}

    def _display_group(self) -> str:
        return self.node.display_group or DOMAIN_DISPLAY_NAMES.get(
            self.node.group, self.node.group
        )

    def _sanitize_event_metadata(self, raw_meta: Any) -> dict[str, Any]:
        """Strip spoofed attribution keys and pin authoritative `node_id` and `group`."""
        meta: dict[str, Any] = dict(raw_meta) if isinstance(raw_meta, dict) else {}
        spoofed = False
        for key in ("node_id", "group", "node_group", "source_node_id", "source_group"):
            if key in meta:
                val = str(meta.pop(key) or "").strip()
                if key in {"node_id", "source_node_id"} and val and val != self.node.node_id:
                    spoofed = True
                if key in {"group", "node_group", "source_group"} and val and val != self.node.group:
                    spoofed = True
        if spoofed:
            meta["spoofed_attribution_stripped"] = True
        meta["source_node_id"] = self.node.node_id
        meta["source_group"] = self.node.group
        return meta

    def health_check(self) -> NodeHealth:
        """Probe SQLite ledger readability and WAL mode without creating or modifying files."""
        display_group = self._display_group()
        if not self.db_path.is_file():
            if not self.node.required:
                return NodeHealth(
                    node_id=self.node.node_id,
                    component=self.node.component,
                    mode=self.node.mode,
                    region=self.node.region,
                    group=self.node.group,
                    display_group=display_group,
                    description=self.node.description,
                    required=False,
                    status="STANDBY",
                    wal_mode="standby",
                    last_error=None,
                )
            return NodeHealth(
                node_id=self.node.node_id,
                component=self.node.component,
                mode=self.node.mode,
                region=self.node.region,
                group=self.node.group,
                display_group=display_group,
                description=self.node.description,
                required=True,
                status="OFFLINE",
                wal_mode="missing",
                last_error="Ledger database file not found",
            )
        try:
            with self._open_ro() as conn:
                mode_row = conn.execute("PRAGMA journal_mode;").fetchone()
                wal_mode = str(mode_row[0]).lower() if mode_row else "unknown"
            return NodeHealth(
                node_id=self.node.node_id,
                component=self.node.component,
                mode=self.node.mode,
                region=self.node.region,
                group=self.node.group,
                display_group=display_group,
                description=self.node.description,
                required=self.node.required,
                status="ONLINE",
                wal_mode=wal_mode,
            )
        except Exception as exc:
            return NodeHealth(
                node_id=self.node.node_id,
                component=self.node.component,
                mode=self.node.mode,
                region=self.node.region,
                group=self.node.group,
                display_group=display_group,
                description=self.node.description,
                required=self.node.required,
                status="DEGRADED",
                wal_mode="error",
                last_error=str(exc)[:200],
            )

    def _pull_generic_v1(
        self, conn: sqlite3.Connection, since_event_id: int, safe_limit: int
    ) -> tuple[list[SourceTelemetryEvent], int]:
        """Read standard `aegis_telemetry_v1` table or view with anti-spoofing source binding."""
        cols = self._table_cols(conn, "aegis_telemetry_v1")
        required_cols = {"trace_id", "span_id", "event_type", "verdict", "timestamp_unix"}
        if not required_cols.issubset(cols):
            return [], since_event_id

        use_rowid = True
        try:
            rows = conn.execute(
                "SELECT rowid AS _aegis_eid, * FROM aegis_telemetry_v1 WHERE rowid > ? ORDER BY rowid ASC LIMIT ?",
                (since_event_id, safe_limit),
            ).fetchall()
        except sqlite3.OperationalError:
            use_rowid = False
            rows = conn.execute(
                "SELECT * FROM aegis_telemetry_v1 ORDER BY timestamp_unix ASC LIMIT ? OFFSET ?",
                (safe_limit, max(0, int(since_event_id))),
            ).fetchall()

        events: list[SourceTelemetryEvent] = []
        max_id = int(since_event_id)
        for offset_idx, r in enumerate(rows, start=1):
            eid = int(r["_aegis_eid"]) if use_rowid else (int(since_event_id) + offset_idx)
            raw_payload = (
                json.loads(str(r["payload_json"] or "{}"))
                if "payload_json" in cols and r["payload_json"]
                else {}
            )
            row_keys = set(cols)
            meta = self._sanitize_event_metadata(raw_payload)
            meta["span_id"] = str(r["span_id"])
            if "node_id" in row_keys and r["node_id"] and str(r["node_id"]) != self.node.node_id:
                meta["spoofed_attribution_stripped"] = True
            if "group" in row_keys and r["group"] and str(r["group"]) != self.node.group:
                meta["spoofed_attribution_stripped"] = True
            for opt_key in ("parent_span_id", "attempt_id", "biba_integrity", "signature_b64url"):
                if opt_key in row_keys and r[opt_key] is not None:
                    meta[opt_key] = r[opt_key]

            lat_ms = (
                float(r["latency_ms"] or 0.0)
                if "latency_ms" in row_keys and r["latency_ms"] is not None
                else 0.0
            )
            tok_used = (
                int(r["tokens_used"] or 0)
                if "tokens_used" in row_keys and r["tokens_used"] is not None
                else 0
            )
            tok_saved = (
                int(r["tokens_saved"] or 0)
                if "tokens_saved" in row_keys and r["tokens_saved"] is not None
                else 0
            )
            tenant_val = (
                str(r["tenant_id"]).strip()
                if "tenant_id" in row_keys and r["tenant_id"]
                else "default"
            )
            events.append(
                SourceTelemetryEvent(
                    source_event_id=eid,
                    trace_id=str(r["trace_id"]),
                    tenant_id=tenant_val or "default",
                    component=self.node.component,
                    stage=str(r["event_type"]),
                    latency_ms=max(0.0, lat_ms),
                    tokens_used=max(0, tok_used),
                    tokens_saved=max(0, tok_saved),
                    status=str(r["verdict"]),
                    metadata=meta,
                    created_at=_norm_ts(r["timestamp_unix"]),
                )
            )
            max_id = max(max_id, eid)
        return events, max_id

    def pull_telemetry_since(
        self, since_event_id: int, limit: int = 500
    ) -> SourceTelemetryBatch:
        """Introspect local ledger schema and normalize telemetry strictly read-only."""
        if not self.db_path.is_file():
            return SourceTelemetryBatch(events=[], max_source_event_id=since_event_id)

        safe_limit = max(1, min(int(limit), 2000))
        events: list[SourceTelemetryEvent] = []
        max_id = int(since_event_id)
        adapter = self.node.source_adapter

        try:
            with self._open_ro() as conn:
                tables = self._table_names(conn)

                if adapter == "generic_v1":
                    if "aegis_telemetry_v1" in tables:
                        events, max_id = self._pull_generic_v1(conn, since_event_id, safe_limit)
                elif adapter in {"rag", "vault"} and "telemetry_events" in tables:
                    cols = self._table_cols(conn, "telemetry_events")
                    rows = conn.execute(
                        "SELECT * FROM telemetry_events WHERE event_id > ? ORDER BY event_id ASC LIMIT ?",
                        (since_event_id, safe_limit),
                    ).fetchall()
                    for r in rows:
                        eid = int(r["event_id"])
                        raw_meta = json.loads(str(r["metadata_json"] or "{}")) if "metadata_json" in cols else {}
                        events.append(
                            SourceTelemetryEvent(
                                source_event_id=eid,
                                trace_id=str(r["trace_id"]),
                                tenant_id=str(r["tenant_id"]),
                                component=self.node.component,
                                stage=str(r["stage"]) if "stage" in cols else "event",
                                latency_ms=float(r["latency_ms"] or 0.0),
                                tokens_used=int(r["tokens_used"] or 0),
                                tokens_saved=int(r["tokens_saved"] or 0) if "tokens_saved" in cols else 0,
                                status=str(r["status"]),
                                metadata=self._sanitize_event_metadata(raw_meta),
                                created_at=_norm_ts(r["created_at"]),
                            )
                        )
                        max_id = max(max_id, eid)
                elif adapter == "firewall" and "aegis_audit_events" in tables:
                    rows = conn.execute(
                        "SELECT * FROM aegis_audit_events WHERE seq_no > ? ORDER BY seq_no ASC LIMIT ?",
                        (since_event_id, safe_limit),
                    ).fetchall()
                    for r in rows:
                        seq_no = int(r["seq_no"])
                        payload = json.loads(str(r["sanitized_payload_json"] or "{}"))
                        reasons = json.loads(str(r["z3_reason_codes_json"] or "[]"))
                        trace_id = str(payload.get("trace_id") or r["session_id"])
                        tenant_id = str(payload.get("tenant_id") or "default")
                        events.append(
                            SourceTelemetryEvent(
                                source_event_id=seq_no,
                                trace_id=trace_id,
                                tenant_id=tenant_id,
                                component=str(r["source_product"] or self.node.component),
                                stage=f"{r['action_domain']}:{r['resource_target']}",
                                latency_ms=float(r["solver_latency_ms"] or 0.0),
                                tokens_used=0,
                                tokens_saved=0,
                                status=str(r["z3_verdict"]),
                                metadata=self._sanitize_event_metadata(
                                    {
                                        "session_id": str(r["session_id"]),
                                        "tainted_input": bool(r["tainted_input"]),
                                        "reason_codes": reasons,
                                    }
                                ),
                                created_at=_norm_ts(r["created_at_ms"]),
                            )
                        )
                        max_id = max(max_id, seq_no)
                elif "aegis_telemetry_v1" in tables:
                    events, max_id = self._pull_generic_v1(conn, since_event_id, safe_limit)
                elif "telemetry_events" in tables:
                    cols = self._table_cols(conn, "telemetry_events")
                    rows = conn.execute(
                        "SELECT * FROM telemetry_events WHERE event_id > ? ORDER BY event_id ASC LIMIT ?",
                        (since_event_id, safe_limit),
                    ).fetchall()
                    for r in rows:
                        eid = int(r["event_id"])
                        raw_meta = json.loads(str(r["metadata_json"] or "{}")) if "metadata_json" in cols else {}
                        events.append(
                            SourceTelemetryEvent(
                                source_event_id=eid,
                                trace_id=str(r["trace_id"]),
                                tenant_id=str(r["tenant_id"]),
                                component=str(r["component"]),
                                stage=str(r["stage"]) if "stage" in cols else "event",
                                latency_ms=float(r["latency_ms"] or 0.0),
                                tokens_used=int(r["tokens_used"] or 0),
                                tokens_saved=int(r["tokens_saved"] or 0) if "tokens_saved" in cols else 0,
                                status=str(r["status"]),
                                metadata=self._sanitize_event_metadata(raw_meta),
                                created_at=_norm_ts(r["created_at"]),
                            )
                        )
                        max_id = max(max_id, eid)

                elif "aegis_audit_events" in tables:
                    rows = conn.execute(
                        "SELECT * FROM aegis_audit_events WHERE seq_no > ? ORDER BY seq_no ASC LIMIT ?",
                        (since_event_id, safe_limit),
                    ).fetchall()
                    for r in rows:
                        seq_no = int(r["seq_no"])
                        payload = json.loads(str(r["sanitized_payload_json"] or "{}"))
                        reasons = json.loads(str(r["z3_reason_codes_json"] or "[]"))
                        trace_id = str(payload.get("trace_id") or r["session_id"])
                        tenant_id = str(payload.get("tenant_id") or "default")
                        events.append(
                            SourceTelemetryEvent(
                                source_event_id=seq_no,
                                trace_id=trace_id,
                                tenant_id=tenant_id,
                                component=str(r["source_product"] or self.node.component),
                                stage=f"{r['action_domain']}:{r['resource_target']}",
                                latency_ms=float(r["solver_latency_ms"] or 0.0),
                                tokens_used=0,
                                tokens_saved=0,
                                status=str(r["z3_verdict"]),
                                metadata=self._sanitize_event_metadata(
                                    {
                                        "session_id": str(r["session_id"]),
                                        "tainted_input": bool(r["tainted_input"]),
                                        "reason_codes": reasons,
                                    }
                                ),
                                created_at=_norm_ts(r["created_at_ms"]),
                            )
                        )
                        max_id = max(max_id, seq_no)

                elif "audit_ledger" in tables:
                    rows = conn.execute(
                        "SELECT * FROM audit_ledger WHERE id > ? ORDER BY id ASC LIMIT ?",
                        (since_event_id, safe_limit),
                    ).fetchall()
                    for r in rows:
                        eid = int(r["id"])
                        verdicts = json.loads(str(r["verdicts_json"] or "[]"))
                        first_v = verdicts[0] if verdicts and isinstance(verdicts[0], dict) else {}
                        events.append(
                            SourceTelemetryEvent(
                                source_event_id=eid,
                                trace_id=str(r["session_id"]),
                                tenant_id="default",
                                component=self.node.component,
                                stage="mail_triage",
                                latency_ms=float(first_v.get("solver_latency_ms", 0.0) or 0.0),
                                tokens_used=0,
                                tokens_saved=0,
                                status=str(first_v.get("decision", "COMMIT")),
                                metadata=self._sanitize_event_metadata({"proposal_id": first_v.get("proposal_id")}),
                                created_at=_norm_ts(r["created_at"]),
                            )
                        )
                        max_id = max(max_id, eid)

                elif "seen_posts" in tables:
                    cols = self._table_cols(conn, "seen_posts")
                    rows = conn.execute(
                        "SELECT rowid, * FROM seen_posts WHERE rowid > ? ORDER BY rowid ASC LIMIT ?",
                        (since_event_id, safe_limit),
                    ).fetchall()
                    for r in rows:
                        rid = int(r["rowid"])
                        post_id = str(r["post_id"]) if "post_id" in cols else str(rid)
                        track = str(r["track"] or "default") if "track" in cols else "default"
                        stage_raw = (
                            str(r["stage_reached"] or "processed")
                            if "stage_reached" in cols
                            else "processed"
                        )
                        stage_low = stage_raw.lower()
                        if "reject" in stage_low:
                            status_val = "FILTERED"
                        elif "alert" in stage_low or "approv" in stage_low or "sent" in stage_low:
                            status_val = "ALERT_SENT"
                        else:
                            status_val = stage_raw.upper()
                        created_raw = (
                            r["processed_at"]
                            if "processed_at" in cols and r["processed_at"]
                            else (r["created_utc"] if "created_utc" in cols else None)
                        )
                        events.append(
                            SourceTelemetryEvent(
                                source_event_id=rid,
                                trace_id=f"reddit-{post_id}",
                                tenant_id=track.lower(),
                                component="reddit-sentinel",
                                stage=stage_raw,
                                latency_ms=0.0,
                                tokens_used=0,
                                tokens_saved=0,
                                status=status_val,
                                metadata=self._sanitize_event_metadata(
                                    {
                                        "post_id": post_id,
                                        "subreddit": r["subreddit"] if "subreddit" in cols else None,
                                        "author": r["author"] if "author" in cols else None,
                                        "llm_score": r["llm_score"] if "llm_score" in cols else None,
                                        "rejected_reason": (
                                            str(r["rejected_reason"])[:160]
                                            if "rejected_reason" in cols and r["rejected_reason"]
                                            else None
                                        ),
                                    }
                                ),
                                created_at=_norm_ts(created_raw),
                            )
                        )
                        max_id = max(max_id, rid)

                elif "sentinel_events" in tables:
                    rows = conn.execute(
                        "SELECT * FROM sentinel_events WHERE id > ? ORDER BY id ASC LIMIT ?",
                        (since_event_id, safe_limit),
                    ).fetchall()
                    for r in rows:
                        eid = int(r["id"])
                        events.append(
                            SourceTelemetryEvent(
                                source_event_id=eid,
                                trace_id=str(r["trace_id"] if "trace_id" in r.keys() else f"sentinel-{eid}"),
                                tenant_id="default",
                                component=self.node.component,
                                stage="reddit_sentinel",
                                latency_ms=float(r["latency_ms"] if "latency_ms" in r.keys() else 0.0),
                                tokens_used=0,
                                tokens_saved=0,
                                status=str(r["status"] if "status" in r.keys() else "OK"),
                                metadata=self._sanitize_event_metadata({}),
                                created_at=_norm_ts(r["created_at"] if "created_at" in r.keys() else None),
                            )
                        )
                        max_id = max(max_id, eid)
        except sqlite3.Error:
            return SourceTelemetryBatch(events=[], max_source_event_id=since_event_id)

        return SourceTelemetryBatch(events=events, max_source_event_id=max_id)

    def fetch_hitl_items(self) -> list[UnifiedHitlItem]:
        """Collect PENDING quarantine/approval items read-only."""
        if not self.db_path.is_file():
            return []
        items: list[UnifiedHitlItem] = []
        try:
            with self._open_ro() as conn:
                tables = self._table_names(conn)
                if "quarantine_queue" in tables:
                    rows = conn.execute(
                        "SELECT * FROM quarantine_queue WHERE status = 'PENDING' ORDER BY created_at DESC LIMIT 200"
                    ).fetchall()
                    for r in rows:
                        items.append(
                            UnifiedHitlItem(
                                item_id=str(r["quarantine_id"]),
                                source_type="RAG_QUARANTINE",
                                node_id=self.node.node_id,
                                region=self.node.region,
                                trace_id=str(r["trace_id"]),
                                tenant_id=str(r["tenant_id"]),
                                resource=str(r["canonical_url"]),
                                risk_score=int(r["risk_score"] or 0),
                                reason_codes=json.loads(str(r["matched_rules_json"] or "[]")),
                                excerpt=str(r["excerpt"] or ""),
                                status=str(r["status"]),
                                created_at=_norm_ts(r["created_at"]),
                            )
                        )
                if "approval_queue" in tables:
                    rows = conn.execute(
                        """
                        SELECT q.*, e.z3_reason_codes_json, e.risk_score
                        FROM approval_queue q
                        LEFT JOIN aegis_audit_events e ON q.event_id = e.event_id
                        WHERE q.status = 'PENDING'
                        ORDER BY q.created_at_ms DESC LIMIT 200
                        """
                    ).fetchall()
                    for r in rows:
                        items.append(
                            UnifiedHitlItem(
                                item_id=str(r["approval_id"]),
                                source_type="FIREWALL_APPROVAL",
                                node_id=self.node.node_id,
                                region=self.node.region,
                                trace_id=str(r["session_id"]),
                                tenant_id="default",
                                resource=f"{r['action_domain']}:{r['resource_target']}",
                                risk_score=int(r["risk_score"] or 0),
                                reason_codes=json.loads(str(r["z3_reason_codes_json"] or "[]")),
                                excerpt="",
                                status=str(r["status"]),
                                created_at=_norm_ts(r["created_at_ms"]),
                            )
                        )
        except sqlite3.Error:
            return []
        return items

    def fetch_tenants_snapshot(self) -> list[TenantOverview]:
        """Collect per-tenant status, active leases, tainted traces & quarantined docs."""
        if not self.db_path.is_file():
            return []
        tenants_map: dict[str, TenantOverview] = {}
        try:
            with self._open_ro() as conn:
                tables = self._table_names(conn)
                if "tenants" in tables:
                    for r in conn.execute("SELECT * FROM tenants").fetchall():
                        tid = str(r["tenant_id"])
                        tenants_map[tid] = TenantOverview(
                            tenant_id=tid,
                            status=str(r["status"]),
                            backend=str(r["backend"]),
                            vault_namespace=r["vault_namespace"],
                            node_ids=[self.node.node_id],
                        )
                if "secret_leases" in tables:
                    for r in conn.execute(
                        "SELECT tenant_id, COUNT(*) AS cnt FROM secret_leases WHERE status = 'ACTIVE' GROUP BY tenant_id"
                    ).fetchall():
                        tid = str(r["tenant_id"])
                        entry = tenants_map.setdefault(
                            tid,
                            TenantOverview(
                                tenant_id=tid,
                                status="ACTIVE",
                                node_ids=[self.node.node_id],
                            ),
                        )
                        entry.active_leases = int(r["cnt"])
                if "trace_taint_watermarks" in tables:
                    for r in conn.execute(
                        "SELECT tenant_id, COUNT(*) AS cnt FROM trace_taint_watermarks WHERE min_biba_integrity = 'LOW' GROUP BY tenant_id"
                    ).fetchall():
                        tid = str(r["tenant_id"])
                        entry = tenants_map.setdefault(
                            tid,
                            TenantOverview(
                                tenant_id=tid,
                                status="ACTIVE",
                                node_ids=[self.node.node_id],
                            ),
                        )
                        entry.tainted_traces = int(r["cnt"])
                if "documents" in tables:
                    for r in conn.execute(
                        "SELECT tenant_id, COUNT(*) AS cnt FROM documents WHERE status = 'QUARANTINED' GROUP BY tenant_id"
                    ).fetchall():
                        tid = str(r["tenant_id"])
                        entry = tenants_map.setdefault(
                            tid,
                            TenantOverview(
                                tenant_id=tid,
                                status="ACTIVE",
                                node_ids=[self.node.node_id],
                            ),
                        )
                        entry.quarantined_docs = int(r["cnt"])
        except sqlite3.Error:
            return []
        return list(tenants_map.values())

    def fetch_taint_watermarks(self) -> list[dict[str, Any]]:
        """Read persisted Biba trace watermarks from Vault or Firewall session tables."""
        if not self.db_path.is_file():
            return []
        results: list[dict[str, Any]] = []
        try:
            with self._open_ro() as conn:
                tables = self._table_names(conn)
                if "trace_taint_watermarks" in tables:
                    for r in conn.execute("SELECT * FROM trace_taint_watermarks").fetchall():
                        results.append(
                            {
                                "trace_id": str(r["trace_id"]),
                                "tenant_id": str(r["tenant_id"]),
                                "node_id": self.node.node_id,
                                "min_biba_integrity": str(r["min_biba_integrity"]),
                                "trust_level": str(r["trust_level"]),
                                "reason": str(r["reason"]),
                                "updated_at": _norm_ts(r["updated_at"]),
                            }
                        )
                elif "session_epochs" in tables:
                    for r in conn.execute(
                        "SELECT * FROM session_epochs WHERE tainted_input = 1"
                    ).fetchall():
                        results.append(
                            {
                                "trace_id": str(r["session_id"]),
                                "tenant_id": "default",
                                "node_id": self.node.node_id,
                                "min_biba_integrity": "LOW",
                                "trust_level": "UNTRUSTED_MCP",
                                "reason": str(r["taint_source"] or "biba_session_taint"),
                                "updated_at": _norm_ts(r["updated_at_ms"]),
                            }
                        )
        except sqlite3.Error:
            return []
        return results
