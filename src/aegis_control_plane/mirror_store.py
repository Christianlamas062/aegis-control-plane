"""MirrorStorePort Protocol and SQLite WAL state store for `aegis-control-plane`."""

from __future__ import annotations

import contextlib
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Iterator, Protocol, runtime_checkable

from aegis_control_plane.models import (
    MirroredEvent,
    NodeConfig,
    NodeHealth,
    OperatorAuditRecord,
    SecurityAlert,
    SourceTelemetryEvent,
)

DEFAULT_CONTROL_PLANE_DB = Path("data/control_plane_state.db")


def utc_now_iso() -> str:
    """Return canonical UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`)."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_utc_iso(raw: Any) -> str:
    """Normalize epoch, offset-aware ISO (`+00:00`/`Z`), or naive UTC ISO to `YYYY-MM-DDTHH:MM:SSZ`."""
    if isinstance(raw, datetime):
        dt = raw.replace(tzinfo=timezone.utc) if raw.tzinfo is None else raw.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(raw, (int, float)):
        val = float(raw)
        if val > 1_000_000_000_000:
            return datetime.fromtimestamp(val / 1000.0, tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
        if val > 1_000_000_000:
            return datetime.fromtimestamp(val, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    text = str(raw or "").strip()
    if text:
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            else:
                dt = dt.astimezone(timezone.utc)
            return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            pass
    return utc_now_iso()


@runtime_checkable
class MirrorStorePort(Protocol):
    """Persistence boundary allowing seamless swap from SQLite WAL (V1) to PostgreSQL (V2)."""

    def get_journal_mode(self) -> str: ...

    def get_cursor(self, node_id: str) -> int: ...

    def update_cursor(
        self,
        node_cfg: NodeConfig,
        *,
        last_source_event_id: int,
        health_status: str,
        wal_mode: str,
        last_error: str | None = None,
    ) -> None: ...

    def list_cursors(self) -> list[NodeHealth]: ...

    def upsert_telemetry_events(
        self,
        node_id: str,
        region: str,
        events: list[SourceTelemetryEvent],
        *,
        node_group: str = "security_core",
    ) -> list[MirroredEvent]: ...

    def query_events(
        self,
        *,
        window_hours: int = 24,
        tenant_id: str | None = None,
        status: str | None = None,
        node_id: str | None = None,
        limit: int = 500,
    ) -> list[MirroredEvent]: ...

    def get_trace_events(self, trace_id: str) -> list[MirroredEvent]: ...

    def upsert_taint_watermark(
        self,
        *,
        trace_id: str,
        tenant_id: str,
        node_id: str,
        min_biba_integrity: str,
        trust_level: str,
        reason: str,
        updated_at: str,
    ) -> None: ...

    def get_trace_watermark(self, trace_id: str) -> dict[str, Any] | None: ...

    def record_operator_audit(self, record: OperatorAuditRecord) -> None: ...

    def list_operator_audit(
        self, *, tenant_id: str | None = None, limit: int = 100
    ) -> list[OperatorAuditRecord]: ...

    def record_alert(self, alert: SecurityAlert) -> bool: ...

    def list_alerts(
        self, *, tenant_id: str | None = None, limit: int = 100
    ) -> list[SecurityAlert]: ...


class SqliteMirrorStore:
    """V1 SQLite WAL implementation of `MirrorStorePort`."""

    def __init__(self, db_path: str | Path = DEFAULT_CONTROL_PLANE_DB) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.RLock()
        self._init_schema()

    @contextlib.contextmanager
    def _connect(self, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("BEGIN IMMEDIATE;" if immediate else "BEGIN;")
            yield conn
            if conn.in_transaction:
                conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
        try:
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS mirrored_telemetry_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    node_id TEXT NOT NULL,
                    region TEXT NOT NULL,
                    node_group TEXT NOT NULL DEFAULT 'security_core',
                    source_event_id INTEGER NOT NULL,
                    trace_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    component TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    tokens_used INTEGER NOT NULL,
                    tokens_saved INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    ingested_at TEXT NOT NULL,
                    UNIQUE (node_id, source_event_id)
                );

                CREATE INDEX IF NOT EXISTS idx_mirror_trace_created
                    ON mirrored_telemetry_events (trace_id, created_at);
                CREATE INDEX IF NOT EXISTS idx_mirror_tenant_created
                    ON mirrored_telemetry_events (tenant_id, created_at);
                CREATE INDEX IF NOT EXISTS idx_mirror_created
                    ON mirrored_telemetry_events (created_at);

                CREATE TABLE IF NOT EXISTS sync_cursors (
                    node_id TEXT PRIMARY KEY,
                    component TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    region TEXT NOT NULL,
                    last_source_event_id INTEGER NOT NULL DEFAULT 0,
                    last_sync_at TEXT,
                    health_status TEXT NOT NULL,
                    wal_mode TEXT NOT NULL,
                    last_error TEXT
                );

                CREATE TABLE IF NOT EXISTS mirrored_taint_watermarks (
                    trace_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    min_biba_integrity TEXT NOT NULL,
                    trust_level TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS operator_audit_log (
                    audit_id TEXT PRIMARY KEY,
                    operator_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    tenant_id TEXT,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL,
                    response_summary_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS security_alerts (
                    alert_id TEXT PRIMARY KEY,
                    dedup_key TEXT UNIQUE NOT NULL,
                    trace_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    component TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status_code TEXT NOT NULL,
                    message TEXT NOT NULL,
                    dispatched INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            cols = {
                str(r[1])
                for r in conn.execute("PRAGMA table_info(mirrored_telemetry_events)").fetchall()
            }
            if "node_group" not in cols:
                conn.execute(
                    "ALTER TABLE mirrored_telemetry_events ADD COLUMN node_group TEXT NOT NULL DEFAULT 'security_core'"
                )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_mirror_group_created ON mirrored_telemetry_events (node_group, created_at)"
            )
        finally:
            conn.close()

    def get_journal_mode(self) -> str:
        with self._lock, self._connect() as conn:
            row = conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]).lower() if row is not None else "unknown"

    def get_cursor(self, node_id: str) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT last_source_event_id FROM sync_cursors WHERE node_id = ?",
                (node_id,),
            ).fetchone()
            return int(row["last_source_event_id"]) if row is not None else 0

    def update_cursor(
        self,
        node_cfg: NodeConfig,
        *,
        last_source_event_id: int,
        health_status: str,
        wal_mode: str,
        last_error: str | None = None,
    ) -> None:
        now = utc_now_iso()
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO sync_cursors (
                    node_id, component, mode, region, last_source_event_id,
                    last_sync_at, health_status, wal_mode, last_error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (node_id) DO UPDATE SET
                    component = excluded.component,
                    mode = excluded.mode,
                    region = excluded.region,
                    last_source_event_id = MAX(sync_cursors.last_source_event_id, excluded.last_source_event_id),
                    last_sync_at = excluded.last_sync_at,
                    health_status = excluded.health_status,
                    wal_mode = excluded.wal_mode,
                    last_error = excluded.last_error
                """,
                (
                    node_cfg.node_id,
                    node_cfg.component,
                    node_cfg.mode,
                    node_cfg.region,
                    int(last_source_event_id),
                    now,
                    health_status,
                    wal_mode,
                    last_error,
                ),
            )

    def list_cursors(self) -> list[NodeHealth]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM sync_cursors ORDER BY node_id ASC").fetchall()
        return [
            NodeHealth(
                node_id=str(r["node_id"]),
                component=str(r["component"]),  # type: ignore[arg-type]
                mode=str(r["mode"]),  # type: ignore[arg-type]
                region=str(r["region"]),
                status=str(r["health_status"]),  # type: ignore[arg-type]
                wal_mode=str(r["wal_mode"]),
                last_source_event_id=int(r["last_source_event_id"]),
                last_sync_at=str(r["last_sync_at"]) if r["last_sync_at"] is not None else None,
                last_error=str(r["last_error"]) if r["last_error"] is not None else None,
            )
            for r in rows
        ]

    def upsert_telemetry_events(
        self,
        node_id: str,
        region: str,
        events: list[SourceTelemetryEvent],
        *,
        node_group: str = "security_core",
    ) -> list[MirroredEvent]:
        if not events:
            return []
        now = utc_now_iso()
        inserted: list[MirroredEvent] = []
        with self._lock, self._connect(immediate=True) as conn:
            for ev in events:
                norm_created = normalize_utc_iso(ev.created_at)
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO mirrored_telemetry_events (
                        node_id, region, node_group, source_event_id, trace_id, tenant_id,
                        component, stage, latency_ms, tokens_used, tokens_saved,
                        status, metadata_json, created_at, ingested_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        node_id,
                        region,
                        node_group,
                        ev.source_event_id,
                        ev.trace_id,
                        ev.tenant_id,
                        ev.component,
                        ev.stage,
                        round(float(ev.latency_ms), 3),
                        int(ev.tokens_used),
                        int(ev.tokens_saved),
                        ev.status,
                        json.dumps(ev.metadata, sort_keys=True),
                        norm_created,
                        now,
                    ),
                )
                if cur.rowcount == 1:
                    inserted.append(
                        MirroredEvent(
                            id=int(cur.lastrowid or 0),
                            node_id=node_id,
                            region=region,
                            group=node_group,  # type: ignore[arg-type]
                            source_event_id=ev.source_event_id,
                            trace_id=ev.trace_id,
                            tenant_id=ev.tenant_id,
                            component=ev.component,
                            stage=ev.stage,
                            latency_ms=round(float(ev.latency_ms), 3),
                            tokens_used=int(ev.tokens_used),
                            tokens_saved=int(ev.tokens_saved),
                            status=ev.status,
                            metadata=dict(ev.metadata),
                            created_at=norm_created,
                            ingested_at=now,
                        )
                    )
        return inserted

    @staticmethod
    def _row_to_event(r: sqlite3.Row) -> MirroredEvent:
        keys = r.keys()
        raw_group = str(r["node_group"]) if "node_group" in keys and r["node_group"] else "security_core"
        return MirroredEvent(
            id=int(r["id"]),
            node_id=str(r["node_id"]),
            region=str(r["region"]),
            group=raw_group,  # type: ignore[arg-type]
            source_event_id=int(r["source_event_id"]),
            trace_id=str(r["trace_id"]),
            tenant_id=str(r["tenant_id"]),
            component=str(r["component"]),
            stage=str(r["stage"]),
            latency_ms=float(r["latency_ms"]),
            tokens_used=int(r["tokens_used"]),
            tokens_saved=int(r["tokens_saved"]),
            status=str(r["status"]),
            metadata=json.loads(str(r["metadata_json"] or "{}")),
            created_at=str(r["created_at"]),
            ingested_at=str(r["ingested_at"]),
        )

    def query_events(
        self,
        *,
        window_hours: int = 24,
        tenant_id: str | None = None,
        status: str | None = None,
        node_id: str | None = None,
        limit: int = 500,
    ) -> list[MirroredEvent]:
        clauses: list[str] = []
        params: list[Any] = []
        if int(window_hours) > 0:
            cutoff = (
                datetime.now(timezone.utc) - timedelta(hours=int(window_hours))
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
            clauses.append("created_at >= ?")
            params.append(cutoff)
        if tenant_id and tenant_id.strip():
            clauses.append("tenant_id = ?")
            params.append(tenant_id.strip())
        if status and status.strip():
            clauses.append("status = ?")
            params.append(status.strip())
        if node_id and node_id.strip():
            clauses.append("node_id = ?")
            params.append(node_id.strip())
        params.append(max(1, min(int(limit), 5000)))
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM mirrored_telemetry_events {where_sql} ORDER BY created_at DESC, id DESC LIMIT ?",
                params,
            ).fetchall()
        return [self._row_to_event(r) for r in rows]

    def get_trace_events(self, trace_id: str) -> list[MirroredEvent]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM mirrored_telemetry_events WHERE trace_id = ? ORDER BY created_at ASC, id ASC",
                (trace_id,),
            ).fetchall()
        return [self._row_to_event(r) for r in rows]

    def upsert_taint_watermark(
        self,
        *,
        trace_id: str,
        tenant_id: str,
        node_id: str,
        min_biba_integrity: str,
        trust_level: str,
        reason: str,
        updated_at: str,
    ) -> None:
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO mirrored_taint_watermarks (
                    trace_id, tenant_id, node_id, min_biba_integrity,
                    trust_level, reason, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (trace_id) DO UPDATE SET
                    min_biba_integrity = CASE
                        WHEN mirrored_taint_watermarks.min_biba_integrity = 'LOW'
                             OR excluded.min_biba_integrity = 'LOW'
                        THEN 'LOW' ELSE excluded.min_biba_integrity
                    END,
                    node_id = excluded.node_id,
                    trust_level = excluded.trust_level,
                    reason = excluded.reason,
                    updated_at = excluded.updated_at
                """,
                (trace_id, tenant_id, node_id, min_biba_integrity, trust_level, reason, updated_at),
            )

    def get_trace_watermark(self, trace_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM mirrored_taint_watermarks WHERE trace_id = ?",
                (trace_id,),
            ).fetchone()
            return dict(row) if row is not None else None

    def record_operator_audit(self, record: OperatorAuditRecord) -> None:
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO operator_audit_log (
                    audit_id, operator_id, role, action, target,
                    tenant_id, reason, status, response_summary_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.audit_id,
                    record.operator_id,
                    record.role,
                    record.action,
                    record.target,
                    record.tenant_id,
                    record.reason,
                    record.status,
                    json.dumps(record.response_summary, sort_keys=True),
                    record.created_at,
                ),
            )

    def list_operator_audit(
        self, *, tenant_id: str | None = None, limit: int = 100
    ) -> list[OperatorAuditRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id and tenant_id.strip():
            clauses.append("tenant_id = ?")
            params.append(tenant_id.strip())
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(int(limit), 500)))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM operator_audit_log {where_sql} ORDER BY created_at DESC LIMIT ?",
                params,
            ).fetchall()
        return [
            OperatorAuditRecord(
                audit_id=str(r["audit_id"]),
                operator_id=str(r["operator_id"]),
                role=str(r["role"]),  # type: ignore[arg-type]
                action=str(r["action"]),
                target=str(r["target"]),
                tenant_id=str(r["tenant_id"]) if r["tenant_id"] is not None else None,
                reason=str(r["reason"]),
                status=str(r["status"]),
                response_summary=json.loads(str(r["response_summary_json"] or "{}")),
                created_at=str(r["created_at"]),
            )
            for r in rows
        ]

    def record_alert(self, alert: SecurityAlert) -> bool:
        with self._lock, self._connect(immediate=True) as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO security_alerts (
                    alert_id, dedup_key, trace_id, tenant_id, node_id,
                    component, severity, status_code, message, dispatched, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.alert_id,
                    alert.dedup_key,
                    alert.trace_id,
                    alert.tenant_id,
                    alert.node_id,
                    alert.component,
                    alert.severity,
                    alert.status_code,
                    alert.message,
                    1 if alert.dispatched else 0,
                    alert.created_at,
                ),
            )
            return cur.rowcount == 1

    def list_alerts(
        self, *, tenant_id: str | None = None, limit: int = 100
    ) -> list[SecurityAlert]:
        clauses: list[str] = []
        params: list[Any] = []
        if tenant_id and tenant_id.strip():
            clauses.append("tenant_id = ?")
            params.append(tenant_id.strip())
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(int(limit), 500)))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM security_alerts {where_sql} ORDER BY created_at DESC LIMIT ?",
                params,
            ).fetchall()
        return [
            SecurityAlert(
                alert_id=str(r["alert_id"]),
                dedup_key=str(r["dedup_key"]),
                trace_id=str(r["trace_id"]),
                tenant_id=str(r["tenant_id"]),
                node_id=str(r["node_id"]),
                component=str(r["component"]),
                severity=str(r["severity"]),  # type: ignore[arg-type]
                status_code=str(r["status_code"]),
                message=str(r["message"]),
                dispatched=bool(r["dispatched"]),
                created_at=str(r["created_at"]),
            )
            for r in rows
        ]
