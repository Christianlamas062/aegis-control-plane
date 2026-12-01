"""Multi-node incremental telemetry aggregator, TTL KPI cache, TraceWaterfall & ForensicBundle."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
from pathlib import Path
import threading
import time
from typing import Any
import uuid

from aegis_control_plane.alerts import AlertSinkPort, InMemoryAlertSink, evaluate_and_dispatch_alerts
from aegis_control_plane.mirror_store import MirrorStorePort, utc_now_iso
from aegis_control_plane.models import (
    DOMAIN_DISPLAY_NAMES,
    DOMAIN_ORDER,
    ControlPlaneConfig,
    ForensicBundle,
    GlobalKPIs,
    NodeConfig,
    NodeHealth,
    SecurityAlert,
    TelemetryBatchIngestRequest,
    TenantOverview,
    TraceSpan,
    TraceWaterfall,
    UnifiedHitlItem,
)
from aegis_control_plane.policy_editor import SafePolicyEditor
from aegis_control_plane.sources.base import TelemetrySourcePort
from aegis_control_plane.sources.http_pull import HttpPullSource
from aegis_control_plane.sources.sqlite_ro import SqliteRoSource
from aegis_control_plane.upstream import UpstreamActionDispatcher


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil(pct * len(ordered)) - 1))
    return round(float(ordered[idx]), 2)


def _quantize_pct_bucket(ratio: float) -> int:
    clamped = max(0.05, min(1.0, ratio))
    bucket = int(round((clamped * 100.0) / 5.0) * 5)
    return max(5, min(100, bucket))


class ControlPlaneAggregator:
    """Orchestrates multi-node pull/push sync, KPI caching, cross-node waterfalls & forensics."""

    def __init__(
        self,
        *,
        config: ControlPlaneConfig,
        mirror_store: MirrorStorePort,
        s2s_secret: str,
        alert_sink: AlertSinkPort | None = None,
        sources_by_node: dict[str, TelemetrySourcePort] | None = None,
        transports_by_node: dict[str, Any] | None = None,
    ) -> None:
        self.config = config
        self.mirror_store = mirror_store
        self.s2s_secret = s2s_secret
        self.alert_sink: AlertSinkPort = alert_sink or InMemoryAlertSink()
        self.nodes_by_id: dict[str, NodeConfig] = {n.node_id: n for n in config.nodes}
        self.sources_by_node: dict[str, TelemetrySourcePort] = dict(sources_by_node or {})

        t_map = dict(transports_by_node or {})
        for node in config.nodes:
            if node.node_id in self.sources_by_node:
                continue
            if node.mode == "sqlite_ro":
                self.sources_by_node[node.node_id] = SqliteRoSource(node)
            elif node.mode == "http_pull":
                self.sources_by_node[node.node_id] = HttpPullSource(
                    node,
                    s2s_secret=s2s_secret,
                    transport=t_map.get(node.node_id),
                )

        self.upstream = UpstreamActionDispatcher(
            nodes_by_id=self.nodes_by_id,
            s2s_secret=s2s_secret,
            mirror_store=mirror_store,
            transports_by_node=t_map,
        )
        self.policy_editor = SafePolicyEditor(
            editable_policies=config.editable_policies,
            upstream=self.upstream,
            mirror_store=mirror_store,
        )
        self._cache_lock = threading.RLock()
        self._overview_cache: dict[tuple[int, str | None], tuple[float, dict[str, Any]]] = {}

    def invalidate_cache(self) -> None:
        """Clear TTL overview cache immediately after sync, push, or upstream mutations."""
        with self._cache_lock:
            self._overview_cache.clear()

    def sync_all_nodes(self) -> dict[str, Any]:
        """Incrementally pull telemetry and Biba watermarks from all `sqlite_ro` & `http_pull` nodes."""
        total_new_events = 0
        total_new_alerts = 0
        node_results: list[dict[str, Any]] = []

        for node in self.config.nodes:
            if node.mode == "http_push":
                continue
            src = self.sources_by_node.get(node.node_id)
            if src is None:
                continue
            health = src.health_check()
            cursor_before = self.mirror_store.get_cursor(node.node_id)

            if health.status in {"OFFLINE", "STANDBY"}:
                self.mirror_store.update_cursor(
                    node,
                    last_source_event_id=cursor_before,
                    health_status=health.status,
                    wal_mode=health.wal_mode,
                    last_error=health.last_error,
                )
                node_results.append(
                    {"node_id": node.node_id, "status": health.status, "new_events": 0}
                )
                continue

            try:
                batch = src.pull_telemetry_since(cursor_before, limit=1000)
                inserted = self.mirror_store.upsert_telemetry_events(
                    node.node_id,
                    node.region,
                    batch.events,
                    node_group=node.group,
                )
                new_cursor = max(cursor_before, batch.max_source_event_id)
                for wm in src.fetch_taint_watermarks():
                    self.mirror_store.upsert_taint_watermark(
                        trace_id=str(wm["trace_id"]),
                        tenant_id=str(wm.get("tenant_id") or "default"),
                        node_id=str(wm.get("node_id") or node.node_id),
                        min_biba_integrity=str(wm.get("min_biba_integrity") or "LOW"),
                        trust_level=str(wm.get("trust_level") or "UNTRUSTED_WEB"),
                        reason=str(wm.get("reason") or "mirrored_taint"),
                        updated_at=str(wm.get("updated_at") or utc_now_iso()),
                    )
                alerts = evaluate_and_dispatch_alerts(
                    inserted,
                    mirror_store=self.mirror_store,
                    alert_sink=self.alert_sink,
                )
                self.mirror_store.update_cursor(
                    node,
                    last_source_event_id=new_cursor,
                    health_status=health.status,
                    wal_mode=health.wal_mode,
                    last_error=None,
                )
                total_new_events += len(inserted)
                total_new_alerts += len(alerts)
                node_results.append(
                    {
                        "node_id": node.node_id,
                        "status": health.status,
                        "new_events": len(inserted),
                        "cursor": new_cursor,
                    }
                )
            except Exception as exc:
                self.mirror_store.update_cursor(
                    node,
                    last_source_event_id=cursor_before,
                    health_status="DEGRADED",
                    wal_mode=health.wal_mode,
                    last_error=str(exc)[:200],
                )
                node_results.append(
                    {"node_id": node.node_id, "status": "DEGRADED", "error": str(exc)[:120]}
                )

        self.invalidate_cache()
        return {
            "ok": True,
            "new_events": total_new_events,
            "new_alerts": total_new_alerts,
            "nodes": node_results,
        }

    def ingest_pushed_batch(
        self, authenticated_node_id: str, batch: TelemetryBatchIngestRequest
    ) -> dict[str, Any]:
        """Ingest S2S-verified batch from a remote `http_push` node with idempotent cursors."""
        if batch.node_id != authenticated_node_id:
            raise PermissionError(
                f"Header node {authenticated_node_id!r} mismatches batch.node_id {batch.node_id!r}"
            )
        node_cfg = self.nodes_by_id.get(authenticated_node_id)
        if node_cfg is None or node_cfg.mode != "http_push":
            raise PermissionError(
                f"Node {authenticated_node_id!r} is not registered for http_push ingestion"
            )

        inserted = self.mirror_store.upsert_telemetry_events(
            node_cfg.node_id,
            batch.region or node_cfg.region,
            batch.events,
            node_group=node_cfg.group,
        )
        max_eid = max([ev.source_event_id for ev in batch.events], default=0)
        cursor_before = self.mirror_store.get_cursor(node_cfg.node_id)
        self.mirror_store.update_cursor(
            node_cfg,
            last_source_event_id=max(cursor_before, max_eid),
            health_status="ONLINE",
            wal_mode="push",
            last_error=None,
        )
        for wm in batch.watermarks:
            self.mirror_store.upsert_taint_watermark(
                trace_id=str(wm["trace_id"]),
                tenant_id=str(wm.get("tenant_id") or "default"),
                node_id=node_cfg.node_id,
                min_biba_integrity=str(wm.get("min_biba_integrity") or "LOW"),
                trust_level=str(wm.get("trust_level") or "UNTRUSTED_WEB"),
                reason=str(wm.get("reason") or "http_push_watermark"),
                updated_at=str(wm.get("updated_at") or utc_now_iso()),
            )
        alerts = evaluate_and_dispatch_alerts(
            inserted,
            mirror_store=self.mirror_store,
            alert_sink=self.alert_sink,
        )
        self.invalidate_cache()
        return {
            "ok": True,
            "node_id": node_cfg.node_id,
            "received": len(batch.events),
            "inserted": len(inserted),
            "alerts_triggered": len(alerts),
        }

    def _resolve_event_group(self, ev: Any) -> str:
        node = self.nodes_by_id.get(ev.node_id)
        if node is not None:
            return node.group
        return getattr(ev, "group", "security_core")

    def list_node_health(
        self,
        *,
        group: str | None = None,
        include_standby: bool = True,
    ) -> list[NodeHealth]:
        """Combine persisted cursor metadata with authoritative domain fields from topology."""
        cursor_map = {c.node_id: c for c in self.mirror_store.list_cursors()}
        out: list[NodeHealth] = []
        for node in self.config.nodes:
            if group and node.group != group:
                continue
            display_group = node.display_group or DOMAIN_DISPLAY_NAMES.get(node.group, node.group)
            if node.node_id in cursor_map:
                cur = cursor_map[node.node_id]
                eff_status = cur.status
                eff_wal = cur.wal_mode
                eff_err = cur.last_error
                if (
                    eff_status == "OFFLINE"
                    and not node.required
                    and eff_wal in {"missing", "standby", "pending_sync"}
                ):
                    eff_status = "STANDBY"
                    eff_wal = "standby"
                    eff_err = None
                entry = NodeHealth(
                    node_id=node.node_id,
                    component=node.component,
                    mode=node.mode,
                    region=node.region,
                    group=node.group,
                    display_group=display_group,
                    description=node.description,
                    required=node.required,
                    status=eff_status,
                    wal_mode=eff_wal,
                    last_source_event_id=cur.last_source_event_id,
                    last_sync_at=cur.last_sync_at,
                    last_error=eff_err,
                )
            else:
                if node.mode == "http_push":
                    init_status = "ONLINE"
                    init_wal = "push"
                elif (
                    node.mode == "sqlite_ro"
                    and not node.required
                    and node.db_path
                    and not Path(node.db_path).is_file()
                ):
                    init_status = "STANDBY"
                    init_wal = "standby"
                else:
                    init_status = "OFFLINE"
                    init_wal = "pending_sync"
                entry = NodeHealth(
                    node_id=node.node_id,
                    component=node.component,
                    mode=node.mode,
                    region=node.region,
                    group=node.group,
                    display_group=display_group,
                    description=node.description,
                    required=node.required,
                    status=init_status,  # type: ignore[arg-type]
                    wal_mode=init_wal,
                )
            if not include_standby and entry.status == "STANDBY":
                continue
            out.append(entry)
        return out

    def group_nodes_by_domain(
        self,
        nodes: list[NodeHealth] | None = None,
        *,
        show_standby: bool = False,
        selected_group: str | None = None,
    ) -> dict[str, Any]:
        """Group nodes by domain while hiding standby-only domains cleanly by default."""
        all_nodes = self.list_node_health() if nodes is None else list(nodes)
        buckets: dict[str, list[NodeHealth]] = {d: [] for d in DOMAIN_ORDER}
        for n in all_nodes:
            buckets.setdefault(n.group, []).append(n)

        domain_sections: list[dict[str, Any]] = []
        hidden_standby_domains = 0
        for domain_key in DOMAIN_ORDER:
            domain_nodes = buckets.get(domain_key, [])
            if not domain_nodes:
                continue
            if selected_group and domain_key != selected_group:
                continue
            standby_only = all(n.status == "STANDBY" for n in domain_nodes)
            if standby_only and not show_standby and not selected_group:
                hidden_standby_domains += 1
                continue
            domain_sections.append(
                {
                    "group": domain_key,
                    "display_group": DOMAIN_DISPLAY_NAMES.get(domain_key, domain_key),
                    "nodes": [n.model_dump(mode="json") for n in domain_nodes],
                    "online_count": sum(1 for n in domain_nodes if n.status == "ONLINE"),
                    "standby_count": sum(1 for n in domain_nodes if n.status == "STANDBY"),
                    "offline_count": sum(
                        1 for n in domain_nodes if n.status in {"OFFLINE", "DEGRADED"}
                    ),
                    "total_count": len(domain_nodes),
                    "standby_only": standby_only,
                }
            )

        domain_tabs = [
            {
                "group": d,
                "display_group": DOMAIN_DISPLAY_NAMES.get(d, d),
                "total_count": len(buckets.get(d, [])),
                "online_count": sum(1 for n in buckets.get(d, []) if n.status == "ONLINE"),
                "standby_count": sum(1 for n in buckets.get(d, []) if n.status == "STANDBY"),
            }
            for d in DOMAIN_ORDER
            if buckets.get(d)
        ]

        return {
            "sections": domain_sections,
            "tabs": domain_tabs,
            "hidden_standby_domains": hidden_standby_domains,
        }

    def get_dashboard_snapshot(
        self,
        *,
        window_hours: int | None = None,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        """Compute windowed KPIs (`window_hours=0` = all time) and node health using TTL cache."""
        if window_hours is None:
            win = int(self.config.default_window_hours)
        elif int(window_hours) <= 0:
            win = 0
        else:
            win = min(int(window_hours), self.config.max_window_hours)
        scoped_tenant = tenant_id.strip() if tenant_id and tenant_id.strip() else None
        cache_key = (win, scoped_tenant)
        now_mono = time.monotonic()

        with self._cache_lock:
            cached = self._overview_cache.get(cache_key)
            if cached is not None and (now_mono - cached[0]) < self.config.cache_ttl_seconds:
                return cached[1]

        events = self.mirror_store.query_events(
            window_hours=win, tenant_id=scoped_tenant, limit=5000
        )
        latencies = [e.latency_ms for e in events if e.latency_ms > 0.0]
        nodes = self.list_node_health()
        blocks = sum(
            1
            for e in events
            if e.status.startswith("BLOCKED") or e.status in {"DENY", "QUARANTINED"}
        )
        kpis = GlobalKPIs(
            window_hours=win,
            total_events=len(events),
            total_traces=len({e.trace_id for e in events}),
            p50_latency_ms=_percentile(latencies, 0.50),
            p95_latency_ms=_percentile(latencies, 0.95),
            tokens_used=sum(e.tokens_used for e in events),
            tokens_saved=sum(e.tokens_saved for e in events),
            security_blocks=blocks,
            nodes_online=sum(1 for n in nodes if n.status == "ONLINE"),
            nodes_total=len(nodes),
        )
        alerts = self.mirror_store.list_alerts(tenant_id=scoped_tenant, limit=20)
        snapshot = {
            "kpis": kpis.model_dump(mode="json"),
            "nodes": [n.model_dump(mode="json") for n in nodes],
            "alerts": [a.model_dump(mode="json") for a in alerts],
            "wal_mode": self.mirror_store.get_journal_mode(),
        }

        with self._cache_lock:
            self._overview_cache[cache_key] = (now_mono, snapshot)
        return snapshot

    def list_traces(
        self,
        *,
        window_hours: int = 24,
        tenant_id: str | None = None,
        status: str | None = None,
        group: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Group recent mirrored telemetry into full cross-domain trace summaries."""
        events = self.mirror_store.query_events(
            window_hours=window_hours,
            tenant_id=tenant_id,
            status=status,
            limit=2000,
        )
        grouped: dict[str, list[Any]] = {}
        for ev in events:
            grouped.setdefault(ev.trace_id, []).append(ev)

        summaries: list[dict[str, Any]] = []
        for trace_id, evs in grouped.items():
            evs_sorted = sorted(evs, key=lambda item: (item.created_at, item.id))
            trace_groups = sorted({self._resolve_event_group(e) for e in evs_sorted})
            if group and group not in trace_groups:
                continue
            wm = self.mirror_store.get_trace_watermark(trace_id)
            summaries.append(
                {
                    "trace_id": trace_id,
                    "tenant_id": evs_sorted[0].tenant_id,
                    "nodes": sorted({e.node_id for e in evs_sorted}),
                    "regions": sorted({e.region for e in evs_sorted}),
                    "groups": trace_groups,
                    "display_groups": [
                        DOMAIN_DISPLAY_NAMES.get(g, g) for g in trace_groups
                    ],
                    "span_count": len(evs_sorted),
                    "total_latency_ms": round(sum(e.latency_ms for e in evs_sorted), 2),
                    "tokens_saved": sum(e.tokens_saved for e in evs_sorted),
                    "latest_status": evs_sorted[-1].status,
                    "taint_integrity": wm["min_biba_integrity"] if wm else "CLEAN",
                    "last_seen": evs_sorted[-1].created_at,
                }
            )
        summaries.sort(key=lambda item: item["last_seen"], reverse=True)
        return summaries[: max(1, min(limit, 500))]

    def get_trace_waterfall(
        self,
        trace_id: str,
        *,
        tenant_scope: str | None = None,
    ) -> TraceWaterfall | None:
        """Correlate all spans across `sqlite_ro` + `http_pull` + `http_push` for `trace_id`."""
        events = self.mirror_store.get_trace_events(trace_id)
        if not events:
            return None
        if tenant_scope and any(ev.tenant_id != tenant_scope for ev in events):
            raise PermissionError(
                f"AUDITOR_READONLY scoped to {tenant_scope!r} cannot view trace {trace_id!r}"
            )

        max_lat = max([ev.latency_ms for ev in events], default=0.0)
        bottleneck_stage: str | None = None
        bottleneck_node: str | None = None
        if max_lat > 0.0:
            slowest = max(events, key=lambda ev: ev.latency_ms)
            bottleneck_stage = slowest.stage
            bottleneck_node = slowest.node_id
        else:
            bottleneck_stage = events[0].stage
            bottleneck_node = events[0].node_id

        spans = [
            TraceSpan(
                node_id=ev.node_id,
                region=ev.region,
                group=self._resolve_event_group(ev),  # type: ignore[arg-type]
                display_group=DOMAIN_DISPLAY_NAMES.get(
                    self._resolve_event_group(ev), self._resolve_event_group(ev)
                ),
                component=ev.component,
                stage=ev.stage,
                latency_ms=ev.latency_ms,
                tokens_used=ev.tokens_used,
                tokens_saved=ev.tokens_saved,
                status=ev.status,
                created_at=ev.created_at,
                bar_pct_bucket=_quantize_pct_bucket(ev.latency_ms / max_lat)
                if max_lat > 0.0
                else 10,
            )
            for ev in events
        ]
        wm = self.mirror_store.get_trace_watermark(trace_id)
        return TraceWaterfall(
            trace_id=trace_id,
            tenant_id=events[0].tenant_id,
            total_latency_ms=round(sum(ev.latency_ms for ev in events), 2),
            total_tokens_used=sum(ev.tokens_used for ev in events),
            total_tokens_saved=sum(ev.tokens_saved for ev in events),
            bottleneck_stage=bottleneck_stage,
            bottleneck_node=bottleneck_node,
            taint_watermark=wm,
            spans=spans,
        )

    def _sign_bundle_payload(self, payload: dict[str, Any]) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self.s2s_secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()

    def export_forensic_bundle(
        self,
        trace_id: str,
        *,
        tenant_scope: str | None = None,
    ) -> ForensicBundle | None:
        """Build HMAC-SHA256 signed incident export joining waterfall, alerts & audit actions."""
        waterfall = self.get_trace_waterfall(trace_id, tenant_scope=tenant_scope)
        if waterfall is None:
            return None

        alerts = [
            a
            for a in self.mirror_store.list_alerts(tenant_id=tenant_scope, limit=500)
            if a.trace_id == trace_id
        ]
        op_actions = [
            op
            for op in self.mirror_store.list_operator_audit(tenant_id=tenant_scope, limit=500)
            if op.tenant_id == waterfall.tenant_id or trace_id in op.target
        ]

        bundle_id = f"bnd-{uuid.uuid4().hex[:18]}"
        generated_at = utc_now_iso()
        unsigned = {
            "bundle_id": bundle_id,
            "trace_id": trace_id,
            "generated_at": generated_at,
            "waterfall": waterfall.model_dump(mode="json"),
            "alerts": [a.model_dump(mode="json") for a in alerts],
            "operator_actions": [o.model_dump(mode="json") for o in op_actions],
        }
        sig = self._sign_bundle_payload(unsigned)
        return ForensicBundle(
            bundle_id=bundle_id,
            trace_id=trace_id,
            generated_at=generated_at,
            waterfall=waterfall,
            alerts=alerts,
            operator_actions=op_actions,
            bundle_signature_sha256=sig,
        )

    def verify_forensic_bundle(self, bundle: ForensicBundle) -> bool:
        """Verify HMAC-SHA256 integrity signature on a previously exported `ForensicBundle`."""
        unsigned = {
            "bundle_id": bundle.bundle_id,
            "trace_id": bundle.trace_id,
            "generated_at": bundle.generated_at,
            "waterfall": bundle.waterfall.model_dump(mode="json"),
            "alerts": [a.model_dump(mode="json") for a in bundle.alerts],
            "operator_actions": [o.model_dump(mode="json") for o in bundle.operator_actions],
        }
        expected = self._sign_bundle_payload(unsigned)
        return hmac.compare_digest(expected.encode("utf-8"), bundle.bundle_signature_sha256.encode("utf-8"))

    def list_hitl_items(self, *, tenant_scope: str | None = None) -> list[UnifiedHitlItem]:
        """Aggregate pending HITL items across all reachable pull/local nodes."""
        items: list[UnifiedHitlItem] = []
        for node in self.config.nodes:
            src = self.sources_by_node.get(node.node_id)
            if src is None:
                continue
            for item in src.fetch_hitl_items():
                if tenant_scope and item.tenant_id != tenant_scope:
                    continue
                items.append(item)
        items.sort(key=lambda it: it.created_at, reverse=True)
        return items

    def list_tenants(self, *, tenant_scope: str | None = None) -> list[TenantOverview]:
        """Aggregate multi-tenant posture across nodes and recent mirrored security blocks."""
        merged: dict[str, TenantOverview] = {}
        for node in self.config.nodes:
            src = self.sources_by_node.get(node.node_id)
            if src is None:
                continue
            for entry in src.fetch_tenants_snapshot():
                if tenant_scope and entry.tenant_id != tenant_scope:
                    continue
                cur = merged.get(entry.tenant_id)
                if cur is None:
                    merged[entry.tenant_id] = entry
                else:
                    if entry.status != "ACTIVE":
                        cur.status = entry.status
                    cur.active_leases += entry.active_leases
                    cur.tainted_traces += entry.tainted_traces
                    cur.quarantined_docs += entry.quarantined_docs
                    for nid in entry.node_ids:
                        if nid not in cur.node_ids:
                            cur.node_ids.append(nid)

        recent = self.mirror_store.query_events(
            window_hours=self.config.default_window_hours,
            tenant_id=tenant_scope,
            limit=5000,
        )
        for ev in recent:
            if ev.status.startswith("BLOCKED") or ev.status in {"DENY", "QUARANTINED"}:
                entry = merged.setdefault(
                    ev.tenant_id,
                    TenantOverview(tenant_id=ev.tenant_id, status="ACTIVE"),
                )
                entry.security_blocks_window += 1
                if ev.node_id not in entry.node_ids:
                    entry.node_ids.append(ev.node_id)
        return sorted(merged.values(), key=lambda t: t.tenant_id)
