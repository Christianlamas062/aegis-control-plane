"""Remote S2S HMAC-signed `http_pull` telemetry source adapter (`httpx.BaseTransport` injectable)."""

from __future__ import annotations

from typing import Any

import httpx

from aegis_control_plane.auth import build_s2s_headers
from aegis_control_plane.models import (
    NodeConfig,
    NodeHealth,
    SourceTelemetryBatch,
    TenantOverview,
    UnifiedHitlItem,
)


class HttpPullSource:
    """Pulls telemetry, HITL items, tenant state & watermarks from remote nodes via S2S HMAC."""

    def __init__(
        self,
        node: NodeConfig,
        *,
        s2s_secret: str,
        transport: httpx.BaseTransport | None = None,
        timeout_sec: float = 4.0,
    ) -> None:
        if not node.base_url:
            raise ValueError(f"HttpPullSource requires base_url for {node.node_id!r}")
        self.node = node
        self.base_url = node.base_url.rstrip("/")
        self._s2s_secret = s2s_secret
        self._transport = transport
        self._timeout = timeout_sec

    def _signed_get(self, path: str, *, params: dict[str, Any] | None = None) -> httpx.Response:
        headers = build_s2s_headers(
            self.node.node_id, "GET", path, b"", self._s2s_secret
        )
        with httpx.Client(
            transport=self._transport, timeout=self._timeout, follow_redirects=False
        ) as client:
            return client.get(f"{self.base_url}{path}", headers=headers, params=params)

    def health_check(self) -> NodeHealth:
        try:
            resp = self._signed_get("/health")
            if resp.status_code != 200:
                return NodeHealth(
                    node_id=self.node.node_id,
                    component=self.node.component,
                    mode=self.node.mode,
                    region=self.node.region,
                    status="DEGRADED",
                    wal_mode="http",
                    last_error=f"Health returned HTTP {resp.status_code}",
                )
            data = resp.json()
            return NodeHealth(
                node_id=self.node.node_id,
                component=self.node.component,
                mode=self.node.mode,
                region=self.node.region,
                status="ONLINE",
                wal_mode=str(data.get("journal_mode", "wal")),
            )
        except Exception as exc:
            return NodeHealth(
                node_id=self.node.node_id,
                component=self.node.component,
                mode=self.node.mode,
                region=self.node.region,
                status="OFFLINE",
                wal_mode="unreachable",
                last_error=str(exc)[:200],
            )

    def pull_telemetry_since(
        self, since_event_id: int, limit: int = 500
    ) -> SourceTelemetryBatch:
        resp = self._signed_get(
            "/v1/telemetry/export",
            params={"since_id": since_event_id, "limit": limit},
        )
        resp.raise_for_status()
        return SourceTelemetryBatch.model_validate(resp.json())

    def fetch_hitl_items(self) -> list[UnifiedHitlItem]:
        try:
            resp = self._signed_get("/v1/hitl")
        except httpx.HTTPError:
            return []
        if resp.status_code == 404 or resp.status_code >= 400:
            return []
        raw_items = resp.json().get("items") or []
        return [UnifiedHitlItem.model_validate(item) for item in raw_items]

    def fetch_tenants_snapshot(self) -> list[TenantOverview]:
        try:
            resp = self._signed_get("/v1/tenants/snapshot")
        except httpx.HTTPError:
            return []
        if resp.status_code == 404 or resp.status_code >= 400:
            return []
        raw_items = resp.json().get("tenants") or []
        results: list[TenantOverview] = []
        for entry in raw_items:
            t_obj = TenantOverview.model_validate(entry)
            if self.node.node_id not in t_obj.node_ids:
                t_obj.node_ids.append(self.node.node_id)
            results.append(t_obj)
        return results

    def fetch_taint_watermarks(self) -> list[dict[str, Any]]:
        try:
            resp = self._signed_get("/v1/watermarks")
        except httpx.HTTPError:
            return []
        if resp.status_code == 404 or resp.status_code >= 400:
            return []
        out: list[dict[str, Any]] = []
        for entry in resp.json().get("watermarks") or []:
            row = dict(entry)
            row.setdefault("node_id", self.node.node_id)
            out.append(row)
        return out
