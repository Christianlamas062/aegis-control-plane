"""Abstract `TelemetrySourcePort` decoupling Control Plane from local vs remote node storage."""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from aegis_control_plane.models import (
    NodeHealth,
    SourceTelemetryBatch,
    TenantOverview,
    UnifiedHitlItem,
)


@runtime_checkable
class TelemetrySourcePort(Protocol):
    """Port implemented by `SqliteRoSource`, `HttpPullSource`, or custom remote adapters."""

    def pull_telemetry_since(
        self, since_event_id: int, limit: int = 500
    ) -> SourceTelemetryBatch:
        """Fetch normalized telemetry records strictly newer than `since_event_id`."""
        ...

    def fetch_hitl_items(self) -> list[UnifiedHitlItem]:
        """Fetch pending HITL items (RAG quarantine or Firewall approvals) from node."""
        ...

    def fetch_tenants_snapshot(self) -> list[TenantOverview]:
        """Fetch multi-tenant operational counters and status from node."""
        ...

    def fetch_taint_watermarks(self) -> list[dict[str, Any]]:
        """Fetch Biba trace taint watermarks tracked by the node."""
        ...

    def health_check(self) -> NodeHealth:
        """Probe node availability and WAL/backend health cleanly."""
        ...
