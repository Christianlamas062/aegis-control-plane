"""AlertSinkPort and deduplicated real-time security alert dispatcher."""

from __future__ import annotations

import threading
from typing import Protocol, runtime_checkable
import uuid

import httpx

from aegis_control_plane.auth import build_s2s_headers
from aegis_control_plane.mirror_store import MirrorStorePort, utc_now_iso
from aegis_control_plane.models import MirroredEvent, SecurityAlert

CRITICAL_ALERT_STATUSES: frozenset[str] = frozenset(
    {
        "BLOCKED_BIBA_RATCHET_REPLAY",
        "BLOCKED_BIBA_TAINT",
        "BLOCKED_SSRF",
        "BLOCKED_CROSS_TENANT",
        "QUARANTINED",
    }
)


@runtime_checkable
class AlertSinkPort(Protocol):
    """Notification sink triggered when critical Zero-Trust violations enter the Control Plane."""

    def send_alert(self, alert: SecurityAlert) -> bool:
        """Deliver alert to external SIEM/Slack/Webhook and return True if acknowledged."""
        ...


class InMemoryAlertSink:
    """Thread-safe in-memory alert collector for tests and local demos."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.alerts: list[SecurityAlert] = []

    def send_alert(self, alert: SecurityAlert) -> bool:
        with self._lock:
            self.alerts.append(alert)
        return True


class WebhookAlertSink:
    """S2S HMAC-signed HTTP webhook alert dispatcher supporting `httpx.BaseTransport`."""

    def __init__(
        self,
        webhook_url: str,
        *,
        s2s_secret: str,
        node_id: str = "control-plane",
        transport: httpx.BaseTransport | None = None,
        timeout_sec: float = 3.0,
    ) -> None:
        self.webhook_url = webhook_url
        self._s2s_secret = s2s_secret
        self._node_id = node_id
        self._transport = transport
        self._timeout = timeout_sec

    def send_alert(self, alert: SecurityAlert) -> bool:
        body = alert.model_dump_json().encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            **build_s2s_headers(self._node_id, "POST", "/alerts", body, self._s2s_secret),
        }
        try:
            with httpx.Client(
                transport=self._transport, timeout=self._timeout, follow_redirects=False
            ) as client:
                resp = client.post(self.webhook_url, content=body, headers=headers)
            return 200 <= resp.status_code < 300
        except httpx.HTTPError:
            return False


def evaluate_and_dispatch_alerts(
    events: list[MirroredEvent],
    *,
    mirror_store: MirrorStorePort,
    alert_sink: AlertSinkPort,
) -> list[SecurityAlert]:
    """Deduplicate critical mirrored events and dispatch newly created alerts once."""
    dispatched_alerts: list[SecurityAlert] = []
    now = utc_now_iso()
    for ev in events:
        if ev.status not in CRITICAL_ALERT_STATUSES:
            continue
        dedup_key = f"{ev.node_id}:{ev.trace_id}:{ev.status}"
        severity = (
            "CRITICAL"
            if ev.status in {"BLOCKED_BIBA_RATCHET_REPLAY", "BLOCKED_SSRF", "BLOCKED_CROSS_TENANT"}
            else "HIGH"
        )
        alert = SecurityAlert(
            alert_id=f"alt-{uuid.uuid4().hex[:18]}",
            dedup_key=dedup_key,
            trace_id=ev.trace_id,
            tenant_id=ev.tenant_id,
            node_id=ev.node_id,
            component=ev.component,
            severity=severity,  # type: ignore[arg-type]
            status_code=ev.status,
            message=f"[{ev.component}@{ev.node_id}] {ev.status} during stage {ev.stage}",
            dispatched=True,
            created_at=now,
        )
        if mirror_store.record_alert(alert):
            alert_sink.send_alert(alert)
            dispatched_alerts.append(alert)
    return dispatched_alerts
