"""Public exports for `aegis-control-plane` Zero-Trust Multi-Node Control Plane."""

from __future__ import annotations

from typing import Any

from aegis_control_plane.aggregator import ControlPlaneAggregator
from aegis_control_plane.alerts import (
    AlertSinkPort,
    InMemoryAlertSink,
    WebhookAlertSink,
    evaluate_and_dispatch_alerts,
)
from aegis_control_plane.auth import (
    AuthError,
    AuthManager,
    CsrfValidationError,
    ForbiddenRoleError,
    InvalidS2SSignatureError,
    Principal,
    build_s2s_headers,
    verify_s2s_headers,
)
from aegis_control_plane.config import (
    RuntimeSecrets,
    StartupConfigError,
    load_control_plane_config,
    load_runtime_secrets,
)
from aegis_control_plane.mirror_store import MirrorStorePort, SqliteMirrorStore
from aegis_control_plane.models import (
    ControlPlaneConfig,
    EditablePolicyConfig,
    ForensicBundle,
    GlobalKPIs,
    HitlDecisionRequest,
    KillSwitchRequest,
    MirroredEvent,
    NodeConfig,
    NodeHealth,
    OperatorAuditRecord,
    PolicyUpdateRequest,
    PolicyUpdateResult,
    SecurityAlert,
    SourceTelemetryBatch,
    SourceTelemetryEvent,
    TelemetryBatchIngestRequest,
    TenantOverview,
    TraceSpan,
    TraceWaterfall,
    UnifiedHitlItem,
)
from aegis_control_plane.policy_editor import PolicyEditError, SafePolicyEditor
from aegis_control_plane.sources import HttpPullSource, SqliteRoSource, TelemetrySourcePort
from aegis_control_plane.upstream import UpstreamActionDispatcher, UpstreamActionError

__all__ = [
    "AlertSinkPort",
    "AuthError",
    "AuthManager",
    "ControlPlaneAggregator",
    "ControlPlaneConfig",
    "CsrfValidationError",
    "EditablePolicyConfig",
    "ForbiddenRoleError",
    "ForensicBundle",
    "GlobalKPIs",
    "HitlDecisionRequest",
    "HttpPullSource",
    "InMemoryAlertSink",
    "InvalidS2SSignatureError",
    "KillSwitchRequest",
    "MirrorStorePort",
    "MirroredEvent",
    "NodeConfig",
    "NodeHealth",
    "OperatorAuditRecord",
    "PolicyEditError",
    "PolicyUpdateRequest",
    "PolicyUpdateResult",
    "Principal",
    "RuntimeSecrets",
    "SafePolicyEditor",
    "SecurityAlert",
    "SourceTelemetryBatch",
    "SourceTelemetryEvent",
    "SqliteMirrorStore",
    "SqliteRoSource",
    "StartupConfigError",
    "TelemetryBatchIngestRequest",
    "TelemetrySourcePort",
    "TenantOverview",
    "TraceSpan",
    "TraceWaterfall",
    "UnifiedHitlItem",
    "UpstreamActionDispatcher",
    "UpstreamActionError",
    "WebhookAlertSink",
    "build_s2s_headers",
    "create_app",
    "evaluate_and_dispatch_alerts",
    "load_control_plane_config",
    "load_runtime_secrets",
    "verify_s2s_headers",
]


def __getattr__(name: str) -> Any:
    if name == "create_app":
        from aegis_control_plane.api import create_app

        return create_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
