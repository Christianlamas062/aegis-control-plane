"""Strict Pydantic v2 data contracts for `aegis-control-plane` multi-node aggregation & governance."""

from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

NODE_ID_PATTERN = r"^[a-z0-9][a-z0-9_-]{1,62}$"
NODE_ID_RE = re.compile(NODE_ID_PATTERN)

NodeGroup = Literal["security_core", "ingest_edge", "swarm_governance", "meta_lifecycle"]
SourceAdapter = Literal["auto", "firewall", "rag", "vault", "generic_v1"]

DOMAIN_ORDER: tuple[NodeGroup, ...] = (
    "security_core",
    "ingest_edge",
    "swarm_governance",
    "meta_lifecycle",
)

DOMAIN_DISPLAY_NAMES: dict[str, str] = {
    "security_core": "Zero-Trust Perimeter",
    "ingest_edge": "Ingest & Edge Sensors",
    "swarm_governance": "Swarm Governance",
    "meta_lifecycle": "Auto-Crystallizer & Genesis",
}

ComponentName = str


def validate_node_id(value: str) -> str:
    """Validate `node_id` against strict safe identifier regex."""
    if not isinstance(value, str) or not NODE_ID_RE.fullmatch(value):
        raise ValueError(f"node_id {value!r} must match {NODE_ID_PATTERN}")
    return value


class NodeConfig(BaseModel):
    """Topology descriptor for one Aegis security node."""

    model_config = ConfigDict(extra="forbid")

    node_id: str
    component: ComponentName
    mode: Literal["sqlite_ro", "http_pull", "http_push"]
    region: str = Field(default="local", min_length=1, max_length=64)
    db_path: str | None = None
    base_url: str | None = None
    reload_endpoint: str | None = None
    group: NodeGroup = "security_core"
    display_group: str | None = None
    description: str = ""
    required: bool = True
    source_adapter: SourceAdapter = "auto"

    @field_validator("node_id", "component")
    @classmethod
    def _val_node_id(cls, v: str) -> str:
        return validate_node_id(v)

    @model_validator(mode="after")
    def _check_mode_fields(self) -> NodeConfig:
        if self.mode == "sqlite_ro" and not self.db_path:
            raise ValueError(f"Node {self.node_id!r} in mode sqlite_ro requires db_path")
        if self.mode == "http_pull" and not self.base_url:
            raise ValueError(f"Node {self.node_id!r} in mode http_pull requires base_url")
        if not self.display_group or not self.display_group.strip():
            self.display_group = DOMAIN_DISPLAY_NAMES.get(self.group, self.group)
        else:
            self.display_group = self.display_group.strip()
        return self


class NumericRange(BaseModel):
    """Inclusive min/max calibration bounds for safe policy keys."""

    model_config = ConfigDict(extra="forbid")

    min_value: float
    max_value: float

    @model_validator(mode="after")
    def _check_order(self) -> NumericRange:
        if self.min_value > self.max_value:
            raise ValueError("min_value must not exceed max_value")
        return self


class EditablePolicyConfig(BaseModel):
    """Whitelisted YAML policy target manageable from the Control Plane."""

    model_config = ConfigDict(extra="forbid")

    node_id: str
    file_path: str = Field(..., min_length=1)
    allowed_keys: list[str] = Field(default_factory=list)
    numeric_ranges: dict[str, NumericRange] = Field(default_factory=dict)


class ControlPlaneConfig(BaseModel):
    """Top-level declarative configuration loaded from `config/control_plane.yaml`."""

    model_config = ConfigDict(extra="forbid")

    state_db_path: str = "./data/control_plane_state.db"
    default_window_hours: int = Field(default=24, ge=1, le=720)
    max_window_hours: int = Field(default=720, ge=1, le=2160)
    cache_ttl_seconds: float = Field(default=2.0, ge=0.0, le=60.0)
    nodes: list[NodeConfig] = Field(default_factory=list)
    editable_policies: dict[str, EditablePolicyConfig] = Field(default_factory=dict)


class NodeHealth(BaseModel):
    """Operational availability and SQLite WAL telemetry for a single node."""

    model_config = ConfigDict(extra="forbid")

    node_id: str
    component: ComponentName
    mode: Literal["sqlite_ro", "http_pull", "http_push"]
    region: str = "local"
    group: NodeGroup = "security_core"
    display_group: str = "Zero-Trust Perimeter"
    description: str = ""
    required: bool = True
    status: Literal["ONLINE", "STANDBY", "DEGRADED", "OFFLINE"]
    wal_mode: str = "unknown"
    last_source_event_id: int = 0
    last_sync_at: str | None = None
    last_error: str | None = None


class SourceTelemetryEvent(BaseModel):
    """Normalized source telemetry record pulled via `TelemetrySourcePort` or pushed via S2S."""

    model_config = ConfigDict(extra="forbid")

    source_event_id: int = Field(..., ge=1)
    trace_id: str = Field(..., min_length=1, max_length=128)
    tenant_id: str = Field(..., min_length=1, max_length=128)
    component: str = Field(..., min_length=1, max_length=64)
    stage: str = Field(..., min_length=1, max_length=128)
    latency_ms: float = Field(default=0.0, ge=0.0)
    tokens_used: int = Field(default=0, ge=0)
    tokens_saved: int = Field(default=0, ge=0)
    status: str = Field(..., min_length=1, max_length=64)
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(..., min_length=1, max_length=64)


class SourceTelemetryBatch(BaseModel):
    """Incremental pull batch returned by `TelemetrySourcePort.pull_telemetry_since`."""

    model_config = ConfigDict(extra="forbid")

    events: list[SourceTelemetryEvent] = Field(default_factory=list)
    max_source_event_id: int = 0


class TelemetryBatchIngestRequest(BaseModel):
    """S2S signed push batch submitted by remote `http_push` edge nodes."""

    model_config = ConfigDict(extra="forbid")

    node_id: str
    region: str = Field(default="edge", min_length=1, max_length=64)
    component: ComponentName
    events: list[SourceTelemetryEvent] = Field(default_factory=list)
    watermarks: list[dict[str, Any]] = Field(default_factory=list)

    @field_validator("node_id")
    @classmethod
    def _val_node(cls, v: str) -> str:
        return validate_node_id(v)


class MirroredEvent(BaseModel):
    """Persisted normalized event stored inside `MirrorStorePort`."""

    model_config = ConfigDict(extra="forbid")

    id: int
    node_id: str
    region: str
    group: NodeGroup = "security_core"
    source_event_id: int
    trace_id: str
    tenant_id: str
    component: str
    stage: str
    latency_ms: float
    tokens_used: int
    tokens_saved: int
    status: str
    metadata: dict[str, Any]
    created_at: str
    ingested_at: str


class GlobalKPIs(BaseModel):
    """Windowed Control Plane KPI summary."""

    model_config = ConfigDict(extra="forbid")

    window_hours: int
    total_events: int
    total_traces: int
    p50_latency_ms: float
    p95_latency_ms: float
    tokens_used: int
    tokens_saved: int
    security_blocks: int
    nodes_online: int
    nodes_total: int


class TraceSpan(BaseModel):
    """Single cross-node stage span rendered in waterfall visualizations."""

    model_config = ConfigDict(extra="forbid")

    node_id: str
    region: str
    group: NodeGroup = "security_core"
    display_group: str = "Zero-Trust Perimeter"
    component: str
    stage: str
    latency_ms: float
    tokens_used: int
    tokens_saved: int
    status: str
    created_at: str
    bar_pct_bucket: int = Field(default=10, ge=0, le=100)


class TraceWaterfall(BaseModel):
    """Correlated cross-node/region waterfall for a single `trace_id`."""

    model_config = ConfigDict(extra="forbid")

    trace_id: str
    tenant_id: str
    total_latency_ms: float
    total_tokens_used: int
    total_tokens_saved: int
    bottleneck_stage: str | None = None
    bottleneck_node: str | None = None
    taint_watermark: dict[str, Any] | None = None
    spans: list[TraceSpan] = Field(default_factory=list)


class UnifiedHitlItem(BaseModel):
    """Pending HITL quarantine/approval item aggregated across RAG & Action Firewall nodes."""

    model_config = ConfigDict(extra="forbid")

    item_id: str
    source_type: Literal["RAG_QUARANTINE", "FIREWALL_APPROVAL"]
    node_id: str
    region: str
    trace_id: str
    tenant_id: str
    resource: str
    risk_score: int
    reason_codes: list[str] = Field(default_factory=list)
    excerpt: str = ""
    status: str
    created_at: str


class TenantOverview(BaseModel):
    """Multi-tenant posture aggregated across Vault leases, RAG docs, and Firewall hits."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str
    status: str
    backend: str = "local"
    vault_namespace: str | None = None
    active_leases: int = 0
    tainted_traces: int = 0
    quarantined_docs: int = 0
    security_blocks_window: int = 0
    node_ids: list[str] = Field(default_factory=list)


class KillSwitchRequest(BaseModel):
    """Explicit textual confirmation payload required for destructive kill-switches."""

    model_config = ConfigDict(extra="forbid")

    node_id: str
    tenant_id: str = Field(..., min_length=1, max_length=128)
    canonical_url: str | None = None
    reason: str = Field(..., min_length=1, max_length=256)
    confirmation: str = Field(..., min_length=1, max_length=512)
    crypto_shred: bool = False


class HitlDecisionRequest(BaseModel):
    """Operator decision dispatched upstream to resolve a queued HITL item."""

    model_config = ConfigDict(extra="forbid")

    node_id: str
    decision: Literal["APPROVE", "REJECT"]
    note: str = Field(default="", max_length=500)


class PolicyUpdateRequest(BaseModel):
    """Bounded whitelisted YAML parameter updates."""

    model_config = ConfigDict(extra="forbid")

    updates: dict[str, int | float] = Field(..., min_length=1)


class PolicyUpdateResult(BaseModel):
    """Honest operational outcome reporting live reload vs restart required."""

    model_config = ConfigDict(extra="forbid")

    ok: bool = True
    policy_name: str
    node_id: str
    updated_keys: dict[str, int | float]
    backup_path: str
    reload_status: Literal["LIVE_RELOADED", "RESTART_REQUIRED"]
    detail: str = ""


class SecurityAlert(BaseModel):
    """Deduplicated high-severity security alert dispatched via `AlertSinkPort`."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str
    dedup_key: str
    trace_id: str
    tenant_id: str
    node_id: str
    component: str
    severity: Literal["HIGH", "CRITICAL"]
    status_code: str
    message: str
    dispatched: bool = True
    created_at: str


class OperatorAuditRecord(BaseModel):
    """Tamper-evident operator action log stored in `operator_audit_log`."""

    model_config = ConfigDict(extra="forbid")

    audit_id: str
    operator_id: str
    role: Literal["ADMIN", "AUDITOR_READONLY"]
    action: str
    target: str
    tenant_id: str | None = None
    reason: str = ""
    status: str
    response_summary: dict[str, Any] = Field(default_factory=dict)
    created_at: str


class ForensicBundle(BaseModel):
    """HMAC-SHA256 signed incident export combining waterfall, alerts & operator audit log."""

    model_config = ConfigDict(extra="forbid")

    bundle_id: str
    trace_id: str
    generated_at: str
    waterfall: TraceWaterfall
    alerts: list[SecurityAlert] = Field(default_factory=list)
    operator_actions: list[OperatorAuditRecord] = Field(default_factory=list)
    signature_alg: Literal["HMAC-SHA256"] = "HMAC-SHA256"
    bundle_signature_sha256: str
