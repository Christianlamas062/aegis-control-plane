"""S2S HMAC-signed upstream action dispatcher for HITL, kill-switches, and policy reloads."""

from __future__ import annotations

import json
from typing import Any
import uuid

import httpx

from aegis_control_plane.auth import Principal, build_s2s_headers
from aegis_control_plane.mirror_store import MirrorStorePort, utc_now_iso
from aegis_control_plane.models import NodeConfig, OperatorAuditRecord


class UpstreamActionError(Exception):
    """Raised when confirmation fails or upstream node is unreachable/unconfigured."""

    def __init__(self, status_code: int, detail: str) -> None:
        self.status_code = status_code
        self.detail = detail
        super().__init__(detail)


class UpstreamActionDispatcher:
    """Signs & dispatches operator mutations upstream and logs every attempt in `operator_audit_log`."""

    def __init__(
        self,
        *,
        nodes_by_id: dict[str, NodeConfig],
        s2s_secret: str,
        mirror_store: MirrorStorePort,
        transports_by_node: dict[str, httpx.BaseTransport] | None = None,
        timeout_sec: float = 5.0,
    ) -> None:
        self.nodes_by_id = dict(nodes_by_id)
        self._s2s_secret = s2s_secret
        self.mirror_store = mirror_store
        self.transports_by_node = dict(transports_by_node or {})
        self._timeout = timeout_sec

    def _post_s2s(
        self,
        node: NodeConfig,
        path: str,
        payload: dict[str, Any],
        *,
        override_url: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if not node.base_url and not override_url:
            raise UpstreamActionError(
                409,
                f"Node {node.node_id!r} has no upstream base_url configured for remote actions",
            )
        target_url = override_url or f"{node.base_url.rstrip('/')}{path}"  # type: ignore[union-attr]
        body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            **build_s2s_headers(node.node_id, "POST", path, body_bytes, self._s2s_secret),
        }
        transport = self.transports_by_node.get(node.node_id)
        try:
            with httpx.Client(
                transport=transport, timeout=self._timeout, follow_redirects=False
            ) as client:
                resp = client.post(target_url, content=body_bytes, headers=headers)
        except httpx.HTTPError as exc:
            raise UpstreamActionError(502, f"Upstream transport error for {node.node_id}: {exc}") from exc

        try:
            data = resp.json()
            if not isinstance(data, dict):
                data = {"raw": data}
        except Exception:
            data = {"text": resp.text[:240]}
        return resp.status_code, data

    def _audit(
        self,
        *,
        principal: Principal,
        action: str,
        target: str,
        tenant_id: str | None,
        reason: str,
        status: str,
        response_summary: dict[str, Any],
    ) -> None:
        self.mirror_store.record_operator_audit(
            OperatorAuditRecord(
                audit_id=f"aud-{uuid.uuid4().hex[:18]}",
                operator_id=principal.actor_id,
                role=principal.role,
                action=action,
                target=target,
                tenant_id=tenant_id,
                reason=reason,
                status=status,
                response_summary=response_summary,
                created_at=utc_now_iso(),
            )
        )

    def submit_rag_quarantine_decision(
        self,
        *,
        principal: Principal,
        node_id: str,
        quarantine_id: str,
        decision: str,
        note: str,
    ) -> dict[str, Any]:
        """Dispatch APPROVE/REJECT decision to `aegis-rag-ingest` quarantine queue."""
        node = self.nodes_by_id.get(node_id)
        if node is None:
            raise UpstreamActionError(404, f"Unknown node_id: {node_id!r}")
        path = f"/v1/quarantine/{quarantine_id}/decision"
        payload = {"decision": decision, "reviewed_by": principal.actor_id, "note": note}
        code, data = self._post_s2s(node, path, payload)
        ok = 200 <= code < 300
        self._audit(
            principal=principal,
            action="HITL_RAG_DECISION",
            target=f"{node_id}:{quarantine_id}",
            tenant_id=data.get("tenant_id"),
            reason=f"{decision}: {note}".strip(),
            status="SUCCEEDED" if ok else f"FAILED_{code}",
            response_summary=data,
        )
        if not ok:
            raise UpstreamActionError(code, str(data.get("detail") or f"Upstream HTTP {code}"))
        return {"ok": True, "node_id": node_id, "upstream": data}

    def trigger_rag_revoke(
        self,
        *,
        principal: Principal,
        node_id: str,
        tenant_id: str,
        canonical_url: str,
        reason: str,
        confirmation: str,
    ) -> dict[str, Any]:
        """Enforce exact phrase `REVOKE <canonical_url>` then trigger RAG kill-switch."""
        expected = f"REVOKE {canonical_url}"
        if confirmation != expected:
            self._audit(
                principal=principal,
                action="KILL_SWITCH_RAG_REVOKE",
                target=f"{node_id}:{canonical_url}",
                tenant_id=tenant_id,
                reason=reason,
                status="REJECTED_CONFIRMATION",
                response_summary={"expected_format": "REVOKE <canonical_url>"},
            )
            raise UpstreamActionError(
                422, f"Confirmation mismatch: expected exact string {expected!r}"
            )
        node = self.nodes_by_id.get(node_id)
        if node is None:
            raise UpstreamActionError(404, f"Unknown node_id: {node_id!r}")
        path = "/v1/revoke"
        payload = {"tenant_id": tenant_id, "canonical_url": canonical_url, "reason": reason}
        code, data = self._post_s2s(node, path, payload)
        ok = 200 <= code < 300
        self._audit(
            principal=principal,
            action="KILL_SWITCH_RAG_REVOKE",
            target=f"{node_id}:{canonical_url}",
            tenant_id=tenant_id,
            reason=reason,
            status="SUCCEEDED" if ok else f"FAILED_{code}",
            response_summary=data,
        )
        if not ok:
            raise UpstreamActionError(code, str(data.get("detail") or f"Upstream HTTP {code}"))
        return {"ok": True, "node_id": node_id, "upstream": data}

    def trigger_tenant_suspend(
        self,
        *,
        principal: Principal,
        node_id: str,
        tenant_id: str,
        reason: str,
        confirmation: str,
        crypto_shred: bool = False,
    ) -> dict[str, Any]:
        """Enforce exact phrase `SUSPEND <tenant_id>` then dispatch Vault tenant kill-switch."""
        expected = f"SUSPEND {tenant_id}"
        if confirmation != expected:
            self._audit(
                principal=principal,
                action="KILL_SWITCH_TENANT_SUSPEND",
                target=f"{node_id}:{tenant_id}",
                tenant_id=tenant_id,
                reason=reason,
                status="REJECTED_CONFIRMATION",
                response_summary={"expected_format": "SUSPEND <tenant_id>"},
            )
            raise UpstreamActionError(
                422, f"Confirmation mismatch: expected exact string {expected!r}"
            )
        node = self.nodes_by_id.get(node_id)
        if node is None:
            raise UpstreamActionError(404, f"Unknown node_id: {node_id!r}")
        path = f"/v1/tenants/{tenant_id}/suspend"
        payload = {"reason": reason, "crypto_shred": bool(crypto_shred)}
        code, data = self._post_s2s(node, path, payload)
        ok = 200 <= code < 300
        self._audit(
            principal=principal,
            action="KILL_SWITCH_TENANT_SUSPEND",
            target=f"{node_id}:{tenant_id}",
            tenant_id=tenant_id,
            reason=reason,
            status="SUCCEEDED" if ok else f"FAILED_{code}",
            response_summary=data,
        )
        if not ok:
            raise UpstreamActionError(code, str(data.get("detail") or f"Upstream HTTP {code}"))
        return {"ok": True, "node_id": node_id, "upstream": data}

    def notify_policy_reload(self, node_id: str, *, policy_name: str) -> tuple[str, str]:
        """Notify node reload endpoint if configured; return `LIVE_RELOADED` iff HTTP 200."""
        node = self.nodes_by_id.get(node_id)
        if node is None or not node.reload_endpoint:
            return "RESTART_REQUIRED", "No reload_endpoint configured on node"
        try:
            code, _ = self._post_s2s(
                node,
                "/v1/policy/reload",
                {"policy_name": policy_name},
                override_url=node.reload_endpoint,
            )
        except UpstreamActionError as exc:
            return "RESTART_REQUIRED", exc.detail
        if code == 200:
            return "LIVE_RELOADED", f"Node {node_id} confirmed live policy reload (HTTP 200)"
        return "RESTART_REQUIRED", f"Node {node_id} returned HTTP {code}; restart required"
