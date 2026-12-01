"""Whitelisted atomic YAML policy editor reporting honest LIVE_RELOADED vs RESTART_REQUIRED."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
from typing import Any
import uuid

import yaml

from aegis_control_plane.auth import Principal
from aegis_control_plane.mirror_store import MirrorStorePort, utc_now_iso
from aegis_control_plane.models import (
    EditablePolicyConfig,
    OperatorAuditRecord,
    PolicyUpdateResult,
)
from aegis_control_plane.upstream import UpstreamActionDispatcher


class PolicyEditError(Exception):
    """Raised when policy update targets unknown policy, unsafe path, key, or range."""

    def __init__(self, status_code: int, detail: str) -> None:
        self.status_code = status_code
        self.detail = detail
        super().__init__(detail)


class SafePolicyEditor:
    """Edits only whitelisted YAML keys within declarative bounds, creates `.bak`, and replaces atomically."""

    def __init__(
        self,
        *,
        editable_policies: dict[str, EditablePolicyConfig],
        upstream: UpstreamActionDispatcher,
        mirror_store: MirrorStorePort,
    ) -> None:
        self.editable_policies = dict(editable_policies)
        self.upstream = upstream
        self.mirror_store = mirror_store

    def list_policies(self) -> list[dict[str, Any]]:
        """Read current values safely for all configured whitelisted policies."""
        items: list[dict[str, Any]] = []
        for name, cfg in sorted(self.editable_policies.items()):
            path = Path(cfg.file_path)
            current: dict[str, Any] = {}
            exists = path.is_file()
            if exists:
                loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
                if isinstance(loaded, dict):
                    current = {k: loaded.get(k) for k in cfg.allowed_keys if k in loaded}
            items.append(
                {
                    "policy_name": name,
                    "node_id": cfg.node_id,
                    "file_exists": exists,
                    "allowed_keys": list(cfg.allowed_keys),
                    "numeric_ranges": {
                        k: v.model_dump() for k, v in cfg.numeric_ranges.items()
                    },
                    "current_values": current,
                }
            )
        return items

    def update_policy(
        self,
        *,
        principal: Principal,
        policy_name: str,
        updates: dict[str, int | float],
    ) -> PolicyUpdateResult:
        """Validate whitelist & numeric ranges, create `.bak`, replace atomically & attempt reload."""
        cfg = self.editable_policies.get(policy_name)
        if cfg is None:
            raise PolicyEditError(404, f"Unknown or non-editable policy: {policy_name!r}")

        if ".." in cfg.file_path or "\x00" in cfg.file_path:
            raise PolicyEditError(400, "Unsafe policy file_path blocked")
        target = Path(cfg.file_path)
        if not target.is_file():
            raise PolicyEditError(404, f"Target YAML file missing on disk: {target.name}")

        allowed = set(cfg.allowed_keys)
        for key, value in updates.items():
            if key not in allowed:
                raise PolicyEditError(403, f"Key {key!r} is not whitelisted for {policy_name!r}")
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise PolicyEditError(422, f"Key {key!r} must be numeric")
            rng = cfg.numeric_ranges.get(key)
            if rng is not None and (value < rng.min_value or value > rng.max_value):
                raise PolicyEditError(
                    422,
                    f"Value {value} for {key!r} outside allowed bounds [{rng.min_value}, {rng.max_value}]",
                )

        raw_text = target.read_text(encoding="utf-8")
        doc = yaml.safe_load(raw_text) or {}
        if not isinstance(doc, dict):
            raise PolicyEditError(422, "Policy YAML root must be a mapping")

        backup_path = target.with_suffix(target.suffix + ".bak")
        backup_path.write_text(raw_text, encoding="utf-8")

        for key, value in updates.items():
            doc[key] = value

        serialized = yaml.safe_dump(doc, sort_keys=False)
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=str(target.parent),
                prefix=f".{target.stem}_",
                suffix=".tmp",
                delete=False,
            ) as tf:
                tf.write(serialized)
                tmp_path = Path(tf.name)
            os.replace(str(tmp_path), str(target))
        finally:
            if tmp_path is not None and tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

        reload_status, detail = self.upstream.notify_policy_reload(
            cfg.node_id, policy_name=policy_name
        )

        self.mirror_store.record_operator_audit(
            OperatorAuditRecord(
                audit_id=f"aud-{uuid.uuid4().hex[:18]}",
                operator_id=principal.actor_id,
                role=principal.role,
                action="POLICY_UPDATE",
                target=policy_name,
                tenant_id=None,
                reason=f"Updated keys: {sorted(updates.keys())}",
                status=reload_status,
                response_summary={"updated_keys": updates, "detail": detail},
                created_at=utc_now_iso(),
            )
        )

        return PolicyUpdateResult(
            ok=True,
            policy_name=policy_name,
            node_id=cfg.node_id,
            updated_keys=dict(updates),
            backup_path=str(backup_path),
            reload_status=reload_status,  # type: ignore[arg-type]
            detail=detail,
        )
