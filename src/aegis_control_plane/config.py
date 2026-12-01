"""Fail-closed configuration & runtime secret loader for `aegis-control-plane`."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import secrets
from typing import Any

import yaml

from aegis_control_plane.models import ControlPlaneConfig

DEFAULT_CONTROL_PLANE_CONFIG_PATH = (
    Path(__file__).resolve().parents[2] / "config" / "control_plane.yaml"
)


class StartupConfigError(Exception):
    """Raised when required Control Plane tokens or secrets are missing or weak."""


@dataclass(frozen=True)
class RuntimeSecrets:
    """Validated Control Plane runtime secrets (never written to disk or HTML)."""

    admin_token: str
    s2s_signing_secret: str
    auditor_token: str | None = None
    auditor_tenant_scope: str | None = None


def load_control_plane_config(path: str | Path | None = None) -> ControlPlaneConfig:
    """Load and validate `config/control_plane.yaml` via Pydantic v2."""
    env_raw = (os.getenv("AEGIS_CONTROL_PLANE_CONFIG") or "").strip() if path is None else ""
    target = (
        Path(path)
        if path is not None
        else (Path(env_raw) if env_raw else DEFAULT_CONTROL_PLANE_CONFIG_PATH)
    )
    if not target.is_file():
        raise FileNotFoundError(f"Control plane config file not found: {target}")
    raw_data: Any = yaml.safe_load(target.read_text(encoding="utf-8"))
    if raw_data is None:
        raw_data = {}
    if not isinstance(raw_data, dict):
        raise ValueError(f"Expected YAML mapping root in {target}")
    return ControlPlaneConfig.model_validate(raw_data)


def load_dotenv_file(dotenv_path: str | Path) -> int:
    """Lightweight stdlib `.env` loader injecting missing keys via `os.environ.setdefault`."""
    target = Path(dotenv_path)
    if not target.is_file():
        return 0
    loaded = 0
    for raw_line in target.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        clean_key = key.strip()
        clean_val = value.strip().strip("\"'")
        if clean_key and clean_key not in os.environ:
            os.environ.setdefault(clean_key, clean_val)
            loaded += 1
    return loaded


def load_runtime_secrets(
    *,
    allow_ephemeral_dev_keys: bool = False,
    dotenv_path: str | Path | None = None,
) -> RuntimeSecrets:
    """Load ADMIN, S2S, and optional AUDITOR secrets fail-closed (>= 24 chars required)."""
    if dotenv_path is not None:
        load_dotenv_file(dotenv_path)
    elif not os.getenv("PYTEST_CURRENT_TEST"):
        cwd_env = Path(".env")
        pkg_env = DEFAULT_CONTROL_PLANE_CONFIG_PATH.parents[1] / ".env"
        if cwd_env.is_file():
            load_dotenv_file(cwd_env)
        elif pkg_env.is_file():
            load_dotenv_file(pkg_env)

    admin_token = (os.getenv("AEGIS_CONTROL_PLANE_ADMIN_TOKEN") or "").strip()
    s2s_secret = (os.getenv("AEGIS_S2S_SIGNING_SECRET") or "").strip()
    auditor_token = (os.getenv("AEGIS_CONTROL_PLANE_AUDITOR_TOKEN") or "").strip() or None
    auditor_scope = (os.getenv("AEGIS_AUDITOR_TENANT_SCOPE") or "").strip() or None

    if not admin_token:
        if allow_ephemeral_dev_keys:
            admin_token = f"dev-admin-{secrets.token_urlsafe(24)}"
        else:
            raise StartupConfigError(
                "Missing AEGIS_CONTROL_PLANE_ADMIN_TOKEN (fail-closed startup)"
            )
    if len(admin_token) < 24:
        raise StartupConfigError(
            "AEGIS_CONTROL_PLANE_ADMIN_TOKEN must be at least 24 characters"
        )

    if not s2s_secret:
        if allow_ephemeral_dev_keys:
            s2s_secret = f"dev-s2s-{secrets.token_urlsafe(24)}"
        else:
            raise StartupConfigError(
                "Missing AEGIS_S2S_SIGNING_SECRET (fail-closed startup)"
            )
    if len(s2s_secret) < 24:
        raise StartupConfigError(
            "AEGIS_S2S_SIGNING_SECRET must be at least 24 characters"
        )

    if auditor_token is not None and len(auditor_token) < 16:
        raise StartupConfigError(
            "AEGIS_CONTROL_PLANE_AUDITOR_TOKEN must be at least 16 characters when set"
        )

    return RuntimeSecrets(
        admin_token=admin_token,
        s2s_signing_secret=s2s_secret,
        auditor_token=auditor_token,
        auditor_tenant_scope=auditor_scope,
    )
