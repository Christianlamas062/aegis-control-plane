"""Idempotent local .env and Ed25519 keypair bootstrapper for the Aegis Ecosystem."""

from __future__ import annotations

import base64
import os
from pathlib import Path
import secrets

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

WORKSPACE_ROOT = Path(__file__).resolve().parents[2]
CP_ROOT = Path(__file__).resolve().parents[1]
KEYS_DIR = WORKSPACE_ROOT / ".aegis-keys"
ENV_PATH = CP_ROOT / ".env"


def _parse_existing_env(env_path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not env_path.is_file():
        return values
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip().strip("\"'")
    return values


def _ensure_gitignore(gitignore_path: Path, patterns: tuple[str, ...]) -> None:
    existing_lines: list[str] = []
    if gitignore_path.is_file():
        existing_lines = gitignore_path.read_text(encoding="utf-8").splitlines()
    existing_set = {ln.strip() for ln in existing_lines}
    added = [p for p in patterns if p not in existing_set]
    if added:
        merged = existing_lines + ([""] if existing_lines and existing_lines[-1] != "" else []) + added
        gitignore_path.write_text("\n".join(merged) + "\n", encoding="utf-8")


def _ensure_ed25519_pair(priv_path: Path, pub_path: Path) -> bool:
    if priv_path.is_file() and pub_path.is_file():
        return False
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_path.write_bytes(priv_pem)
    pub_path.write_bytes(pub_pem)
    return True


def bootstrap_local_environment(
    *,
    env_path: Path = ENV_PATH,
    keys_dir: Path = KEYS_DIR,
) -> dict[str, object]:
    """Generate persistent local `.env` secrets & Ed25519 PEM pairs without overwriting existing ones."""
    _ensure_gitignore(CP_ROOT / ".gitignore", (".env", "*.pem", ".aegis-keys/"))
    _ensure_gitignore(WORKSPACE_ROOT / ".gitignore", (".env", "*.pem", ".aegis-keys/"))

    existing = _parse_existing_env(env_path)
    created_env_keys: list[str] = []
    defaults = {
        "AEGIS_CONTROL_PLANE_ADMIN_TOKEN": lambda: secrets.token_urlsafe(32),
        "AEGIS_S2S_SIGNING_SECRET": lambda: secrets.token_urlsafe(32),
        "AEGIS_MASTER_KEK": lambda: base64.b64encode(os.urandom(32)).decode("ascii"),
    }
    for key, gen in defaults.items():
        if not existing.get(key):
            existing[key] = gen()
            created_env_keys.append(key)

    ordered_keys = list(defaults.keys()) + [k for k in existing if k not in defaults]
    env_lines = [f"{k}={existing[k]}" for k in ordered_keys]
    env_path.write_text("\n".join(env_lines) + "\n", encoding="utf-8")

    fw_priv = keys_dir / "firewall_context_private.pem"
    fw_pub = keys_dir / "firewall_context_public.pem"
    ex_priv = keys_dir / "host_executor_private.pem"
    ex_pub = keys_dir / "host_executor_public.pem"

    fw_created = _ensure_ed25519_pair(fw_priv, fw_pub)
    ex_created = _ensure_ed25519_pair(ex_priv, ex_pub)

    return {
        "env_path": str(env_path),
        "created_env_keys": created_env_keys,
        "keys_dir": str(keys_dir),
        "firewall_keypair_created": fw_created,
        "executor_keypair_created": ex_created,
    }


if __name__ == "__main__":
    summary = bootstrap_local_environment()
    print("Bootstrap summary:")
    print(f"  env_path={summary['env_path']} (created_keys={summary['created_env_keys']})")
    print(
        f"  keys_dir={summary['keys_dir']} | "
        f"firewall_created={summary['firewall_keypair_created']} | "
        f"executor_created={summary['executor_keypair_created']}"
    )
