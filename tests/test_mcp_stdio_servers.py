"""Automated stdio JSON-RPC 2.0 subprocess tests for all three Aegis MCP servers."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegis_rag_ingest.vault_notifier import LocalSqliteVaultTaintFallback
from aegis_tenant_vault.crypto import verify_context_token
from aegis_tenant_vault.ledger import VaultLedger


def _write_temp_ed25519_keypair(keys_dir: Path, stem: str) -> tuple[Path, Path]:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_path = keys_dir / f"{stem}_private.pem"
    pub_path = keys_dir / f"{stem}_public.pem"
    priv_path.write_bytes(
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    pub_path.write_bytes(
        pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return priv_path, pub_path


def _run_mcp_stdio_session(
    module: str,
    env_overrides: dict[str, str],
    tool_calls: list[tuple[str, dict[str, Any]]],
) -> tuple[dict[int, dict[str, Any]], str]:
    env = os.environ.copy()
    env.pop("PYTEST_CURRENT_TEST", None)
    env.update(env_overrides)

    proc = subprocess.Popen(
        [sys.executable, "-m", module],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        env=env,
    )

    assert proc.stdin is not None
    assert proc.stdout is not None

    def _send(msg: dict[str, Any]) -> None:
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()

    def _recv_id(expected_id: int) -> dict[str, Any]:
        while True:
            line = proc.stdout.readline()
            if not line:
                stderr_tail = proc.stderr.read() if proc.stderr is not None else ""
                raise AssertionError(
                    f"{module} closed stdout before responding to id={expected_id}; stderr={stderr_tail}"
                )
            stripped = line.strip()
            if not stripped:
                continue
            parsed = json.loads(stripped)
            assert parsed.get("jsonrpc") == "2.0", f"Non JSON-RPC 2.0 frame on stdout: {parsed!r}"
            if parsed.get("id") == expected_id:
                return parsed

    responses: dict[int, dict[str, Any]] = {}
    try:
        _send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest-mcp-verifier", "version": "1.0.0"},
                },
            }
        )
        responses[1] = _recv_id(1)

        _send(
            {
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
                "params": {},
            }
        )
        _send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        responses[2] = _recv_id(2)

        for offset, (name, arguments) in enumerate(tool_calls, start=3):
            _send(
                {
                    "jsonrpc": "2.0",
                    "id": offset,
                    "method": "tools/call",
                    "params": {"name": name, "arguments": arguments},
                }
            )
            responses[offset] = _recv_id(offset)
    finally:
        proc.stdin.close()

    returncode = proc.wait(timeout=20)
    stdout_rest = proc.stdout.read()
    stderr_text = proc.stderr.read() if proc.stderr is not None else ""
    for line in stdout_rest.splitlines():
        stripped = line.strip()
        if stripped:
            parsed = json.loads(stripped)
            assert parsed.get("jsonrpc") == "2.0"
    assert returncode == 0, f"{module} exited with {returncode}; stderr={stderr_text}"

    return responses, stderr_text


def test_rag_ingest_mcp_stdio_protocol_and_tools(tmp_path: Path) -> None:
    dummy_env = tmp_path / "empty.env"
    dummy_env.write_text("AEGIS_S2S_SIGNING_SECRET=" + ("s" * 40) + "\n", encoding="utf-8")

    responses, _ = _run_mcp_stdio_session(
        "aegis_rag_ingest.mcp_server",
        {
            "AEGIS_ENV_FILE": str(dummy_env),
            "AEGIS_RAG_DB_PATH": str(tmp_path / "rag.db"),
            "AEGIS_VAULT_LEDGER_PATH": str(tmp_path / "vault.db"),
            "AEGIS_VAULT_TAINT_URL": "",
        },
        tool_calls=[("list_rag_quarantine", {"status": "PENDING"})],
    )

    init_res = responses[1]["result"]
    assert init_res["protocolVersion"] == "2024-11-05"
    assert "tools" in init_res["capabilities"]

    tools = responses[2]["result"]["tools"]
    tool_names = {t["name"] for t in tools}
    assert tool_names == {"safe_ingest_url", "revoke_web_source", "list_rag_quarantine"}
    for tool in tools:
        assert tool["description"]
        assert tool["inputSchema"]["type"] == "object"

    call_res = responses[3]["result"]
    assert call_res["isError"] is False
    parsed = json.loads(call_res["content"][0]["text"])
    assert parsed == {"ok": True, "count": 0, "items": []}


def test_tenant_vault_mcp_stdio_protocol_and_tools(tmp_path: Path) -> None:
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    _write_temp_ed25519_keypair(keys_dir, "firewall_context")
    _write_temp_ed25519_keypair(keys_dir, "host_executor")

    master_kek = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    dummy_env = tmp_path / "vault.env"
    dummy_env.write_text(
        f"AEGIS_MASTER_KEK={master_kek}\nAEGIS_S2S_SIGNING_SECRET={'v' * 40}\n",
        encoding="utf-8",
    )

    responses, _ = _run_mcp_stdio_session(
        "aegis_tenant_vault.mcp_server",
        {
            "AEGIS_ENV_FILE": str(dummy_env),
            "AEGIS_MASTER_KEK": master_kek,
            "AEGIS_VAULT_LEDGER_PATH": str(tmp_path / "vault_ledger.db"),
            "AEGIS_VAULT_SECRETS_DB_PATH": str(tmp_path / "vault_secrets.db"),
            "AEGIS_KEYS_DIR": str(keys_dir),
        },
        tool_calls=[
            ("get_tenant_vault_health", {}),
            (
                "taint_current_trace",
                {
                    "trace_id": "trace-stdio-1",
                    "tenant_id": "tenant-alpha",
                    "trust_level": "UNTRUSTED_WEB",
                    "reason": "stdio_test",
                },
            ),
        ],
    )

    init_res = responses[1]["result"]
    assert init_res["protocolVersion"] == "2024-11-05"

    tools = responses[2]["result"]["tools"]
    tool_names = {t["name"] for t in tools}
    assert tool_names == {
        "get_tenant_vault_health",
        "request_scoped_secret_lease",
        "scrub_agent_output",
        "taint_current_trace",
    }
    assert not any("consume" in name.lower() for name in tool_names)

    health = json.loads(responses[3]["result"]["content"][0]["text"])
    assert responses[3]["result"]["isError"] is False
    assert health["ok"] is True
    assert health["journal_mode"].lower() == "wal"

    taint_res = json.loads(responses[4]["result"]["content"][0]["text"])
    assert responses[4]["result"]["isError"] is False
    assert taint_res["ok"] is True
    assert taint_res["watermark"]["min_biba_integrity"] == "LOW"


def test_action_firewall_mcp_stdio_and_cross_server_ed25519_verification(
    tmp_path: Path,
) -> None:
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    ctx_priv_path, ctx_pub_path = _write_temp_ed25519_keypair(keys_dir, "firewall_context")

    vault_file = tmp_path / "fw_vault.json"
    vault_file.write_text(
        json.dumps(
            {
                "hmac_master_key": "test-hmac-master-key-at-least-32-bytes-long",
                "sql_connections": {},
                "http_services": {},
            }
        ),
        encoding="utf-8",
    )

    responses, _ = _run_mcp_stdio_session(
        "aegis_firewall.mcp_server",
        {
            "AEGIS_LEDGER_PATH": str(tmp_path / "fw_ledger.db"),
            "AEGIS_VAULT_PATH": str(vault_file),
            "AEGIS_FIREWALL_CONTEXT_KEY_PATH": str(ctx_priv_path),
        },
        tool_calls=[
            ("verify_ledger_integrity", {}),
            (
                "mint_signed_context_token",
                {
                    "tenant_id": "tenant-alpha",
                    "actor_id": "aegis-firewall",
                    "trace_id": "trace-cross-mcp-1",
                    "trust_level": "TRUSTED_INTERNAL",
                    "biba_integrity": "HIGH",
                    "ttl_sec": 45,
                },
            ),
        ],
    )

    init_res = responses[1]["result"]
    assert init_res["protocolVersion"] == "2024-11-05"

    tools = responses[2]["result"]["tools"]
    tool_names = {t["name"] for t in tools}
    assert tool_names == {
        "sql_execute_safe",
        "http_request_safe",
        "list_pending_approvals",
        "verify_ledger_integrity",
        "mint_signed_context_token",
    }
    mint_tool = next(t for t in tools if t["name"] == "mint_signed_context_token")
    assert mint_tool["inputSchema"]["properties"]["ttl_sec"]["default"] == 60

    ledger_res = json.loads(responses[3]["result"]["content"][0]["text"])
    assert ledger_res["ok"] is True, ledger_res
    assert ledger_res["verified"] is True, ledger_res

    mint_res = json.loads(responses[4]["result"]["content"][0]["text"])
    assert mint_res["ok"] is True, mint_res
    pub_key = serialization.load_pem_public_key(ctx_pub_path.read_bytes())
    verified_ctx = verify_context_token(mint_res["context_token"], pub_key)  # type: ignore[arg-type]
    assert verified_ctx.tenant_id == "tenant-alpha"
    assert verified_ctx.trace_id == "trace-cross-mcp-1"
    assert verified_ctx.biba_integrity == "HIGH"


def test_rag_sqlite_vault_taint_fallback_degrades_biba_ratchet(tmp_path: Path) -> None:
    vault_db = tmp_path / "tenant_vault_ledger.db"
    ledger = VaultLedger(vault_db)
    fallback = LocalSqliteVaultTaintFallback(
        vault_db_path=vault_db,
        s2s_signing_secret="s" * 40,
        node_id="node-rag-local",
    )
    res = fallback.notify_taint(
        trace_id="trace-fallback-1",
        tenant_id="tenant-alpha",
        trust_level="UNTRUSTED_WEB",
        reason="mcp_untrusted_web",
    )
    assert res["ok"] is True
    assert res["min_biba_integrity"] == "LOW"

    wm = ledger.get_trace_watermark("trace-fallback-1")
    assert wm is not None
    assert wm["min_biba_integrity"] == "LOW"
    assert wm["tenant_id"] == "tenant-alpha"
