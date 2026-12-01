"""Host-side cryptographic runtime bridge wiring `aegis-action-firewall` and `aegis-tenant-vault`."""

from __future__ import annotations

import base64
import contextlib
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import time
from typing import Any, Callable, Iterator, Literal
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import httpx
from pydantic import BaseModel, ConfigDict


class HostExecutionResult(BaseModel):
    """Sanitized result returned to agents after host-side secret injection & scrubbing."""

    model_config = ConfigDict(extra="forbid")

    ok: bool
    trace_id: str
    tenant_id: str
    secret_ref: str
    status_code: int
    lease_id: str | None = None
    blocked_reason: str | None = None
    scrubbed_output: str = ""
    redactions: int = 0


def _load_ed25519_private_key(key_source: bytes | str | Path) -> Ed25519PrivateKey:
    if isinstance(key_source, Path):
        pem_bytes = key_source.read_bytes()
    elif isinstance(key_source, str):
        pem_bytes = key_source.encode("utf-8")
    else:
        pem_bytes = key_source
    loaded = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(loaded, Ed25519PrivateKey):
        raise TypeError("Expected Ed25519 private key PEM")
    return loaded


def _sign_ed25519_claims(claims: dict[str, Any], private_key: Ed25519PrivateKey) -> str:
    raw = json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_b64 = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    sig = private_key.sign(payload_b64.encode("ascii"))
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
    return f"{payload_b64}.{sig_b64}"


class FirewallContextSigner:
    """Signs short-lived Ed25519 `X-Aegis-Context-Token` assertions from `aegis-action-firewall`."""

    def __init__(self, private_key_pem: bytes | str | Path, *, actor_id: str = "aegis-firewall") -> None:
        self._private_key = _load_ed25519_private_key(private_key_pem)
        self.actor_id = actor_id

    def issue_context_token(
        self,
        *,
        tenant_id: str,
        trace_id: str,
        trust_level: Literal["TRUSTED_INTERNAL", "UNTRUSTED_WEB", "UNTRUSTED_EMAIL"] = "TRUSTED_INTERNAL",
        biba_integrity: Literal["HIGH", "LOW"] = "HIGH",
        ttl_sec: int = 45,
        scopes: list[str] | None = None,
        now_ts: int | None = None,
    ) -> str:
        """Issue signed Ed25519 context token (`ttl_sec <= 60`) bound to `trace_id` and Biba state."""
        if ttl_sec <= 0 or ttl_sec > 60:
            raise ValueError("ttl_sec must be within 1..60s")
        iat = int(time.time()) if now_ts is None else int(now_ts)
        claims = {
            "tenant_id": tenant_id,
            "actor_id": self.actor_id,
            "trace_id": trace_id,
            "jti": f"ctx-{uuid.uuid4().hex}",
            "iat": iat,
            "exp": iat + int(ttl_sec),
            "trust_level": trust_level,
            "biba_integrity": biba_integrity,
            "scopes": list(scopes or ["checkout"]),
        }
        return _sign_ed25519_claims(claims, self._private_key)


class AsgiSyncTransport(httpx.BaseTransport):
    """Bridges synchronous `httpx.Client` calls directly into an in-process FastAPI ASGI app."""

    __test__ = False

    def __init__(self, app: Any) -> None:
        from fastapi.testclient import TestClient

        self._app = app
        self._client = TestClient(app)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        target = request.url.raw_path.decode("ascii")
        body_bytes = request.read()
        resp = self._client.request(
            method=request.method,
            url=target,
            headers=dict(request.headers),
            content=body_bytes,
        )
        return httpx.Response(
            status_code=resp.status_code,
            headers=dict(resp.headers),
            content=resp.content,
            request=request,
        )

    def close(self) -> None:
        # Shared in-process ASGI transport may be reused across multiple `with httpx.Client(...)` blocks.
        return None


class HostSecretExecutor:
    """Host-only executor bridging `X-Aegis-Context-Token` -> `lease_id` -> `consume` -> `scrub`."""

    def __init__(
        self,
        executor_private_key_pem: bytes | str | Path,
        vault_base_url: str,
        *,
        executor_id: str = "aegis-host-executor",
        vault_transport: httpx.BaseTransport | None = None,
        firewall_ledger_path: str | Path | None = None,
        timeout_sec: float = 5.0,
    ) -> None:
        self._private_key = _load_ed25519_private_key(executor_private_key_pem)
        self.vault_base_url = vault_base_url.rstrip("/")
        self.executor_id = executor_id
        self._transport = vault_transport
        self._timeout = timeout_sec
        self.firewall_ledger_path = Path(firewall_ledger_path) if firewall_ledger_path else None
        if self.firewall_ledger_path is not None:
            self._init_firewall_telemetry_table(self.firewall_ledger_path)

    @staticmethod
    @contextlib.contextmanager
    def _open_ledger(db_path: Path) -> Iterator[sqlite3.Connection]:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path), timeout=5.0, isolation_level=None)
        try:
            conn.execute("PRAGMA busy_timeout = 5000;")
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute("PRAGMA synchronous = NORMAL;")
            conn.execute("BEGIN IMMEDIATE;")
            yield conn
            if conn.in_transaction:
                conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def _init_firewall_telemetry_table(self, db_path: Path) -> None:
        with self._open_ledger(db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS telemetry_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    trace_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    component TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    latency_ms REAL NOT NULL,
                    tokens_used INTEGER NOT NULL DEFAULT 0,
                    tokens_saved INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )

    def _record_firewall_span(
        self,
        *,
        trace_id: str,
        tenant_id: str,
        stage: str,
        latency_ms: float,
        status: str,
        metadata: dict[str, Any],
    ) -> None:
        if self.firewall_ledger_path is None:
            return
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._open_ledger(self.firewall_ledger_path) as conn:
            conn.execute(
                """
                INSERT INTO telemetry_events (
                    trace_id, tenant_id, component, stage, latency_ms,
                    tokens_used, tokens_saved, status, metadata_json, created_at
                ) VALUES (?, ?, 'aegis-action-firewall', ?, ?, 0, 0, ?, ?, ?)
                """,
                (
                    trace_id,
                    tenant_id,
                    stage,
                    round(float(latency_ms), 3),
                    status,
                    json.dumps(metadata, sort_keys=True),
                    now,
                ),
            )

    def _sign_executor_token(
        self, *, tenant_id: str, trace_id: str, lease_id: str, ttl_sec: int = 20
    ) -> str:
        iat = int(time.time())
        claims = {
            "executor_id": self.executor_id,
            "tenant_id": tenant_id,
            "trace_id": trace_id,
            "lease_id": lease_id,
            "jti": f"exec-{uuid.uuid4().hex}",
            "iat": iat,
            "exp": iat + ttl_sec,
        }
        return _sign_ed25519_claims(claims, self._private_key)

    def execute_with_secret(
        self,
        *,
        context_token: str,
        secret_ref: str,
        purpose: str,
        tenant_id: str,
        trace_id: str,
        host_callback: Callable[[str], str],
    ) -> HostExecutionResult:
        """Checkout lease, redeem secret on host, invoke callback, and return scrubbed output only."""
        start = time.perf_counter()
        with httpx.Client(
            transport=self._transport, timeout=self._timeout, follow_redirects=False
        ) as client:
            chk_resp = client.post(
                f"{self.vault_base_url}/v1/secrets/checkout",
                headers={"X-Aegis-Context-Token": context_token},
                json={"secret_ref": secret_ref, "purpose": purpose},
            )
            if chk_resp.status_code != 200:
                detail = str(chk_resp.json().get("detail") or f"HTTP {chk_resp.status_code}")
                lat_ms = (time.perf_counter() - start) * 1000.0
                self._record_firewall_span(
                    trace_id=trace_id,
                    tenant_id=tenant_id,
                    stage="host_secret_checkout",
                    latency_ms=lat_ms,
                    status=detail.split(":", 1)[0].strip(),
                    metadata={"secret_ref": secret_ref, "http_status": chk_resp.status_code},
                )
                return HostExecutionResult(
                    ok=False,
                    trace_id=trace_id,
                    tenant_id=tenant_id,
                    secret_ref=secret_ref,
                    status_code=chk_resp.status_code,
                    blocked_reason=detail,
                )

            chk_data = chk_resp.json()
            lease_id = str(chk_data["lease_id"])

            exec_tok = self._sign_executor_token(
                tenant_id=tenant_id, trace_id=trace_id, lease_id=lease_id
            )
            consume_resp = client.post(
                f"{self.vault_base_url}/v1/host/leases/consume",
                headers={"X-Aegis-Executor-Token": exec_tok},
                json={"lease_id": lease_id},
            )
            if consume_resp.status_code != 200:
                detail = str(consume_resp.json().get("detail") or f"HTTP {consume_resp.status_code}")
                lat_ms = (time.perf_counter() - start) * 1000.0
                self._record_firewall_span(
                    trace_id=trace_id,
                    tenant_id=tenant_id,
                    stage="host_lease_consume",
                    latency_ms=lat_ms,
                    status=detail.split(":", 1)[0].strip(),
                    metadata={"lease_id": lease_id, "http_status": consume_resp.status_code},
                )
                return HostExecutionResult(
                    ok=False,
                    trace_id=trace_id,
                    tenant_id=tenant_id,
                    secret_ref=secret_ref,
                    status_code=consume_resp.status_code,
                    lease_id=lease_id,
                    blocked_reason=detail,
                )

            secret_val = str(consume_resp.json()["secret_value"])
            raw_output = host_callback(secret_val)

            scrub_resp = client.post(
                f"{self.vault_base_url}/v1/secrets/scrub",
                json={"trace_id": trace_id, "text": raw_output},
            )
            scrub_data = scrub_resp.json() if scrub_resp.status_code == 200 else {}
            scrubbed_text = str(scrub_data.get("scrubbed_text", ""))
            redactions = int(scrub_data.get("redactions", 0))

        lat_ms = (time.perf_counter() - start) * 1000.0
        self._record_firewall_span(
            trace_id=trace_id,
            tenant_id=tenant_id,
            stage="host_secret_execution",
            latency_ms=lat_ms,
            status="COMMIT",
            metadata={
                "lease_id": lease_id,
                "secret_ref": secret_ref,
                "redactions": redactions,
            },
        )
        return HostExecutionResult(
            ok=True,
            trace_id=trace_id,
            tenant_id=tenant_id,
            secret_ref=secret_ref,
            status_code=200,
            lease_id=lease_id,
            scrubbed_output=scrubbed_text,
            redactions=redactions,
        )
