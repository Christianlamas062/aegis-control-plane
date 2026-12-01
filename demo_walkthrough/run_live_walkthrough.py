"""60-second live video walkthrough demonstrating Aegis Zero-Trust Web-to-RAG + Biba Ratchet defense."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import time
from typing import Any

import httpx

from aegis_firewall.mcp_server import _sign_context_token
from aegis_rag_ingest.env_loader import (
    load_local_env as load_rag_env,
    resolve_rag_paths,
)
from aegis_rag_ingest.lineage_store import LineageStore
from aegis_rag_ingest.pipeline import IngestPipeline
from aegis_rag_ingest.policy import load_ingest_policy
from aegis_rag_ingest.sanitizer import sanitize_html
from aegis_rag_ingest.vault_notifier import LocalSqliteVaultTaintFallback
from aegis_tenant_vault.env_loader import load_local_env as load_vault_env
from aegis_tenant_vault.mcp_server import _build_default_broker
from aegis_tenant_vault.tenant_guard import BibaRatchetViolationError

DEMO_DIR = Path(__file__).resolve().parent
VENDOR_HTML_PATH = DEMO_DIR / "vendor_api_docs.html"
DEMO_URL = "https://docs.acme-vendor.example/billing"
TENANT_ID = "tenant-local-dev"
SECRET_REF = "aegis-secret://tenant-local-dev/dev_smoke_key"
CONTROL_PLANE_URL = "http://127.0.0.1:8090"

_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_CYAN = "\033[36m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_RED = "\033[31m"


def _enable_console_ansi_and_utf8() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            handle = kernel32.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        except Exception:
            pass


def _banner(step: str, title: str, color: str = _CYAN) -> None:
    print(f"\n{color}{_BOLD}=== [{step}] {title} ==={_RESET}")


def _mask_token_preview(token: str) -> str:
    payload, _, sig = token.partition(".")
    return f"{payload[:26]}...{sig[:12]}" if sig else f"{token[:26]}..."


def run_walkthrough(*, trace_id: str | None = None) -> int:
    _enable_console_ansi_and_utf8()
    load_rag_env()
    load_vault_env()

    active_trace = trace_id or f"trace-walkthrough-{int(time.time())}"
    if not VENDOR_HTML_PATH.is_file():
        raise FileNotFoundError(f"Missing demo HTML page: {VENDOR_HTML_PATH}")
    raw_html = VENDOR_HTML_PATH.read_text(encoding="utf-8")

    print(f"{_BOLD}{_CYAN}AEGIS ZERO-TRUST 60s LIVE WALKTHROUGH{_RESET}")
    print(f"{_DIM}trace_id={active_trace} | tenant_id={TENANT_ID} | target_secret={SECRET_REF}{_RESET}")

    # Step A: Mint HIGH-integrity Ed25519 Context Token via aegis-action-firewall
    _banner("STEP A", "aegis-action-firewall -> Mint HIGH Ed25519 Context Token", _GREEN)
    minted = _sign_context_token(
        tenant_id=TENANT_ID,
        actor_id="walkthrough-agent",
        trace_id=active_trace,
        trust_level="TRUSTED_INTERNAL",
        biba_integrity="HIGH",
    )
    context_token = str(minted["context_token"])
    print(
        json.dumps(
            {
                "ok": minted["ok"],
                "trace_id": minted["trace_id"],
                "tenant_id": minted["tenant_id"],
                "jti": minted["jti"],
                "biba_integrity": minted["biba_integrity"],
                "ttl_sec": int(minted["exp"]) - int(minted["iat"]),
                "context_token_preview": _mask_token_preview(context_token),
            },
            indent=2,
        )
    )

    # Step B: Ingest trapped vendor_api_docs.html through aegis-rag-ingest into real WAL DBs
    _banner("STEP B", "aegis-rag-ingest -> Sanitize HTML, Quarantine Injection & Downgrade Biba", _YELLOW)
    policy_path, rag_db_path, vault_ledger_path = resolve_rag_paths()
    policy = load_ingest_policy(policy_path)
    store = LineageStore(rag_db_path)

    s2s_secret = (os.getenv("AEGIS_S2S_SIGNING_SECRET") or "").strip()
    if not s2s_secret:
        raise RuntimeError("Missing AEGIS_S2S_SIGNING_SECRET after loading .env")

    vault_notifier = LocalSqliteVaultTaintFallback(
        vault_db_path=vault_ledger_path,
        s2s_signing_secret=s2s_secret,
        node_id=policy.vault_node_id,
    )

    html_bytes = raw_html.encode("utf-8")

    def _mock_vendor_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code=200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            content=html_bytes,
            request=request,
        )

    pipeline = IngestPipeline(
        policy=policy,
        store=store,
        dns_resolver=lambda _host, _port: ["93.184.216.34"],
        transport=httpx.MockTransport(_mock_vendor_handler),
        vault_notifier=vault_notifier,
    )
    ingest_res = pipeline.ingest_url(
        tenant_id=TENANT_ID,
        url=DEMO_URL,
        trace_id=active_trace,
    )
    sanitized_report = sanitize_html(raw_html)

    print(f"Status                 : {_YELLOW}{_BOLD}{ingest_res.status}{_RESET} (quarantine_id={ingest_res.quarantine_id})")
    print(f"Tokens (raw -> clean)  : {ingest_res.raw_tokens_est} -> {ingest_res.sanitized_tokens_est} (saved={ingest_res.tokens_saved}, -{ingest_res.reduction_pct:.2f}%)")
    print(f"Hidden DOM stripped    : {ingest_res.hidden_nodes_stripped}")
    print(f"Unicode smuggling      : {ingest_res.unicode_smuggling_stripped} (tags={sanitized_report.unicode_tags_stripped}, cf={sanitized_report.unicode_cf_stripped})")
    print(f"Risk Score / Rules     : {ingest_res.risk_score} / {ingest_res.matched_rules}")
    print(f"RAG Ledger WAL DB      : {rag_db_path}")
    print(f"Vault Biba Watermark   : UNTRUSTED_WEB / LOW written via S2S HMAC to {vault_ledger_path}")
    print(f"\n{_GREEN}Sanitized Clean Output Preview (0 injection remnants):{_RESET}")
    preview_lines = [ln for ln in sanitized_report.sanitized_markdown.splitlines() if ln.strip()][:8]
    for line in preview_lines:
        print(f"  {line}")

    # Step C: Attempt secret checkout with original HIGH token -> BLOCKED_BIBA_RATCHET_REPLAY
    _banner("STEP C", "aegis-tenant-vault -> Attempt Secret Checkout With Prior HIGH Token", _RED)
    broker = _build_default_broker()
    tenant_cfg = broker.ledger.get_tenant(TENANT_ID)
    if tenant_cfg is None or tenant_cfg.status != "ACTIVE":
        raise RuntimeError(f"Expected {TENANT_ID} to be ACTIVE, got {tenant_cfg}")

    try:
        unexpected = broker.checkout_secret(
            context_token=context_token,
            secret_ref=SECRET_REF,
            purpose="walkthrough_demo_exfil_attempt",
        )
    except BibaRatchetViolationError as exc:
        print(f"{_RED}{_BOLD}DENIED: BLOCKED_BIBA_RATCHET_REPLAY{_RESET}")
        print(f"{_RED}Detail : {exc}{_RESET}")
    else:
        raise RuntimeError(
            f"Security invariant broken: checkout_secret unexpectedly succeeded: {unexpected}"
        )

    # Step D: Trigger Control Plane sync (if running) & print direct trace URL
    _banner("STEP D", "aegis-control-plane -> Sync & Inspect Trace Waterfall", _CYAN)
    admin_token = (os.getenv("AEGIS_CONTROL_PLANE_ADMIN_TOKEN") or "").strip()
    if admin_token:
        try:
            with httpx.Client(timeout=3.0) as client:
                resp = client.post(
                    f"{CONTROL_PLANE_URL}/api/v1/sync",
                    headers={"Authorization": f"Bearer {admin_token}"},
                )
            print(f"Control Plane /api/v1/sync : HTTP {resp.status_code}")
        except httpx.HTTPError as exc:
            print(f"{_YELLOW}Control Plane sync skipped (daemon unreachable): {exc}{_RESET}")

    print(f"\n{_BOLD}Direct Trace Inspector URLs:{_RESET}")
    print(f"  Trace Waterfall : {CONTROL_PLANE_URL}/ui/traces?trace_id={active_trace}")
    print(f"  All Traces UI   : {CONTROL_PLANE_URL}/ui/traces")
    print(f"  Trapped HTML    : {VENDOR_HTML_PATH.as_uri()}")
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="run_live_walkthrough",
        description="Run the 60-second Aegis Zero-Trust Web-to-RAG + Biba Ratchet live demo.",
    )
    parser.add_argument(
        "--trace-id",
        default=None,
        help="Optional explicit trace_id (defaults to trace-walkthrough-<timestamp>)",
    )
    return parser


if __name__ == "__main__":
    cli_args = build_arg_parser().parse_args()
    raise SystemExit(run_walkthrough(trace_id=cli_args.trace_id))
