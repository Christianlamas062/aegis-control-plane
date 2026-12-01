"""Post-boot smoke verification for self-hosted Aegis Docker Compose stack."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import time
import urllib.error
import urllib.request

HEALTH_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("aegis-action-firewall", "http://127.0.0.1:8081/health"),
    ("aegis-rag-ingest", "http://127.0.0.1:8082/health"),
    ("aegis-tenant-vault", "http://127.0.0.1:8083/health"),
    ("aegis-control-plane", "http://127.0.0.1:8090/health"),
)
CONTROL_PLANE_BASE = "http://127.0.0.1:8090"


def _read_admin_token(env_file: Path) -> str:
    env_tok = (os.getenv("AEGIS_CONTROL_PLANE_ADMIN_TOKEN") or "").strip()
    if env_tok:
        return env_tok
    if env_file.is_file():
        for raw_line in env_file.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip() == "AEGIS_CONTROL_PLANE_ADMIN_TOKEN":
                tok = v.strip().strip("\"'")
                if tok:
                    return tok
    raise RuntimeError("Missing AEGIS_CONTROL_PLANE_ADMIN_TOKEN in environment or .env")


def _http_json(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 4.0,
) -> tuple[int, dict[str, object]]:
    req = urllib.request.Request(url=url, method=method, headers=headers or {})
    if method == "POST":
        req.data = b""
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
        return int(resp.status), json.loads(raw)


def run_smoke_check(*, env_file: Path, timeout_sec: float = 30.0) -> dict[str, object]:
    """Verify all 4 `/health` routes, trigger `/api/v1/sync`, and confirm all nodes ONLINE."""
    admin_token = _read_admin_token(env_file)
    deadline = time.monotonic() + max(5.0, float(timeout_sec))

    health_results: dict[str, bool] = {}
    for service_name, url in HEALTH_ENDPOINTS:
        last_err = ""
        while time.monotonic() < deadline:
            try:
                code, body = _http_json("GET", url, timeout=3.0)
                if code == 200 and body.get("ok") is True:
                    health_results[service_name] = True
                    break
                last_err = f"unexpected response status={code}"
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                last_err = str(exc)
            time.sleep(1.0)
        if not health_results.get(service_name):
            raise RuntimeError(f"Healthcheck failed for {service_name} ({url}): {last_err}")

    auth_headers = {"Authorization": f"Bearer {admin_token}"}
    sync_status, sync_body = _http_json(
        "POST",
        f"{CONTROL_PLANE_BASE}/api/v1/sync",
        headers=auth_headers,
        timeout=8.0,
    )
    if sync_status != 200:
        raise RuntimeError(f"POST /api/v1/sync returned HTTP {sync_status}")

    nodes_status, nodes_body = _http_json(
        "GET",
        f"{CONTROL_PLANE_BASE}/api/v1/nodes",
        headers=auth_headers,
        timeout=5.0,
    )
    if nodes_status != 200 or nodes_body.get("ok") is not True:
        raise RuntimeError(f"GET /api/v1/nodes failed with HTTP {nodes_status}")

    raw_nodes = nodes_body.get("nodes")
    if not isinstance(raw_nodes, list) or not raw_nodes:
        raise RuntimeError("Control Plane reported 0 nodes")

    failing_nodes: list[str] = []
    online_nodes: list[str] = []
    standby_nodes: list[str] = []
    for n in raw_nodes:
        if not isinstance(n, dict):
            continue
        nid = str(n.get("node_id"))
        st = str(n.get("status") or "OFFLINE")
        is_req = bool(n.get("required", True))
        if st == "ONLINE":
            online_nodes.append(nid)
        elif st == "STANDBY" and not is_req:
            standby_nodes.append(nid)
        else:
            failing_nodes.append(f"{nid}={st}(required={is_req})")

    if failing_nodes:
        raise RuntimeError(f"Unhealthy nodes detected: {', '.join(failing_nodes)}")

    return {
        "ok": True,
        "healthy_services": sorted(health_results.keys()),
        "synced": bool(sync_body.get("ok", True)),
        "online_nodes": online_nodes,
        "standby_nodes": standby_nodes,
    }


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="smoke_check",
        description="Verify health, sync, and ONLINE node telemetry across Aegis containers.",
    )
    parser.add_argument(
        "--env-file",
        default=str(Path(__file__).resolve().parent / ".env"),
        help="Path to deploy .env containing AEGIS_CONTROL_PLANE_ADMIN_TOKEN",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Max seconds to wait for service health endpoints",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        summary = run_smoke_check(env_file=Path(args.env_file), timeout_sec=args.timeout)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 1
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
