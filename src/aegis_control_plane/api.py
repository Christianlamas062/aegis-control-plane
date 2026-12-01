"""FastAPI Zero-Trust Multi-Node Control Plane API & Jinja2 Operational UI."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Form, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import uvicorn

from aegis_control_plane.aggregator import ControlPlaneAggregator
from aegis_control_plane.auth import (
    SESSION_COOKIE_NAME,
    AuthError,
    AuthManager,
    CsrfValidationError,
    ForbiddenRoleError,
    InvalidS2SSignatureError,
    Principal,
    verify_s2s_headers,
)
from aegis_control_plane.config import load_control_plane_config, load_runtime_secrets
from aegis_control_plane.mirror_store import SqliteMirrorStore
from aegis_control_plane.models import (
    DOMAIN_DISPLAY_NAMES,
    DOMAIN_ORDER,
    HitlDecisionRequest,
    KillSwitchRequest,
    NodeGroup,
    PolicyUpdateRequest,
    TelemetryBatchIngestRequest,
)
from aegis_control_plane.policy_editor import PolicyEditError
from aegis_control_plane.upstream import UpstreamActionError

_PKG_DIR = Path(__file__).resolve().parent
_STATIC_DIR = _PKG_DIR / "static"
_TEMPLATES_DIR = _PKG_DIR / "templates"

STRICT_CSP_HEADER = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "object-src 'none'; frame-ancestors 'none'"
)


def create_default_control_plane(
    *, allow_ephemeral_dev_keys: bool = False
) -> tuple[ControlPlaneAggregator, AuthManager]:
    """Build fail-closed Control Plane aggregator & AuthManager from YAML + env."""
    cfg = load_control_plane_config()
    secrets_cfg = load_runtime_secrets(allow_ephemeral_dev_keys=allow_ephemeral_dev_keys)
    store = SqliteMirrorStore(cfg.state_db_path)
    aggregator = ControlPlaneAggregator(
        config=cfg,
        mirror_store=store,
        s2s_secret=secrets_cfg.s2s_signing_secret,
    )
    auth_manager = AuthManager(secrets_cfg)
    return aggregator, auth_manager


def _resolve_scoped_tenant(principal: Principal, requested_tenant: str | None) -> str | None:
    cleaned = requested_tenant.strip() if requested_tenant and requested_tenant.strip() else None
    if principal.tenant_scope:
        if cleaned and cleaned != principal.tenant_scope:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role restricted to tenant_scope={principal.tenant_scope!r}",
            )
        return principal.tenant_scope
    return cleaned


def create_app(
    aggregator: ControlPlaneAggregator | None = None,
    auth_manager: AuthManager | None = None,
) -> FastAPI:
    """Create FastAPI app with RBAC, Cookie+CSRF, S2S HMAC push ingest & strict zero-CDN CSP."""
    if aggregator is None or auth_manager is None:
        agg, am = create_default_control_plane(allow_ephemeral_dev_keys=False)
        active_agg = aggregator or agg
        active_auth = auth_manager or am
    else:
        active_agg = aggregator
        active_auth = auth_manager

    app = FastAPI(
        title="Aegis Zero-Trust Multi-Node Control Plane",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
    )
    app.mount("/static", StaticFiles(directory=str(_STATIC_DIR)), name="static")
    templates = Jinja2Templates(directory=str(_TEMPLATES_DIR))

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        content_type = response.headers.get("content-type", "")
        if "text/html" in content_type.lower():
            response.headers["Content-Security-Policy"] = STRICT_CSP_HEADER
        return response

    def require_api_principal(request: Request) -> Principal:
        try:
            return active_auth.resolve_request_principal(
                authorization=request.headers.get("authorization"),
                session_cookie=request.cookies.get(SESSION_COOKIE_NAME),
            )
        except AuthError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from None

    def try_ui_principal(request: Request) -> Principal | None:
        try:
            return active_auth.resolve_request_principal(
                authorization=request.headers.get("authorization"),
                session_cookie=request.cookies.get(SESSION_COOKIE_NAME),
            )
        except AuthError:
            return None

    def require_admin_mutation(
        request: Request,
        principal: Principal = Depends(require_api_principal),
    ) -> Principal:
        csrf_hdr = request.headers.get("x-aegis-csrf-token")
        try:
            active_auth.assert_admin_and_csrf(principal, csrf_header_or_form=csrf_hdr)
        except (ForbiddenRoleError, CsrfValidationError) as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        return principal

    # --- Public endpoints ---
    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "ok": True,
            "service": "aegis-control-plane",
            "wal_mode": active_agg.mirror_store.get_journal_mode(),
            "nodes": [n.model_dump(mode="json") for n in active_agg.list_node_health()],
        }

    @app.get("/", include_in_schema=False)
    def root_redirect() -> RedirectResponse:
        return RedirectResponse(url="/ui", status_code=status.HTTP_303_SEE_OTHER)

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(
            request,
            "login.html",
            {"error": None},
        )

    @app.post("/login")
    def login_submit(request: Request, token: str = Form(...)) -> Response:
        try:
            principal = active_auth.authenticate_raw_token(token)
        except AuthError:
            return templates.TemplateResponse(
                request,
                "login.html",
                {"error": "Invalid Control Plane credentials"},
                status_code=status.HTTP_401_UNAUTHORIZED,
            )
        cookie_val = active_auth.create_session_cookie(principal)
        resp = RedirectResponse(url="/ui", status_code=status.HTTP_303_SEE_OTHER)
        resp.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=cookie_val,
            httponly=True,
            samesite="strict",
            path="/",
        )
        return resp

    @app.post("/logout")
    def logout_submit() -> RedirectResponse:
        resp = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        resp.delete_cookie(SESSION_COOKIE_NAME, path="/")
        return resp

    # --- S2S Signed Edge Telemetry Ingest (`http_push`) ---
    @app.post("/api/v1/ingest/telemetry")
    async def s2s_ingest_telemetry(request: Request) -> dict[str, Any]:
        raw_body = await request.body()
        try:
            node_id = verify_s2s_headers(
                request.headers,
                "POST",
                "/api/v1/ingest/telemetry",
                raw_body,
                active_agg.s2s_secret,
            )
            batch = TelemetryBatchIngestRequest.model_validate_json(raw_body)
            return active_agg.ingest_pushed_batch(node_id, batch)
        except InvalidS2SSignatureError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from None
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
            ) from None

    # --- Authenticated JSON Read APIs ---
    @app.get("/api/v1/overview")
    def api_overview(
        window_hours: int = Query(default=24, ge=0, le=720),
        tenant_id: str | None = Query(default=None),
        principal: Principal = Depends(require_api_principal),
    ) -> dict[str, Any]:
        scoped = _resolve_scoped_tenant(principal, tenant_id)
        snap = active_agg.get_dashboard_snapshot(window_hours=window_hours, tenant_id=scoped)
        return {"ok": True, "principal_role": principal.role, **snap}

    @app.get("/api/v1/nodes")
    def api_nodes(
        group: NodeGroup | None = Query(default=None),
        include_standby: bool = Query(default=True),
        principal: Principal = Depends(require_api_principal),
    ) -> dict[str, Any]:
        nodes = active_agg.list_node_health(group=group, include_standby=include_standby)
        return {"ok": True, "nodes": [n.model_dump(mode="json") for n in nodes]}

    @app.get("/api/v1/traces")
    def api_traces(
        window_hours: int = Query(default=24, ge=0, le=720),
        tenant_id: str | None = Query(default=None),
        status_filter: str | None = Query(default=None, alias="status"),
        group: NodeGroup | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=500),
        principal: Principal = Depends(require_api_principal),
    ) -> dict[str, Any]:
        scoped = _resolve_scoped_tenant(principal, tenant_id)
        traces = active_agg.list_traces(
            window_hours=window_hours,
            tenant_id=scoped,
            status=status_filter,
            group=group,
            limit=limit,
        )
        return {"ok": True, "traces": traces}

    @app.get("/api/v1/traces/{trace_id}")
    def api_trace_detail(
        trace_id: str,
        principal: Principal = Depends(require_api_principal),
    ) -> dict[str, Any]:
        try:
            wf = active_agg.get_trace_waterfall(trace_id, tenant_scope=principal.tenant_scope)
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        if wf is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail=f"Trace not found: {trace_id!r}"
            )
        return {"ok": True, "waterfall": wf.model_dump(mode="json")}

    @app.get("/api/v1/traces/{trace_id}/forensic-bundle")
    def api_forensic_bundle(
        trace_id: str,
        principal: Principal = Depends(require_api_principal),
    ) -> dict[str, Any]:
        try:
            bundle = active_agg.export_forensic_bundle(
                trace_id, tenant_scope=principal.tenant_scope
            )
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        if bundle is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail=f"Trace not found: {trace_id!r}"
            )
        return bundle.model_dump(mode="json")

    @app.get("/api/v1/hitl")
    def api_hitl(principal: Principal = Depends(require_api_principal)) -> dict[str, Any]:
        items = active_agg.list_hitl_items(tenant_scope=principal.tenant_scope)
        return {"ok": True, "items": [i.model_dump(mode="json") for i in items]}

    @app.get("/api/v1/tenants")
    def api_tenants(principal: Principal = Depends(require_api_principal)) -> dict[str, Any]:
        tenants = active_agg.list_tenants(tenant_scope=principal.tenant_scope)
        return {"ok": True, "tenants": [t.model_dump(mode="json") for t in tenants]}

    @app.get("/api/v1/alerts")
    def api_alerts(principal: Principal = Depends(require_api_principal)) -> dict[str, Any]:
        alerts = active_agg.mirror_store.list_alerts(tenant_id=principal.tenant_scope, limit=100)
        return {"ok": True, "alerts": [a.model_dump(mode="json") for a in alerts]}

    @app.get("/api/v1/policies")
    def api_policies(principal: Principal = Depends(require_api_principal)) -> dict[str, Any]:
        return {"ok": True, "policies": active_agg.policy_editor.list_policies()}

    @app.get("/api/v1/operator-audit")
    def api_operator_audit(principal: Principal = Depends(require_api_principal)) -> dict[str, Any]:
        records = active_agg.mirror_store.list_operator_audit(
            tenant_id=principal.tenant_scope, limit=100
        )
        return {"ok": True, "records": [r.model_dump(mode="json") for r in records]}

    # --- Authenticated ADMIN Mutation APIs ---
    @app.post("/api/v1/sync")
    def api_sync(principal: Principal = Depends(require_admin_mutation)) -> dict[str, Any]:
        return active_agg.sync_all_nodes()

    @app.post("/api/v1/hitl/rag/{quarantine_id}/decision")
    def api_hitl_rag_decision(
        quarantine_id: str,
        body: HitlDecisionRequest,
        principal: Principal = Depends(require_admin_mutation),
    ) -> dict[str, Any]:
        try:
            res = active_agg.upstream.submit_rag_quarantine_decision(
                principal=principal,
                node_id=body.node_id,
                quarantine_id=quarantine_id,
                decision=body.decision,
                note=body.note,
            )
            active_agg.invalidate_cache()
            return res
        except UpstreamActionError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None

    @app.post("/api/v1/kill-switch/rag/revoke")
    def api_kill_switch_rag_revoke(
        body: KillSwitchRequest,
        principal: Principal = Depends(require_admin_mutation),
    ) -> dict[str, Any]:
        if not body.canonical_url:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="canonical_url is required for RAG revocation",
            )
        try:
            res = active_agg.upstream.trigger_rag_revoke(
                principal=principal,
                node_id=body.node_id,
                tenant_id=body.tenant_id,
                canonical_url=body.canonical_url,
                reason=body.reason,
                confirmation=body.confirmation,
            )
            active_agg.invalidate_cache()
            return res
        except UpstreamActionError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None

    @app.post("/api/v1/kill-switch/tenant/suspend")
    def api_kill_switch_tenant_suspend(
        body: KillSwitchRequest,
        principal: Principal = Depends(require_admin_mutation),
    ) -> dict[str, Any]:
        try:
            res = active_agg.upstream.trigger_tenant_suspend(
                principal=principal,
                node_id=body.node_id,
                tenant_id=body.tenant_id,
                reason=body.reason,
                confirmation=body.confirmation,
                crypto_shred=body.crypto_shred,
            )
            active_agg.invalidate_cache()
            return res
        except UpstreamActionError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None

    @app.post("/api/v1/policies/{policy_name}")
    def api_update_policy(
        policy_name: str,
        body: PolicyUpdateRequest,
        principal: Principal = Depends(require_admin_mutation),
    ) -> dict[str, Any]:
        try:
            res = active_agg.policy_editor.update_policy(
                principal=principal,
                policy_name=policy_name,
                updates=body.updates,
            )
            return res.model_dump(mode="json")
        except PolicyEditError as exc:
            raise HTTPException(status_code=exc.status_code, detail=exc.detail) from None

    # --- Jinja2 Operational UI Routes ---
    @app.get("/ui", response_class=HTMLResponse)
    def ui_dashboard(
        request: Request,
        window_hours: int = Query(default=24, ge=0, le=720),
        show_standby: bool = Query(default=False),
    ) -> Response:
        principal = try_ui_principal(request)
        if principal is None:
            return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        snap = active_agg.get_dashboard_snapshot(
            window_hours=window_hours, tenant_id=principal.tenant_scope
        )
        grouped_domains = active_agg.group_nodes_by_domain(show_standby=show_standby)
        traces = active_agg.list_traces(
            window_hours=window_hours, tenant_id=principal.tenant_scope, limit=15
        )
        return templates.TemplateResponse(
            request,
            "dashboard.html",
            {
                "principal": principal,
                "active_nav": "dashboard",
                "window_hours": window_hours,
                "show_standby": show_standby,
                "kpis": snap["kpis"],
                "nodes": snap["nodes"],
                "domain_sections": grouped_domains["sections"],
                "hidden_standby_domains": grouped_domains["hidden_standby_domains"],
                "alerts": snap["alerts"],
                "wal_mode": snap["wal_mode"],
                "traces": traces,
            },
        )

    @app.get("/ui/partials/kpi-cards", response_class=HTMLResponse)
    @app.get("/ui/partials/kpis", response_class=HTMLResponse)
    def ui_partial_kpi_cards(
        request: Request,
        window_hours: int = Query(default=24, ge=0, le=720),
        show_standby: bool = Query(default=False),
    ) -> Response:
        principal = try_ui_principal(request)
        if principal is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")
        snap = active_agg.get_dashboard_snapshot(
            window_hours=window_hours, tenant_id=principal.tenant_scope
        )
        grouped_domains = active_agg.group_nodes_by_domain(show_standby=show_standby)
        return templates.TemplateResponse(
            request,
            "partials/kpi_cards.html",
            {
                "kpis": snap["kpis"],
                "nodes": snap["nodes"],
                "domain_sections": grouped_domains["sections"],
                "hidden_standby_domains": grouped_domains["hidden_standby_domains"],
                "show_standby": show_standby,
                "window_hours": window_hours,
                "wal_mode": snap["wal_mode"],
            },
        )

    @app.get("/ui/nodes", response_class=HTMLResponse)
    def ui_nodes(
        request: Request,
        group: NodeGroup | None = Query(default=None),
        show_standby: bool = Query(default=False),
    ) -> Response:
        principal = try_ui_principal(request)
        if principal is None:
            return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        all_nodes = active_agg.list_node_health()
        grouped = active_agg.group_nodes_by_domain(
            all_nodes, show_standby=show_standby, selected_group=group
        )
        return templates.TemplateResponse(
            request,
            "nodes.html",
            {
                "principal": principal,
                "active_nav": "nodes",
                "selected_group": group,
                "show_standby": show_standby,
                "domain_sections": grouped["sections"],
                "domain_tabs": grouped["tabs"],
                "hidden_standby_domains": grouped["hidden_standby_domains"],
                "online_total": sum(1 for n in all_nodes if n.status == "ONLINE"),
                "standby_total": sum(1 for n in all_nodes if n.status == "STANDBY"),
                "offline_total": sum(1 for n in all_nodes if n.status in {"OFFLINE", "DEGRADED"}),
            },
        )

    @app.get("/ui/traces", response_class=HTMLResponse)
    def ui_traces(
        request: Request,
        window_hours: int = Query(default=24, ge=0, le=720),
        trace_id: str | None = Query(default=None),
        group: NodeGroup | None = Query(default=None),
    ) -> Response:
        principal = try_ui_principal(request)
        if principal is None:
            return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        traces = active_agg.list_traces(
            window_hours=window_hours,
            tenant_id=principal.tenant_scope,
            group=group,
            limit=50,
        )
        selected_wf = None
        if trace_id:
            try:
                selected_wf = active_agg.get_trace_waterfall(
                    trace_id, tenant_scope=principal.tenant_scope
                )
            except PermissionError:
                selected_wf = None
        elif traces:
            selected_wf = active_agg.get_trace_waterfall(
                traces[0]["trace_id"], tenant_scope=principal.tenant_scope
            )
        domain_options = [
            {"group": d, "display_group": DOMAIN_DISPLAY_NAMES[d]} for d in DOMAIN_ORDER
        ]
        return templates.TemplateResponse(
            request,
            "traces.html",
            {
                "principal": principal,
                "active_nav": "traces",
                "window_hours": window_hours,
                "selected_group": group,
                "domain_options": domain_options,
                "traces": traces,
                "waterfall": selected_wf,
            },
        )

    @app.get("/ui/partials/waterfall/{trace_id}", response_class=HTMLResponse)
    def ui_partial_waterfall(request: Request, trace_id: str) -> Response:
        principal = try_ui_principal(request)
        if principal is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")
        try:
            wf = active_agg.get_trace_waterfall(trace_id, tenant_scope=principal.tenant_scope)
        except PermissionError as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
        return templates.TemplateResponse(
            request,
            "partials/waterfall.html",
            {"waterfall": wf},
        )

    @app.get("/ui/hitl", response_class=HTMLResponse)
    def ui_hitl(request: Request) -> Response:
        principal = try_ui_principal(request)
        if principal is None:
            return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        items = active_agg.list_hitl_items(tenant_scope=principal.tenant_scope)
        return templates.TemplateResponse(
            request,
            "hitl.html",
            {"principal": principal, "active_nav": "hitl", "items": items},
        )

    @app.get("/ui/tenants", response_class=HTMLResponse)
    def ui_tenants(request: Request) -> Response:
        principal = try_ui_principal(request)
        if principal is None:
            return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        tenants = active_agg.list_tenants(tenant_scope=principal.tenant_scope)
        nodes = active_agg.list_node_health()
        return templates.TemplateResponse(
            request,
            "tenants.html",
            {"principal": principal, "active_nav": "tenants", "tenants": tenants, "nodes": nodes},
        )

    @app.get("/ui/policies", response_class=HTMLResponse)
    def ui_policies(request: Request) -> Response:
        principal = try_ui_principal(request)
        if principal is None:
            return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        policies = active_agg.policy_editor.list_policies()
        audit_records = active_agg.mirror_store.list_operator_audit(
            tenant_id=principal.tenant_scope, limit=50
        )
        return templates.TemplateResponse(
            request,
            "policies.html",
            {
                "principal": principal,
                "active_nav": "policies",
                "policies": policies,
                "audit_records": audit_records,
            },
        )

    return app


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis-control-plane",
        description="Zero-Trust Multi-Node Control Plane & Telemetry Optimizer",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8100, help="Bind port (default: 8100)")
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_arg_parser().parse_args(argv)
    uvicorn.run(create_app(), host=args.host, port=args.port)


if __name__ == "__main__":
    main()
