"""RBAC authentication, signed HttpOnly cookies, CSRF guard, and S2S HMAC-SHA256 signatures."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import hashlib
import hmac
import json
import secrets
import time
from typing import Any, Literal, Mapping

from aegis_control_plane.config import RuntimeSecrets

SESSION_COOKIE_NAME = "aegis_cp_session"


class AuthError(Exception):
    """Base authentication/authorization failure."""


class ForbiddenRoleError(AuthError):
    """Raised when `AUDITOR_READONLY` attempts a mutating action or cross-tenant read."""


class CsrfValidationError(AuthError):
    """Raised when cookie-authenticated POST mutation omits or mismatches CSRF token."""


class InvalidS2SSignatureError(AuthError):
    """Raised when S2S HMAC headers are missing, expired (>60s), or tampered."""


@dataclass(frozen=True)
class Principal:
    """Authenticated Control Plane operator or service caller."""

    actor_id: str
    role: Literal["ADMIN", "AUDITOR_READONLY"]
    tenant_scope: str | None = None
    auth_method: Literal["bearer", "cookie"] = "bearer"
    csrf_token: str = ""


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


class AuthManager:
    """Authenticates Bearer tokens, HMAC-signed `HttpOnly; SameSite=Strict` cookies & CSRF."""

    def __init__(self, secrets_cfg: RuntimeSecrets, *, session_ttl_sec: int = 3600) -> None:
        self.secrets_cfg = secrets_cfg
        self.session_ttl_sec = int(session_ttl_sec)
        self._cookie_key = hashlib.sha256(
            f"cp-session:{secrets_cfg.admin_token}:{secrets_cfg.s2s_signing_secret}".encode(
                "utf-8"
            )
        ).digest()

    def authenticate_raw_token(self, token: str) -> Principal:
        """Validate submitted static token against ADMIN and optional AUDITOR_READONLY tokens."""
        cleaned = token.strip()
        if not cleaned:
            raise AuthError("Empty authentication token")

        if hmac.compare_digest(
            cleaned.encode("utf-8"), self.secrets_cfg.admin_token.encode("utf-8")
        ):
            return Principal(
                actor_id="cp-admin",
                role="ADMIN",
                tenant_scope=None,
                auth_method="bearer",
                csrf_token="",
            )

        if self.secrets_cfg.auditor_token and hmac.compare_digest(
            cleaned.encode("utf-8"), self.secrets_cfg.auditor_token.encode("utf-8")
        ):
            return Principal(
                actor_id="cp-auditor",
                role="AUDITOR_READONLY",
                tenant_scope=self.secrets_cfg.auditor_tenant_scope,
                auth_method="bearer",
                csrf_token="",
            )

        raise AuthError("Invalid Control Plane credentials")

    def create_session_cookie(self, principal: Principal, *, now_ts: int | None = None) -> str:
        """Issue signed HttpOnly cookie token containing role, tenant_scope, and CSRF nonce."""
        ts = int(time.time()) if now_ts is None else int(now_ts)
        csrf = principal.csrf_token or secrets.token_urlsafe(24)
        payload = {
            "actor_id": principal.actor_id,
            "role": principal.role,
            "tenant_scope": principal.tenant_scope,
            "csrf_token": csrf,
            "exp": ts + self.session_ttl_sec,
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        payload_b64 = _b64url_encode(raw)
        sig = hmac.new(self._cookie_key, payload_b64.encode("ascii"), hashlib.sha256).digest()
        return f"{payload_b64}.{_b64url_encode(sig)}"

    def verify_session_cookie(self, cookie_val: str, *, now_ts: int | None = None) -> Principal:
        """Verify HMAC signature and expiry of `aegis_cp_session` cookie."""
        if not cookie_val or "." not in cookie_val:
            raise AuthError("Missing or malformed session cookie")
        payload_b64, sig_b64 = cookie_val.split(".", 1)
        expected_sig = hmac.new(
            self._cookie_key, payload_b64.encode("ascii"), hashlib.sha256
        ).digest()
        try:
            actual_sig = _b64url_decode(sig_b64)
            data = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        except (ValueError, binascii.Error, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AuthError("Invalid session cookie encoding") from exc

        if not hmac.compare_digest(expected_sig, actual_sig):
            raise AuthError("Invalid session cookie signature")

        ts = int(time.time()) if now_ts is None else int(now_ts)
        if int(data.get("exp", 0)) <= ts:
            raise AuthError("Session cookie expired")

        role = data.get("role")
        if role not in ("ADMIN", "AUDITOR_READONLY"):
            raise AuthError("Invalid role inside session cookie")

        return Principal(
            actor_id=str(data.get("actor_id", "cp-user")),
            role=role,
            tenant_scope=data.get("tenant_scope"),
            auth_method="cookie",
            csrf_token=str(data.get("csrf_token", "")),
        )

    def resolve_request_principal(
        self,
        *,
        authorization: str | None,
        session_cookie: str | None,
        now_ts: int | None = None,
    ) -> Principal:
        """Authenticate caller via `Authorization: Bearer ...` or signed session cookie."""
        if authorization:
            parts = authorization.strip().split(" ", 1)
            if len(parts) == 2 and parts[0].lower() == "bearer":
                return self.authenticate_raw_token(parts[1])
            raise AuthError("Authorization header must use Bearer scheme")

        if session_cookie:
            return self.verify_session_cookie(session_cookie, now_ts=now_ts)

        raise AuthError("Authentication required")

    @staticmethod
    def assert_admin_and_csrf(
        principal: Principal, *, csrf_header_or_form: str | None = None
    ) -> None:
        """Enforce `ADMIN` role and validate CSRF token for browser cookie mutations."""
        if principal.role != "ADMIN":
            raise ForbiddenRoleError("AUDITOR_READONLY role is forbidden from mutating endpoints")
        if principal.auth_method == "cookie":
            if not csrf_header_or_form or not hmac.compare_digest(
                csrf_header_or_form.encode("utf-8"), principal.csrf_token.encode("utf-8")
            ):
                raise CsrfValidationError("Missing or invalid X-Aegis-CSRF-Token")


def _compute_s2s_signature(
    node_id: str,
    timestamp_str: str,
    method: str,
    path: str,
    body_bytes: bytes,
    secret: str,
) -> str:
    body_sha = hashlib.sha256(body_bytes).hexdigest()
    canonical = f"{node_id}:{timestamp_str}:{method.upper()}:{path}:{body_sha}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()


def build_s2s_headers(
    node_id: str,
    method: str,
    path: str,
    body_bytes: bytes,
    secret: str,
    *,
    now_ts: int | None = None,
) -> dict[str, str]:
    """Build signed S2S HMAC headers (`X-Aegis-Node-Id`, `X-Aegis-Timestamp`, `X-Aegis-Signature`)."""
    ts = str(int(time.time()) if now_ts is None else int(now_ts))
    sig = _compute_s2s_signature(node_id, ts, method, path, body_bytes, secret)
    return {
        "X-Aegis-Node-Id": node_id,
        "X-Aegis-Timestamp": ts,
        "X-Aegis-Signature": sig,
    }


def verify_s2s_headers(
    headers: Mapping[str, str],
    method: str,
    path: str,
    body_bytes: bytes,
    secret: str,
    *,
    max_skew_sec: int = 60,
    now_ts: int | None = None,
) -> str:
    """Verify S2S HMAC signature in constant time and reject skew > `max_skew_sec`."""
    lowered = {k.lower(): v for k, v in headers.items()}
    node_id = (lowered.get("x-aegis-node-id") or "").strip()
    ts_str = (lowered.get("x-aegis-timestamp") or "").strip()
    sig = (lowered.get("x-aegis-signature") or "").strip()

    if not node_id or not ts_str or not sig:
        raise InvalidS2SSignatureError("Missing required X-Aegis-* S2S signature headers")

    try:
        ts_val = int(ts_str)
    except ValueError as exc:
        raise InvalidS2SSignatureError("Malformed X-Aegis-Timestamp header") from exc

    cur_ts = int(time.time()) if now_ts is None else int(now_ts)
    if abs(cur_ts - ts_val) > max_skew_sec:
        raise InvalidS2SSignatureError(
            f"S2S timestamp skew exceeds {max_skew_sec}s window"
        )

    expected = _compute_s2s_signature(node_id, ts_str, method, path, body_bytes, secret)
    if not hmac.compare_digest(expected.encode("utf-8"), sig.encode("utf-8")):
        raise InvalidS2SSignatureError("Invalid S2S HMAC-SHA256 signature")

    return node_id
