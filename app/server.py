"""Shared HTTP AppRouter, ThreadingHTTPServer handler, compression, and security headers."""

from __future__ import annotations

import concurrent.futures
import gzip
import json
import logging
import mimetypes
import os
import re
import secrets
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import __version__
from .config_store import DEFAULT_PORT, ConfigStore, is_https_request
from .gcp_client import GcpApiError, GcpClient
from .oauth import (
    OAuthError,
    OAuthManager,
    SessionData,
    make_clear_cookie_header,
    make_session_cookie_header,
    parse_session_id,
)
from .provisioner import (
    CapacityExceededError,
    ProvisionManager,
    ProvisionRequest,
    get_demo_resources,
)
from .rate_limiter import LockoutTracker, RateLimiter, extract_client_ip
from .state_store import StateStore

logger = logging.getLogger("gcp_auto_key.server")

MAX_JSON_BODY_BYTES = 1024 * 64
GZIP_MIN_BYTES = 512
INVITE_COOKIE_NAME = "gcp_auto_key_invite"
_PROJECT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{2,62}[a-z0-9]$", re.IGNORECASE)
_ORG_ID_RE = re.compile(r"^\d{1,30}$")
_JOB_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


def _parse_cookie_value(cookie_header: str | None, name: str) -> str | None:
    """Extract a specific cookie value from an HTTP Cookie header."""
    if not cookie_header:
        return None
    from http.cookies import SimpleCookie

    cookie: SimpleCookie = SimpleCookie()
    try:
        cookie.load(cookie_header)
    except Exception:
        return None
    morsel = cookie.get(name)
    if morsel is None or not morsel.value:
        return None
    return morsel.value.strip()


def _is_demo_mode_enabled() -> bool:
    """Return True if Demo Mode is enabled via ENABLE_DEMO_MODE env var."""
    raw = os.environ.get("ENABLE_DEMO_MODE", "").strip().lower()
    if raw in ("0", "false", "no", "off"):
        return False
    if raw in ("1", "true", "yes", "on"):
        return True
    return True


def _is_invite_required() -> bool:
    """Return True if invite/access code gating is active."""
    raw = os.environ.get("REQUIRE_INVITE_CODE", "").strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return bool(os.environ.get("SITE_ACCESS_CODE", "").strip())


def _allowed_emails_set() -> set[str]:
    """Return lowercased allowed emails from ALLOWED_EMAILS env var, if configured."""
    raw = os.environ.get("ALLOWED_EMAILS", "").strip()
    if not raw:
        return set()
    return {e.strip().lower() for e in raw.split(",") if e.strip()}

COMPRESSIBLE_PREFIXES = (
    "application/json",
    "text/html",
    "text/css",
    "application/javascript",
)

EXTRA_MIME_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".ico": "image/x-icon",
}


@dataclass
class AppContext:
    """Shared application services passed to HTTP and WSGI routers."""

    static_dir: Path
    config_store: ConfigStore
    oauth_manager: OAuthManager
    provision_manager: ProvisionManager
    rate_limiter: RateLimiter = field(default_factory=RateLimiter)
    lockout_tracker: LockoutTracker = field(default_factory=LockoutTracker)
    state_store: StateStore | None = None


class ProductionThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer tuned for higher connection backlog and clean restarts."""

    request_queue_size = 512
    allow_reuse_address = True
    daemon_threads = True


def _header_get(headers: Mapping[str, str], name: str, default: str = "") -> str:
    """Case-insensitive lookup in a header mapping."""
    target = name.lower()
    for key, val in headers.items():
        if key.lower() == target:
            return val
    return default


def _accepts_gzip(headers: Mapping[str, str]) -> bool:
    """Return True if Accept-Encoding includes gzip."""
    enc = _header_get(headers, "Accept-Encoding", "").lower()
    return "gzip" in enc


def _should_compress(content_type: str, body_len: int, headers: Mapping[str, str]) -> bool:
    """Determine if a response payload should be gzip-compressed."""
    if body_len <= GZIP_MIN_BYTES or not _accepts_gzip(headers):
        return False
    ct_lower = content_type.lower()
    return any(ct_lower.startswith(prefix) for prefix in COMPRESSIBLE_PREFIXES)


class AppRouter:
    """Framework-agnostic HTTP router powering both ThreadingHTTPServer and WSGI."""

    def __init__(self, ctx: AppContext) -> None:
        """Initialize the router with shared ``AppContext``."""
        self.ctx = ctx

    def handle(
        self,
        method: str,
        path: str,
        query: dict[str, list[str]],
        headers: Mapping[str, str],
        body: bytes,
        client_ip: str,
        scheme: str = "http",
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        """Dispatch an HTTP request and apply rate limiting, compression, and security headers."""
        https = is_https_request(headers, scheme)
        upper_method = method.upper()

        # Apply token-bucket rate limiting on API and OAuth endpoints (except /api/health).
        rate_category = self._classify_rate_limit(upper_method, path)
        if rate_category is not None:
            allowed, retry_after = self.ctx.rate_limiter.check(rate_category, client_ip)
            if not allowed:
                status, resp_headers, resp_body = self._json_response(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {
                        "error": "Rate limit exceeded. Please retry shortly.",
                        "retry_after": retry_after,
                    },
                    extra_headers=[("Retry-After", str(retry_after))],
                )
                return self._finalize_response(status, resp_headers, resp_body, headers, https)

        if upper_method == "GET":
            status, resp_headers, resp_body = self._dispatch_get(path, query, headers, https, client_ip)
        elif upper_method == "POST":
            if not self._is_same_origin_post(headers, https):
                status, resp_headers, resp_body = self._json_response(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Cross-origin POST requests are forbidden."},
                )
            else:
                status, resp_headers, resp_body = self._dispatch_post(path, headers, body, https, client_ip)
        elif upper_method == "HEAD":
            status, resp_headers, resp_body = self._dispatch_get(path, query, headers, https, client_ip)
            resp_body = b""
        else:
            status, resp_headers, resp_body = self._json_response(
                HTTPStatus.METHOD_NOT_ALLOWED,
                {"error": f"Method {upper_method} not allowed."},
            )

        return self._finalize_response(status, resp_headers, resp_body, headers, https)

    def _classify_rate_limit(self, method: str, path: str) -> str | None:
        """Determine rate-limit bucket category, or None if exempt."""
        if path == "/api/health":
            return None
        if path == "/api/provision/start" and method == "POST":
            return "provision"
        if path in ("/api/auth/login", "/api/auth/firebase", "/api/auth/unlock", "/auth/callback", "/api/auth/logout") or (
            path == "/api/config" and method == "POST"
        ) or path.startswith("/api/admin/"):
            return "auth"
        if path.startswith("/api/"):
            return "read"
        return None

    def _finalize_response(
        self,
        status: int,
        resp_headers: list[tuple[str, str]],
        resp_body: bytes,
        req_headers: Mapping[str, str],
        https: bool,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        """Apply gzip compression, security headers, and Content-Length."""
        out_headers: list[tuple[str, str]] = []
        content_type = ""
        has_content_encoding = False

        for key, val in resp_headers:
            low = key.lower()
            if low == "content-length":
                continue
            if low == "content-type":
                content_type = val
            if low == "content-encoding":
                has_content_encoding = True
            out_headers.append((key, val))

        final_body = resp_body
        if not has_content_encoding and _should_compress(content_type, len(resp_body), req_headers):
            final_body = gzip.compress(resp_body, compresslevel=6)
            out_headers.append(("Content-Encoding", "gzip"))
            out_headers.append(("Vary", "Accept-Encoding"))

        out_headers.append(("Content-Length", str(len(final_body))))
        out_headers.append(("X-Content-Type-Options", "nosniff"))
        out_headers.append(("X-Frame-Options", "DENY"))
        out_headers.append(("Referrer-Policy", "strict-origin-when-cross-origin"))
        out_headers.append(
            (
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' https://*.googleusercontent.com data:; "
                "style-src 'self' 'unsafe-inline'; "
                "script-src 'self' https://www.gstatic.com https://apis.google.com; "
                "frame-src 'self' https://*.firebaseapp.com https://accounts.google.com; "
                "connect-src 'self' https://*.googleapis.com https://*.firebaseapp.com https://securetoken.googleapis.com https://identitytoolkit.googleapis.com; "
                "frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
            )
        )
        if https:
            out_headers.append(("Strict-Transport-Security", "max-age=31536000; includeSubDomains"))

        return int(status), out_headers, final_body

    def _is_same_origin_post(self, headers: Mapping[str, str], https: bool) -> bool:
        """Verify Origin/Referer matches the deployment host on state-changing POST requests."""
        origin = _header_get(headers, "Origin", "").strip()
        candidate = origin or _header_get(headers, "Referer", "").strip()
        if not candidate:
            return True
        parsed = urllib.parse.urlsplit(candidate)
        if not parsed.netloc:
            return False
        req_host = (
            _header_get(headers, "X-Forwarded-Host", "").split(",", 1)[0].strip()
            or _header_get(headers, "Host", "").strip()
        )
        public_base = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
        allowed_netlocs: set[str] = set()
        if req_host:
            allowed_netlocs.add(req_host.lower())
        if public_base:
            pub_netloc = urllib.parse.urlsplit(public_base).netloc.lower()
            if pub_netloc:
                allowed_netlocs.add(pub_netloc)
        if not allowed_netlocs:
            return True
        return parsed.netloc.lower() in allowed_netlocs

    def _can_write_config(self, headers: Mapping[str, str], client_ip: str) -> tuple[bool, str]:
        """Protect POST /api/config against unauthorized overwrites on public deployments."""
        admin_token = os.environ.get("ADMIN_SETUP_TOKEN", "").strip()
        provided_token = _header_get(headers, "X-Admin-Token", "").strip()
        if admin_token:
            if provided_token and secrets.compare_digest(provided_token, admin_token):
                return True, ""
            return False, "Admin token required to update configuration."

        if (
            (os.environ.get("GOOGLE_CLIENT_ID", "").strip() and os.environ.get("GOOGLE_CLIENT_SECRET", "").strip())
            or (os.environ.get("FIREBASE_API_KEY", "").strip() and os.environ.get("FIREBASE_AUTH_DOMAIN", "").strip())
        ):
            return False, "Auth configuration is locked by server environment variables."

        is_loopback = client_ip in ("127.0.0.1", "::1")
        public_base = os.environ.get("PUBLIC_BASE_URL", "").strip()
        is_public_env = bool(public_base and "localhost" not in public_base and "127.0.0.1" not in public_base)
        pub = self.ctx.config_store.get_public_config()
        if is_public_env or not is_loopback:
            if pub.get("configured") or is_public_env:
                return False, "OAuth configuration is locked on public deployments."
        return True, ""

    # ------------------------------------------------------------------
    # Response helpers
    # ------------------------------------------------------------------

    def _json_response(
        self,
        status: int,
        payload: dict[str, Any],
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        body = json.dumps(payload).encode("utf-8")
        headers: list[tuple[str, str]] = [
            ("Content-Type", "application/json; charset=utf-8"),
            ("Cache-Control", "no-store"),
        ]
        if extra_headers:
            headers.extend(extra_headers)
        return int(status), headers, body

    def _redirect_response(
        self,
        location: str,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        headers: list[tuple[str, str]] = [
            ("Location", location),
            ("Cache-Control", "no-store"),
        ]
        if extra_headers:
            headers.extend(extra_headers)
        return int(HTTPStatus.FOUND), headers, b""

    def _parse_json_body(
        self,
        raw_bytes: bytes,
    ) -> tuple[dict[str, Any] | None, tuple[int, list[tuple[str, str]], bytes] | None]:
        if len(raw_bytes) > MAX_JSON_BODY_BYTES:
            return None, self._json_response(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {"error": "Request body too large."},
            )
        if not raw_bytes:
            return {}, None
        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, self._json_response(
                HTTPStatus.BAD_REQUEST,
                {"error": "Invalid JSON request body."},
            )
        if not isinstance(parsed, dict):
            return None, self._json_response(
                HTTPStatus.BAD_REQUEST,
                {"error": "JSON body must be an object."},
            )
        return parsed, None

    def _current_session(self, headers: Mapping[str, str]) -> SessionData | None:
        sid = parse_session_id(_header_get(headers, "Cookie", ""))
        return self.ctx.oauth_manager.get_session(sid)

    def _require_session(
        self,
        headers: Mapping[str, str],
    ) -> tuple[SessionData | None, tuple[int, list[tuple[str, str]], bytes] | None]:
        session = self._current_session(headers)
        if session is None:
            return None, self._json_response(
                HTTPStatus.UNAUTHORIZED,
                {"error": "Authentication required. Please authorize with Google or use Demo Mode."},
            )
        return session, None

    # ------------------------------------------------------------------
    # Method dispatchers
    # ------------------------------------------------------------------

    def _dispatch_get(
        self,
        path: str,
        query: dict[str, list[str]],
        headers: Mapping[str, str],
        https: bool,
        client_ip: str = "127.0.0.1",
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        if path == "/api/health":
            stats = self.ctx.provision_manager.get_capacity_stats()
            return self._json_response(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "version": __version__,
                    "storage": "sqlite-wal",
                    "key_retention": "zero-burn-on-download",
                    "user_tracking": "sqlite-wal",
                    **stats,
                },
            )

        if path == "/api/config":
            scheme = "https" if https else "http"
            pub_cfg = self.ctx.config_store.get_public_config(headers=headers, scheme=scheme)
            pub_cfg["demo_enabled"] = _is_demo_mode_enabled()
            pub_cfg["invite_required"] = _is_invite_required()
            pub_cfg["unlocked"] = self._is_request_unlocked(headers)
            return self._json_response(HTTPStatus.OK, pub_cfg)

        if path == "/api/admin/invites":
            if not self._has_valid_admin_token(headers):
                return self._json_response(HTTPStatus.FORBIDDEN, {"error": "Valid X-Admin-Token required."})
            store = self.ctx.state_store or self.ctx.oauth_manager._state_store
            return self._json_response(HTTPStatus.OK, {"invites": store.list_invite_codes()})

        if path == "/api/auth/status":
            sid = parse_session_id(_header_get(headers, "Cookie", ""))
            return self._json_response(HTTPStatus.OK, self.ctx.oauth_manager.get_auth_status(sid))

        if path == "/api/auth/login":
            return self._handle_auth_login(query, headers, https, client_ip)

        if path == "/auth/callback":
            return self._handle_auth_callback(query, headers, https, client_ip)

        if path == "/api/gcp/resources":
            return self._handle_gcp_resources(headers)

        if path.startswith("/api/provision/status/"):
            job_id = urllib.parse.unquote(path[len("/api/provision/status/") :]).strip("/")
            return self._handle_provision_status(job_id, headers)

        if path.startswith("/api/provision/download/"):
            job_id = urllib.parse.unquote(path[len("/api/provision/download/") :]).strip("/")
            return self._handle_provision_download(job_id, headers)

        if path.startswith("/api/"):
            return self._json_response(HTTPStatus.NOT_FOUND, {"error": f"Unknown API endpoint: {path}"})

        return self._serve_static(path)

    def _dispatch_post(
        self,
        path: str,
        headers: Mapping[str, str],
        raw_body: bytes,
        https: bool = False,
        client_ip: str = "127.0.0.1",
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        if path == "/api/config":
            allowed, reason = self._can_write_config(headers, client_ip)
            if not allowed:
                return self._json_response(HTTPStatus.FORBIDDEN, {"error": reason})
            body, err = self._parse_json_body(raw_body)
            if err is not None:
                return err
            assert body is not None
            updated = self.ctx.config_store.update(body)
            return self._json_response(HTTPStatus.OK, {"status": "ok", **updated})

        if path == "/api/auth/unlock":
            return self._handle_unlock(headers, raw_body, https, client_ip)

        if path == "/api/auth/firebase":
            return self._handle_firebase_auth(headers, raw_body, https, client_ip)

        if path == "/api/admin/invites":
            return self._handle_admin_invites(headers, raw_body)

        if path == "/api/auth/logout":
            sid = parse_session_id(_header_get(headers, "Cookie", ""))
            self.ctx.provision_manager.purge_session_keys(sid)
            self.ctx.oauth_manager.delete_session(sid)
            return self._json_response(
                HTTPStatus.OK,
                {"status": "ok"},
                extra_headers=[("Set-Cookie", make_clear_cookie_header(secure=https))],
            )

        if path == "/api/provision/start":
            return self._handle_provision_start(headers, raw_body)

        return self._json_response(HTTPStatus.NOT_FOUND, {"error": f"Unknown API endpoint: {path}"})

    # ------------------------------------------------------------------
    # Route handlers
    # ------------------------------------------------------------------

    def _has_valid_admin_token(self, headers: Mapping[str, str]) -> bool:
        """Check X-Admin-Token against ADMIN_SETUP_TOKEN env var."""
        admin_token = os.environ.get("ADMIN_SETUP_TOKEN", "").strip()
        if not admin_token:
            return False
        provided = _header_get(headers, "X-Admin-Token", "").strip()
        return bool(provided and secrets.compare_digest(provided, admin_token))

    def _is_request_unlocked(self, headers: Mapping[str, str]) -> bool:
        """Return True if invite gate is disabled or request has a valid unlock cookie."""
        if not _is_invite_required():
            return True
        tok = _parse_cookie_value(_header_get(headers, "Cookie", ""), INVITE_COOKIE_NAME)
        store = self.ctx.state_store or self.ctx.oauth_manager._state_store
        return store.has_valid_unlock_token(tok)

    def _is_email_allowed(self, email: str) -> bool:
        """Check email against optional ALLOWED_EMAILS allowlist."""
        allowed = _allowed_emails_set()
        if not allowed:
            return True
        return email.strip().lower() in allowed

    def _handle_unlock(
        self,
        headers: Mapping[str, str],
        raw_body: bytes,
        https: bool,
        client_ip: str,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        locked, retry_after = self.ctx.lockout_tracker.check_locked(client_ip)
        if locked:
            return self._json_response(
                HTTPStatus.TOO_MANY_REQUESTS,
                {
                    "error": f"Too many invalid access codes. Locked for {retry_after}s.",
                    "retry_after": retry_after,
                },
                extra_headers=[("Retry-After", str(retry_after))],
            )

        body, body_err = self._parse_json_body(raw_body)
        if body_err is not None:
            return body_err
        assert body is not None

        code = str(body.get("code") or "").strip()
        if not code:
            return self._json_response(HTTPStatus.BAD_REQUEST, {"error": "Access code is required."})

        store = self.ctx.state_store or self.ctx.oauth_manager._state_store
        static_raw = os.environ.get("SITE_ACCESS_CODE", "").strip()
        static_codes = [c.strip() for c in static_raw.split(",") if c.strip()]
        valid = any(secrets.compare_digest(code, sc) for sc in static_codes)
        if not valid:
            valid = store.consume_invite_code(code)

        if not valid:
            now_locked, lock_sec = self.ctx.lockout_tracker.record_failure(client_ip)
            if now_locked:
                return self._json_response(
                    HTTPStatus.TOO_MANY_REQUESTS,
                    {
                        "error": f"Too many invalid access codes. Locked for {lock_sec}s.",
                        "retry_after": lock_sec,
                    },
                    extra_headers=[("Retry-After", str(lock_sec))],
                )
            return self._json_response(
                HTTPStatus.FORBIDDEN,
                {"error": "Invalid or already used invite code. Contact @your_support on Telegram for access."},
            )

        self.ctx.lockout_tracker.clear(client_ip)
        unlock_token = secrets.token_urlsafe(32)
        store.put_unlock_token(unlock_token, label=client_ip)
        secure_attr = "; Secure" if https else ""
        cookie_val = f"{INVITE_COOKIE_NAME}={unlock_token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=86400{secure_attr}"
        return self._json_response(
            HTTPStatus.OK,
            {"status": "ok", "unlocked": True},
            extra_headers=[("Set-Cookie", cookie_val)],
        )

    def _handle_admin_invites(
        self,
        headers: Mapping[str, str],
        raw_body: bytes,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        if not self._has_valid_admin_token(headers):
            return self._json_response(HTTPStatus.FORBIDDEN, {"error": "Valid X-Admin-Token required."})
        body, body_err = self._parse_json_body(raw_body)
        if body_err is not None:
            return body_err
        assert body is not None

        store = self.ctx.state_store or self.ctx.oauth_manager._state_store
        action = str(body.get("action") or "create").strip().lower()
        if action == "revoke":
            code = str(body.get("code") or "").strip()
            removed = store.revoke_invite_code(code)
            return self._json_response(HTTPStatus.OK, {"status": "ok", "revoked": removed})

        code = str(body.get("code") or "").strip() or f"INV-{secrets.token_hex(4).upper()}"
        try:
            max_uses = max(1, min(100, int(body.get("max_uses") or 1)))
        except (TypeError, ValueError):
            max_uses = 1
        try:
            ttl_hours = max(1, min(720, int(body.get("ttl_hours") or 168)))
        except (TypeError, ValueError):
            ttl_hours = 168
        note = str(body.get("note") or "").strip()
        created = store.create_invite_code(
            code=code,
            max_uses=max_uses,
            ttl_seconds=ttl_hours * 3600,
            note=note,
        )
        return self._json_response(HTTPStatus.OK, {"status": "ok", "invite": created})

    def _handle_auth_login(
        self,
        query: dict[str, list[str]],
        headers: Mapping[str, str],
        https: bool,
        client_ip: str = "127.0.0.1",
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        demo_flag = (query.get("demo") or [""])[0].strip().lower()
        if demo_flag in ("1", "true", "yes"):
            if not _is_demo_mode_enabled():
                return self._json_response(
                    HTTPStatus.FORBIDDEN,
                    {"error": "Demo mode is disabled on this server."},
                )
            if not self._is_request_unlocked(headers):
                return self._redirect_response("/?auth=error&message=Invite+code+required")
            session = self.ctx.oauth_manager.create_demo_session()
            tracker = self.ctx.state_store or self.ctx.oauth_manager._state_store
            tracker.record_login(
                email=session.user.get("email", ""),
                name=session.user.get("name", ""),
                picture=session.user.get("picture", ""),
                auth_type="demo",
                last_ip=client_ip,
                user_agent=_header_get(headers, "User-Agent", ""),
            )
            return self._redirect_response(
                "/?auth=success&demo=1",
                extra_headers=[
                    ("Set-Cookie", make_session_cookie_header(session.session_id, secure=https))
                ],
            )

        if not self._is_request_unlocked(headers):
            return self._redirect_response("/?auth=error&message=Invite+code+required+before+Google+sign-in")

        scheme = "https" if https else "http"
        try:
            auth_url = self.ctx.oauth_manager.build_authorization_url(headers=headers, scheme=scheme)
        except OAuthError as exc:
            msg = urllib.parse.quote(str(exc))
            return self._redirect_response(f"/?auth=error&message={msg}")

        return self._redirect_response(auth_url)

    def _handle_auth_callback(
        self,
        query: dict[str, list[str]],
        headers: Mapping[str, str],
        https: bool,
        client_ip: str = "127.0.0.1",
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        err = (query.get("error") or [""])[0]
        if err:
            desc = (query.get("error_description") or [err])[0]
            return self._redirect_response(f"/?auth=error&message={urllib.parse.quote(desc)}")

        code = (query.get("code") or [""])[0]
        state = (query.get("state") or [""])[0]
        try:
            session = self.ctx.oauth_manager.exchange_code_for_session(code, state)
        except OAuthError as exc:
            return self._redirect_response(f"/?auth=error&message={urllib.parse.quote(str(exc))}")

        email = session.user.get("email", "")
        if not self._is_email_allowed(email):
            self.ctx.oauth_manager.delete_session(session.session_id)
            return self._redirect_response(
                "/?auth=error&message=" + urllib.parse.quote("This Google account is not on the approved allowlist.")
            )

        tracker = self.ctx.state_store or self.ctx.oauth_manager._state_store
        tracker.record_login(
            email=email,
            name=session.user.get("name", ""),
            picture=session.user.get("picture", ""),
            auth_type="google_oauth",
            last_ip=client_ip,
            user_agent=_header_get(headers, "User-Agent", ""),
        )
        return self._redirect_response(
            "/?auth=success",
            extra_headers=[
                ("Set-Cookie", make_session_cookie_header(session.session_id, secure=https))
            ],
        )

    def _handle_firebase_auth(
        self,
        headers: Mapping[str, str],
        raw_body: bytes,
        https: bool,
        client_ip: str = "127.0.0.1",
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        if not self._is_request_unlocked(headers):
            return self._json_response(
                HTTPStatus.FORBIDDEN,
                {"error": "Invite access code required before signing in."},
            )
        body, body_err = self._parse_json_body(raw_body)
        if body_err is not None:
            return body_err
        assert body is not None

        access_token = str(body.get("access_token") or "").strip()
        if not access_token:
            return self._json_response(
                HTTPStatus.BAD_REQUEST,
                {"error": "Missing Google OAuth access_token from Firebase sign-in."},
            )

        try:
            session = self.ctx.oauth_manager.create_firebase_session(access_token)
        except OAuthError as exc:
            return self._json_response(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})

        email = session.user.get("email", "")
        if not self._is_email_allowed(email):
            self.ctx.oauth_manager.delete_session(session.session_id)
            return self._json_response(
                HTTPStatus.FORBIDDEN,
                {"error": "This Google account is not on the approved allowlist. Contact @your_support."},
            )

        tracker = self.ctx.state_store or self.ctx.oauth_manager._state_store
        tracker.record_login(
            email=email,
            name=session.user.get("name", ""),
            picture=session.user.get("picture", ""),
            auth_type="firebase_google",
            last_ip=client_ip,
            user_agent=_header_get(headers, "User-Agent", ""),
        )
        return self._json_response(
            HTTPStatus.OK,
            {
                "status": "ok",
                "authenticated": True,
                "user": session.user,
            },
            extra_headers=[
                ("Set-Cookie", make_session_cookie_header(session.session_id, secure=https))
            ],
        )

    def _handle_gcp_resources(
        self,
        headers: Mapping[str, str],
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        session, err = self._require_session(headers)
        if err is not None:
            return err
        assert session is not None

        if session.demo_mode:
            return self._json_response(HTTPStatus.OK, get_demo_resources())

        try:
            token = self.ctx.oauth_manager.get_valid_access_token(session.session_id)
            client = GcpClient(token)
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                org_fut = pool.submit(client.list_organizations)
                proj_fut = pool.submit(client.list_projects)
                organizations = org_fut.result()
                projects = proj_fut.result()
            return self._json_response(
                HTTPStatus.OK,
                {
                    "organizations": organizations,
                    "projects": projects,
                },
            )
        except OAuthError as exc:
            return self._json_response(HTTPStatus.UNAUTHORIZED, {"error": str(exc)})
        except GcpApiError as exc:
            status = HTTPStatus.FORBIDDEN if exc.is_permission_denied() else HTTPStatus.BAD_GATEWAY
            return self._json_response(status, {"error": exc.message})

    def _handle_provision_start(
        self,
        headers: Mapping[str, str],
        raw_body: bytes,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        session, err = self._require_session(headers)
        if err is not None:
            return err
        assert session is not None

        body, body_err = self._parse_json_body(raw_body)
        if body_err is not None:
            return body_err
        assert body is not None

        project_id = str(body.get("project_id") or "").strip()
        if not project_id:
            return self._json_response(HTTPStatus.BAD_REQUEST, {"error": "project_id is required."})
        if not _PROJECT_ID_RE.match(project_id):
            return self._json_response(HTTPStatus.BAD_REQUEST, {"error": "Invalid project_id format."})

        org_id = str(body.get("organization_id") or "").strip()
        if org_id and not _ORG_ID_RE.match(org_id):
            return self._json_response(HTTPStatus.BAD_REQUEST, {"error": "Invalid organization_id format."})

        req = ProvisionRequest(
            project_id=project_id,
            organization_id=org_id,
            service_account_id=str(body.get("service_account_id") or "").strip(),
            service_account_display_name=str(body.get("service_account_display_name") or "").strip(),
            disable_org_policies=bool(body.get("disable_org_policies", True)),
            grant_roles=bool(body.get("grant_roles", True)),
            create_key=bool(body.get("create_key", True)),
        )
        try:
            job = self.ctx.provision_manager.start_job(
                session_id=session.session_id,
                demo_mode=session.demo_mode,
                req=req,
            )
        except CapacityExceededError as exc:
            return self._json_response(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": str(exc), "retry_after": exc.retry_after},
                extra_headers=[("Retry-After", str(exc.retry_after))],
            )

        return self._json_response(HTTPStatus.OK, {"job_id": job.job_id})

    def _handle_provision_status(
        self,
        job_id: str,
        headers: Mapping[str, str],
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        session, err = self._require_session(headers)
        if err is not None:
            return err
        assert session is not None

        if not job_id or not _JOB_ID_RE.match(job_id):
            return self._json_response(HTTPStatus.BAD_REQUEST, {"error": "Invalid or missing job_id."})

        status_payload = self.ctx.provision_manager.get_job_status(job_id, session.session_id)
        if status_payload is None:
            return self._json_response(HTTPStatus.NOT_FOUND, {"error": "Provisioning job not found."})
        return self._json_response(HTTPStatus.OK, status_payload)

    def _handle_provision_download(
        self,
        job_id: str,
        headers: Mapping[str, str],
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        session, err = self._require_session(headers)
        if err is not None:
            return err
        assert session is not None

        if not job_id or not _JOB_ID_RE.match(job_id):
            return self._json_response(HTTPStatus.BAD_REQUEST, {"error": "Invalid or missing job_id."})

        status_payload = self.ctx.provision_manager.get_job_status(job_id, session.session_id)
        if status_payload is None:
            return self._json_response(
                HTTPStatus.NOT_FOUND,
                {"error": "Provisioning job not found for this session."},
            )
        if status_payload.get("key_downloaded"):
            return self._json_response(
                HTTPStatus.GONE,
                {
                    "error": "Key has already been downloaded and permanently wiped from server memory."
                },
            )

        result = self.ctx.provision_manager.pop_job_key(job_id, session.session_id)
        if result is None:
            if status_payload.get("key_ready"):
                return self._json_response(
                    HTTPStatus.GONE,
                    {"error": "Key expired and was permanently wiped from server memory."},
                )
            return self._json_response(
                HTTPStatus.NOT_FOUND,
                {"error": "Key not ready or provisioning job not found for this session."},
            )

        filename, key_bytes = result
        safe_filename = filename.replace('"', "").replace("\\", "").replace("/", "")
        return (
            int(HTTPStatus.OK),
            [
                ("Content-Type", "application/json"),
                ("Content-Disposition", f'attachment; filename="{safe_filename}"'),
                ("Cache-Control", "no-store"),
            ],
            key_bytes,
        )

    def _serve_static(self, req_path: str) -> tuple[int, list[tuple[str, str]], bytes]:
        """Serve static frontend assets safely from ``static/``."""
        static_root = self.ctx.static_dir.resolve()
        rel_path = "index.html" if req_path in ("", "/") else req_path.lstrip("/")
        if rel_path.startswith("static/"):
            rel_path = rel_path[len("static/") :] or "index.html"
        candidate = (static_root / rel_path).resolve()

        if static_root not in candidate.parents and candidate != static_root:
            return (
                int(HTTPStatus.FORBIDDEN),
                [("Content-Type", "text/plain; charset=utf-8")],
                b"Forbidden",
            )

        if candidate.is_dir():
            candidate = candidate / "index.html"

        if not candidate.is_file():
            return (
                int(HTTPStatus.NOT_FOUND),
                [("Content-Type", "text/plain; charset=utf-8")],
                b"Not Found",
            )

        ext = candidate.suffix.lower()
        content_type = EXTRA_MIME_TYPES.get(ext)
        if content_type is None:
            guessed, _ = mimetypes.guess_type(str(candidate))
            content_type = guessed or "application/octet-stream"

        try:
            data = candidate.read_bytes()
        except OSError:
            return (
                int(HTTPStatus.INTERNAL_SERVER_ERROR),
                [("Content-Type", "text/plain; charset=utf-8")],
                b"Failed to read static asset",
            )

        cache_control = "public, max-age=0, must-revalidate" if ext in (".css", ".js", ".svg", ".png", ".ico") else "no-cache"
        return (
            int(HTTPStatus.OK),
            [
                ("Content-Type", content_type),
                ("Cache-Control", cache_control),
            ],
            data,
        )


class GcpAutoKeyHandler(BaseHTTPRequestHandler):
    """ThreadingHTTPServer handler delegating all requests to ``AppRouter``."""

    server_version = f"GCPAutoKey/{__version__}"
    protocol_version = "HTTP/1.1"

    @property
    def ctx(self) -> AppContext:
        """Return the shared AppContext attached to the HTTPServer."""
        return self.server.app_ctx  # type: ignore[attr-defined]

    def _get_router(self) -> AppRouter:
        """Get or initialize the cached AppRouter on the HTTPServer."""
        router: AppRouter | None = getattr(self.server, "_app_router", None)
        if router is None:
            router = AppRouter(self.ctx)
            self.server._app_router = router  # type: ignore[attr-defined]
        return router

    def log_message(self, format: str, *args: Any) -> None:
        """Log HTTP requests without exposing sensitive query parameters."""
        path_only = self.path.split("?", 1)[0]
        status_arg = args[1] if len(args) > 1 else ""
        logger.info("%s %s %s", self.command, path_only, status_arg)

    def _handle_request(self) -> None:
        """Read request body, invoke AppRouter, and write response."""
        parsed = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        headers = {k: v for k, v in self.headers.items()}

        body = b""
        if self.command == "POST":
            raw_len = self.headers.get("Content-Length")
            if raw_len:
                try:
                    length = int(raw_len)
                except ValueError:
                    length = -1
                if length < 0 or length > MAX_JSON_BODY_BYTES:
                    err_body = json.dumps({"error": "Invalid or oversized Content-Length."}).encode("utf-8")
                    self.send_response(HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(err_body)))
                    self.end_headers()
                    self.wfile.write(err_body)
                    return
                if length > 0:
                    body = self.rfile.read(length)

        remote_addr = self.client_address[0] if self.client_address else "127.0.0.1"
        client_ip = extract_client_ip(headers, remote_addr)
        status, resp_headers, resp_body = self._get_router().handle(
            method=self.command,
            path=parsed.path,
            query=query,
            headers=headers,
            body=body,
            client_ip=client_ip,
            scheme="http",
        )

        self.send_response(status)
        for key, val in resp_headers:
            self.send_header(key, val)
        self.end_headers()
        if resp_body and self.command != "HEAD":
            self.wfile.write(resp_body)

    def do_GET(self) -> None:
        """Handle GET requests."""
        self._handle_request()

    def do_POST(self) -> None:
        """Handle POST requests."""
        self._handle_request()

    def do_HEAD(self) -> None:
        """Handle HEAD requests."""
        self._handle_request()


def create_app_context(base_dir: Path, port: int = DEFAULT_PORT) -> AppContext:
    """Construct shared application context using DATA_DIR if configured."""
    data_dir_raw = os.environ.get("DATA_DIR", "").strip()
    data_dir = Path(data_dir_raw) if data_dir_raw else base_dir
    data_dir.mkdir(parents=True, exist_ok=True)

    config_path = data_dir / "config.json"
    # If running locally with config.json in repo root and DATA_DIR set, fall back smoothly if needed.
    if not config_path.exists() and (base_dir / "config.json").exists():
        config_path = base_dir / "config.json"

    state_store = StateStore(data_dir / "state.db")
    config_store = ConfigStore(config_path, default_port=port)
    oauth_manager = OAuthManager(config_store, state_store=state_store)
    provision_manager = ProvisionManager(
        oauth_manager,
        config_store,
        state_store=state_store,
    )
    return AppContext(
        static_dir=base_dir / "static",
        config_store=config_store,
        oauth_manager=oauth_manager,
        provision_manager=provision_manager,
        rate_limiter=RateLimiter(),
        state_store=state_store,
    )


def create_server(
    host: str,
    port: int,
    base_dir: Path,
) -> ProductionThreadingHTTPServer:
    """Construct and configure the ProductionThreadingHTTPServer instance."""
    app_ctx = create_app_context(base_dir=base_dir, port=port)
    server = ProductionThreadingHTTPServer((host, port), GcpAutoKeyHandler)
    server.app_ctx = app_ctx  # type: ignore[attr-defined]
    server._app_router = AppRouter(app_ctx)  # type: ignore[attr-defined]
    return server
