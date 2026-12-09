"""Thread-safe JSON configuration store with environment variable overrides.

Never logs or exposes client_secret in public config responses.
"""

from __future__ import annotations

import json
import os
import re
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .rate_limiter import is_trust_proxy_enabled

DEFAULT_PORT = 8765
DEFAULT_SA_PREFIX = "gcp-auto-key"
_HOST_HEADER_RE = re.compile(r"^[a-z0-9.-]+(?::\d{1,5})?$", re.IGNORECASE)


def _is_valid_host_header(raw_host: str) -> bool:
    """Validate a Host / X-Forwarded-Host value against header injection."""
    host = raw_host.strip()
    if not host or len(host) > 253 or ".." in host:
        return False
    if not _HOST_HEADER_RE.match(host):
        return False
    allowed_raw = os.environ.get("ALLOWED_HOSTS", "").strip() or os.environ.get("DOMAIN", "").strip()
    if allowed_raw:
        allowed_hosts = {
            h.strip().lower()
            for h in allowed_raw.split(",")
            if h.strip() and h.strip().lower() != "localhost"
        }
        if allowed_hosts:
            hostname_only = host.split(":", 1)[0].lower()
            if hostname_only not in allowed_hosts and hostname_only not in ("localhost", "127.0.0.1"):
                return False
    return True


def _sanitize_sa_prefix(raw_prefix: str) -> str:
    """Normalize a service account prefix to lowercase alphanumeric + hyphens."""
    cleaned = "".join(ch for ch in raw_prefix.strip().lower() if ch.isalnum() or ch == "-").strip("-")
    return cleaned


def get_public_base_url() -> str:
    """Return normalized PUBLIC_BASE_URL from the environment, if set."""
    return os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")


def is_https_request(headers: Mapping[str, str] | None = None, scheme: str = "http") -> bool:
    """Return True if the request or configured PUBLIC_BASE_URL uses HTTPS."""
    if scheme.strip().lower() == "https":
        return True
    public_base = get_public_base_url()
    if public_base.lower().startswith("https://"):
        return True
    if headers and is_trust_proxy_enabled():
        lowered = {k.lower(): v for k, v in headers.items()}
        proto = lowered.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
        if proto == "https":
            return True
    return False


class ConfigStore:
    """Persists and retrieves application configuration in a local JSON file."""

    def __init__(self, config_path: Path, default_port: int = DEFAULT_PORT) -> None:
        """Initialize the config store at ``config_path``."""
        self._path = config_path
        self._default_redirect_uri = f"http://localhost:{default_port}/auth/callback"
        self._lock = threading.RLock()
        self._has_explicit_redirect_uri = False
        self._data: dict[str, str] = {
            "client_id": "",
            "client_secret": "",
            "redirect_uri": "",
            "default_sa_prefix": DEFAULT_SA_PREFIX,
            "firebase_api_key": "",
            "firebase_auth_domain": "",
            "firebase_project_id": "",
            "firebase_app_id": "",
        }
        self._load()

    def _load(self) -> None:
        """Load configuration from disk if the file exists."""
        with self._lock:
            if not self._path.exists():
                return
            try:
                raw = json.loads(self._path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                return
            if not isinstance(raw, dict):
                return
            self._data["client_id"] = str(raw.get("client_id", "") or "").strip()
            self._data["client_secret"] = str(raw.get("client_secret", "") or "").strip()
            redirect_uri = str(raw.get("redirect_uri", "") or "").strip()
            if redirect_uri:
                self._data["redirect_uri"] = redirect_uri
                self._has_explicit_redirect_uri = True
            sa_prefix = _sanitize_sa_prefix(str(raw.get("default_sa_prefix", "") or ""))
            self._data["default_sa_prefix"] = sa_prefix or DEFAULT_SA_PREFIX
            for fb_key in (
                "firebase_api_key",
                "firebase_auth_domain",
                "firebase_project_id",
                "firebase_app_id",
            ):
                self._data[fb_key] = str(raw.get(fb_key, "") or "").strip()

    def _save(self) -> None:
        """Atomically persist configuration to disk with restrictive permissions."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self._path.with_suffix(".tmp")
        to_persist = {
            "client_id": self._data["client_id"],
            "client_secret": self._data["client_secret"],
            "redirect_uri": self._data["redirect_uri"] or self._default_redirect_uri,
            "default_sa_prefix": self._data["default_sa_prefix"] or DEFAULT_SA_PREFIX,
            "firebase_api_key": self._data["firebase_api_key"],
            "firebase_auth_domain": self._data["firebase_auth_domain"],
            "firebase_project_id": self._data["firebase_project_id"],
            "firebase_app_id": self._data["firebase_app_id"],
        }
        payload = json.dumps(to_persist, indent=2) + "\n"
        tmp_path.write_text(payload, encoding="utf-8")
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        os.replace(tmp_path, self._path)

    def resolve_redirect_uri(
        self,
        headers: Mapping[str, str] | None = None,
        scheme: str = "http",
    ) -> str:
        """Resolve OAuth redirect URI using env overrides, proxy headers, or saved config."""
        with self._lock:
            if self._has_explicit_redirect_uri and self._data["redirect_uri"]:
                return self._data["redirect_uri"]

        public_base = get_public_base_url()
        if public_base:
            return f"{public_base}/auth/callback"

        if headers and is_trust_proxy_enabled():
            lowered = {k.lower(): v for k, v in headers.items()}
            host = lowered.get("x-forwarded-host", "").split(",", 1)[0].strip() or lowered.get("host", "").strip()
            if host and _is_valid_host_header(host):
                proto = lowered.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
                resolved_scheme = proto if proto in ("http", "https") else (scheme or "http")
                return f"{resolved_scheme}://{host}/auth/callback"

        return self._default_redirect_uri

    def _effective_client_id(self) -> str:
        return os.environ.get("GOOGLE_CLIENT_ID", "").strip() or self._data["client_id"]

    def _effective_client_secret(self) -> str:
        return os.environ.get("GOOGLE_CLIENT_SECRET", "").strip() or self._data["client_secret"]

    def get_firebase_config(self) -> dict[str, str]:
        """Return Firebase Web client configuration from env vars or saved config."""
        with self._lock:
            return {
                "apiKey": os.environ.get("FIREBASE_API_KEY", "").strip() or self._data["firebase_api_key"],
                "authDomain": os.environ.get("FIREBASE_AUTH_DOMAIN", "").strip() or self._data["firebase_auth_domain"],
                "projectId": os.environ.get("FIREBASE_PROJECT_ID", "").strip() or self._data["firebase_project_id"],
                "appId": os.environ.get("FIREBASE_APP_ID", "").strip() or self._data["firebase_app_id"],
            }

    def get_public_config(
        self,
        headers: Mapping[str, str] | None = None,
        scheme: str = "http",
    ) -> dict[str, Any]:
        """Return non-secret configuration suitable for API responses."""
        with self._lock:
            client_id = self._effective_client_id()
            has_secret = bool(self._effective_client_secret())
            oauth_ready = bool(client_id and has_secret)
            fb = self.get_firebase_config()
            firebase_ready = bool(fb["apiKey"] and fb["authDomain"] and fb["projectId"])
            if firebase_ready:
                auth_mode = "firebase"
            elif oauth_ready:
                auth_mode = "oauth"
            else:
                auth_mode = "unconfigured"
            return {
                "configured": oauth_ready or firebase_ready,
                "auth_mode": auth_mode,
                "client_id": client_id,
                "redirect_uri": self.resolve_redirect_uri(headers=headers, scheme=scheme),
                "has_client_secret": has_secret,
                "default_sa_prefix": self.get_default_sa_prefix(),
                "firebase": fb,
            }

    def get_oauth_credentials(
        self,
        headers: Mapping[str, str] | None = None,
        scheme: str = "http",
    ) -> tuple[str, str, str]:
        """Return ``(client_id, client_secret, redirect_uri)`` for OAuth flows."""
        with self._lock:
            return (
                self._effective_client_id(),
                self._effective_client_secret(),
                self.resolve_redirect_uri(headers=headers, scheme=scheme),
            )

    def get_default_sa_prefix(self) -> str:
        """Return the configured default service account ID prefix."""
        env_prefix = _sanitize_sa_prefix(os.environ.get("DEFAULT_SA_PREFIX", ""))
        if env_prefix:
            return env_prefix
        with self._lock:
            return self._data["default_sa_prefix"] or DEFAULT_SA_PREFIX

    def update(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Validate, update, and persist configuration fields."""
        with self._lock:
            if "client_id" in payload:
                self._data["client_id"] = str(payload.get("client_id") or "").strip()

            # Only overwrite client_secret if a non-empty value was explicitly provided.
            if "client_secret" in payload:
                secret = str(payload.get("client_secret") or "").strip()
                if secret:
                    self._data["client_secret"] = secret

            if "redirect_uri" in payload:
                redirect_uri = str(payload.get("redirect_uri") or "").strip()
                if redirect_uri:
                    self._data["redirect_uri"] = redirect_uri
                    self._has_explicit_redirect_uri = True
                else:
                    self._data["redirect_uri"] = ""
                    self._has_explicit_redirect_uri = False

            if "default_sa_prefix" in payload:
                cleaned = _sanitize_sa_prefix(str(payload.get("default_sa_prefix") or ""))
                self._data["default_sa_prefix"] = cleaned or DEFAULT_SA_PREFIX

            for fb_key in (
                "firebase_api_key",
                "firebase_auth_domain",
                "firebase_project_id",
                "firebase_app_id",
            ):
                if fb_key in payload:
                    self._data[fb_key] = str(payload.get(fb_key) or "").strip()

            self._save()
            return self.get_public_config()
