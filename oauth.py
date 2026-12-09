"""Google OAuth2 Authorization Code + PKCE flow backed by SQLite WAL state store."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator, Mapping, MutableMapping
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from typing import Any

from .config_store import ConfigStore
from .state_store import OAUTH_STATE_TTL_SECONDS, SESSION_TTL_SECONDS, StateStore

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://openidconnect.googleapis.com/v1/userinfo"
GOOGLE_TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"
GOOGLE_REVOKE_URL = "https://oauth2.googleapis.com/revoke"
CLOUD_PLATFORM_SCOPE = "https://www.googleapis.com/auth/cloud-platform"

OAUTH_SCOPE = "openid email profile https://www.googleapis.com/auth/cloud-platform"
OAUTH_PROMPT = "consent select_account"

SESSION_COOKIE_NAME = "gcp_auto_key_sid"
STATE_TTL_SECONDS = OAUTH_STATE_TTL_SECONDS
HTTP_TIMEOUT_SECONDS = 20


class OAuthError(Exception):
    """Raised when OAuth authorization or token exchange fails."""


@dataclass
class PendingAuthState:
    """Tracks an in-flight OAuth2 PKCE authorization request."""

    code_verifier: str
    redirect_uri: str
    created_at: float = field(default_factory=time.time)


@dataclass
class SessionData:
    """Represents an authenticated user or demo session."""

    session_id: str
    demo_mode: bool
    user: dict[str, str]
    access_token: str = ""
    refresh_token: str = ""
    expires_at: float = 0.0
    created_at: float = field(default_factory=time.time)


class _PersistentStateMap(MutableMapping[str, PendingAuthState]):
    """Dict-like proxy over SQLite ``oauth_states`` table."""

    def __init__(self, store: StateStore) -> None:
        self._store = store

    def __getitem__(self, key: str) -> PendingAuthState:
        row = self._store.get_oauth_state(key)
        if row is None:
            raise KeyError(key)
        return PendingAuthState(
            code_verifier=str(row["code_verifier"]),
            redirect_uri=str(row["redirect_uri"]),
            created_at=float(row["created_at"]),
        )

    def __setitem__(self, key: str, value: PendingAuthState) -> None:
        self._store.put_oauth_state(
            state=key,
            code_verifier=value.code_verifier,
            redirect_uri=value.redirect_uri,
            created_at=value.created_at,
        )

    def __delitem__(self, key: str) -> None:
        if self._store.get_oauth_state(key) is None:
            raise KeyError(key)
        self._store.delete_oauth_state(key)

    def __iter__(self) -> Iterator[str]:
        return iter(())

    def __len__(self) -> int:
        return 0


class _PersistentSessionMap(MutableMapping[str, SessionData]):
    """Dict-like proxy over SQLite ``sessions`` table."""

    def __init__(self, store: StateStore) -> None:
        self._store = store

    def __getitem__(self, key: str) -> SessionData:
        row = self._store.get_session(key)
        if row is None:
            raise KeyError(key)
        return SessionData(
            session_id=str(row["session_id"]),
            demo_mode=bool(row["demo_mode"]),
            user=dict(row["user"]),
            access_token=str(row["access_token"]),
            refresh_token=str(row["refresh_token"]),
            expires_at=float(row["expires_at"]),
            created_at=float(row["created_at"]),
        )

    def __setitem__(self, key: str, value: SessionData) -> None:
        self._store.put_session(
            session_id=key,
            demo_mode=value.demo_mode,
            user=value.user,
            access_token=value.access_token,
            refresh_token=value.refresh_token,
            expires_at=value.expires_at,
            created_at=value.created_at,
        )

    def __delitem__(self, key: str) -> None:
        if self._store.get_session(key) is None:
            raise KeyError(key)
        self._store.delete_session(key)

    def __iter__(self) -> Iterator[str]:
        return iter(())

    def __len__(self) -> int:
        return 0


def _generate_code_verifier() -> str:
    """Generate a high-entropy PKCE code verifier."""
    return secrets.token_urlsafe(64)


def _compute_code_challenge(verifier: str) -> str:
    """Compute the S256 PKCE code challenge for ``verifier``."""
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _post_form(url: str, params: dict[str, str]) -> dict[str, Any]:
    """Send an application/x-www-form-urlencoded POST request and parse JSON."""
    encoded = urllib.parse.urlencode(params).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=encoded,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            body = resp.read().decode("utf-8")
            return json.loads(body) if body else {}
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        detail = f"HTTP {exc.code}"
        try:
            err_json = json.loads(err_body)
            desc = err_json.get("error_description") or err_json.get("error")
            if desc:
                detail = str(desc)
        except json.JSONDecodeError:
            pass
        raise OAuthError(f"OAuth token endpoint error: {detail}") from exc
    except urllib.error.URLError as exc:
        raise OAuthError(f"Network error contacting Google OAuth: {exc.reason}") from exc


def _fetch_userinfo(access_token: str) -> dict[str, str]:
    """Retrieve the signed-in Google account's profile info."""
    req = urllib.request.Request(
        GOOGLE_USERINFO_URL,
        headers={
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.HTTPError, urllib.error.URLError, json.JSONDecodeError) as exc:
        raise OAuthError(f"Failed to fetch Google user profile: {exc}") from exc

    return {
        "email": str(payload.get("email") or ""),
        "name": str(payload.get("name") or payload.get("email") or "Google User"),
        "picture": str(payload.get("picture") or ""),
    }


def _verify_google_access_token(access_token: str) -> tuple[dict[str, str], int]:
    """Verify an OAuth access token with Google tokeninfo & userinfo endpoints."""
    token = access_token.strip()
    if not token:
        raise OAuthError("Missing Google access token.")

    query = urllib.parse.urlencode({"access_token": token})
    req = urllib.request.Request(
        f"{GOOGLE_TOKENINFO_URL}?{query}",
        headers={"Accept": "application/json"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT_SECONDS) as resp:
            info = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.HTTPError, urllib.error.URLError, json.JSONDecodeError) as exc:
        raise OAuthError(f"Failed to verify Google access token: {exc}") from exc

    scopes = str(info.get("scope") or "").split()
    if CLOUD_PLATFORM_SCOPE not in scopes:
        raise OAuthError(
            "Google Cloud authorization was not granted. Please allow Cloud Platform access when signing in."
        )

    try:
        expires_in = int(info.get("expires_in") or 3600)
    except (TypeError, ValueError):
        expires_in = 3600

    user = _fetch_userinfo(token)
    if not user.get("email") and info.get("email"):
        user["email"] = str(info["email"])
    return user, max(60, min(expires_in, 3600))


def parse_session_id(cookie_header: str | None) -> str | None:
    """Extract the session ID from an HTTP Cookie header."""
    if not cookie_header:
        return None
    cookie: SimpleCookie = SimpleCookie()
    try:
        cookie.load(cookie_header)
    except Exception:
        return None
    morsel = cookie.get(SESSION_COOKIE_NAME)
    if morsel is None or not morsel.value:
        return None
    return morsel.value.strip()


def make_session_cookie_header(session_id: str, secure: bool = False) -> str:
    """Build a Set-Cookie header value for an active session."""
    secure_attr = "; Secure" if secure else ""
    return (
        f"{SESSION_COOKIE_NAME}={session_id}; "
        f"Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL_SECONDS}{secure_attr}"
    )


def make_clear_cookie_header(secure: bool = False) -> str:
    """Build a Set-Cookie header value that clears the session cookie."""
    secure_attr = "; Secure" if secure else ""
    return f"{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure_attr}"


class OAuthManager:
    """Coordinates Google OAuth2 PKCE flows and persistent HTTP-only sessions."""

    def __init__(
        self,
        config_store: ConfigStore,
        state_store: StateStore | None = None,
    ) -> None:
        """Initialize the manager backed by ``config_store`` and ``state_store``."""
        self._config = config_store
        self._state_store = state_store or StateStore(config_store._path.parent / "state.db")
        self._states = _PersistentStateMap(self._state_store)
        self._sessions = _PersistentSessionMap(self._state_store)

    def build_authorization_url(
        self,
        headers: Mapping[str, str] | None = None,
        scheme: str = "http",
    ) -> str:
        """Create a Google OAuth2 + PKCE authorization URL and store pending state."""
        client_id, client_secret, redirect_uri = self._config.get_oauth_credentials(
            headers=headers,
            scheme=scheme,
        )
        if not client_id:
            raise OAuthError(
                "Google OAuth Client ID is not configured. Open OAuth Setup first."
            )
        if not client_secret:
            raise OAuthError(
                "Google OAuth Client Secret is not configured. Open OAuth Setup first."
            )

        state = secrets.token_urlsafe(32)
        code_verifier = _generate_code_verifier()
        code_challenge = _compute_code_challenge(code_verifier)

        self._state_store.put_oauth_state(
            state=state,
            code_verifier=code_verifier,
            redirect_uri=redirect_uri,
        )

        query = urllib.parse.urlencode(
            {
                "client_id": client_id,
                "redirect_uri": redirect_uri,
                "response_type": "code",
                "scope": OAUTH_SCOPE,
                "access_type": "offline",
                "prompt": OAUTH_PROMPT,
                "state": state,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
                "include_granted_scopes": "true",
            }
        )
        return f"{GOOGLE_AUTH_URL}?{query}"

    def exchange_code_for_session(self, code: str, state: str) -> SessionData:
        """Validate ``state``, exchange ``code`` for tokens, and create a session."""
        if not code or not state:
            raise OAuthError("Missing authorization code or state parameter.")

        pending = self._state_store.pop_oauth_state(state)
        if pending is None:
            raise OAuthError("Invalid or expired OAuth state parameter. Please retry login.")

        client_id, client_secret, _ = self._config.get_oauth_credentials()
        if not client_id or not client_secret:
            raise OAuthError("OAuth client credentials are missing from configuration.")

        token_params: dict[str, str] = {
            "code": code,
            "client_id": client_id,
            "client_secret": client_secret,
            "redirect_uri": str(pending["redirect_uri"]),
            "grant_type": "authorization_code",
            "code_verifier": str(pending["code_verifier"]),
        }
        token_resp = _post_form(GOOGLE_TOKEN_URL, token_params)

        access_token = str(token_resp.get("access_token") or "")
        if not access_token:
            raise OAuthError("Google OAuth response did not contain an access_token.")

        refresh_token = str(token_resp.get("refresh_token") or "")
        expires_in = int(token_resp.get("expires_in") or 3600)
        user = _fetch_userinfo(access_token)

        session_id = secrets.token_urlsafe(32)
        session = SessionData(
            session_id=session_id,
            demo_mode=False,
            user=user,
            access_token=access_token,
            refresh_token=refresh_token,
            expires_at=time.time() + max(expires_in, 60),
        )
        self._sessions[session_id] = session
        return session

    def create_firebase_session(self, access_token: str) -> SessionData:
        """Verify a Firebase Google Sign-In OAuth access token and create a session."""
        user, expires_in = _verify_google_access_token(access_token)
        session_id = secrets.token_urlsafe(32)
        session = SessionData(
            session_id=session_id,
            demo_mode=False,
            user=user,
            access_token=access_token.strip(),
            refresh_token="",
            expires_at=time.time() + expires_in,
        )
        self._sessions[session_id] = session
        return session

    def create_demo_session(self) -> SessionData:
        """Create a simulated demo session for offline/preview walkthroughs."""
        session_id = secrets.token_urlsafe(32)
        session = SessionData(
            session_id=session_id,
            demo_mode=True,
            user={
                "email": "demo.architect@example.com",
                "name": "Demo Cloud Architect",
                "picture": "",
            },
            access_token="",
            refresh_token="",
            expires_at=time.time() + SESSION_TTL_SECONDS,
        )
        self._sessions[session_id] = session
        return session

    def get_session(self, session_id: str | None) -> SessionData | None:
        """Return the active session for ``session_id``, or ``None``."""
        if not session_id:
            return None
        try:
            return self._sessions[session_id]
        except KeyError:
            return None

    def get_auth_status(self, session_id: str | None) -> dict[str, Any]:
        """Return the public auth status payload for ``session_id``."""
        session = self.get_session(session_id)
        if session is None:
            return {
                "authenticated": False,
                "demo_mode": False,
                "user": None,
            }
        return {
            "authenticated": True,
            "demo_mode": session.demo_mode,
            "user": dict(session.user),
        }

    def get_valid_access_token(self, session_id: str) -> str:
        """Return a valid OAuth access token, refreshing it if nearly expired."""
        session = self.get_session(session_id)
        if session is None:
            raise OAuthError("Session expired or not found.")
        if session.demo_mode:
            return ""
        if session.access_token and time.time() < session.expires_at - 60:
            return session.access_token
        if not session.refresh_token:
            raise OAuthError("Access token expired and no refresh token is available.")

        client_id, client_secret, _ = self._config.get_oauth_credentials()
        if not client_id or not client_secret:
            raise OAuthError("OAuth client credentials are not configured.")

        token_resp = _post_form(
            GOOGLE_TOKEN_URL,
            {
                "client_id": client_id,
                "client_secret": client_secret,
                "refresh_token": session.refresh_token,
                "grant_type": "refresh_token",
            },
        )
        new_access_token = str(token_resp.get("access_token") or "")
        if not new_access_token:
            raise OAuthError("Token refresh succeeded without returning access_token.")

        expires_in = int(token_resp.get("expires_in") or 3600)
        latest = self.get_session(session_id)
        if latest is None:
            raise OAuthError("Session expired during token refresh.")
        latest.access_token = new_access_token
        latest.expires_at = time.time() + max(expires_in, 60)
        self._sessions[session_id] = latest
        return new_access_token

    def delete_session(self, session_id: str | None) -> None:
        """Remove ``session_id`` from the session store and best-effort revoke token."""
        if not session_id:
            return
        session = self.get_session(session_id)
        self._state_store.delete_session(session_id)
        if session and not session.demo_mode and session.access_token:
            try:
                encoded = urllib.parse.urlencode({"token": session.access_token}).encode("utf-8")
                req = urllib.request.Request(
                    GOOGLE_REVOKE_URL,
                    data=encoded,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    method="POST",
                )
                urllib.request.urlopen(req, timeout=5).close()
            except Exception:
                # Best-effort revocation; local session is already cleared.
                pass
