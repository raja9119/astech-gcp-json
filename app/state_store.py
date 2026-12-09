"""SQLite WAL-backed shared state store for OAuth states, sessions, and job metadata.

Private keys are NEVER stored in SQLite (Zero Server Key Retention policy).
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

OAUTH_STATE_TTL_SECONDS = 600          # 10 minutes
SESSION_TTL_SECONDS = 86400            # 24 hours
PROVISION_JOB_TTL_SECONDS = 1800       # 30 minutes
PRUNE_INTERVAL_SECONDS = 30.0


class StateStore:
    """Thread-safe and process-safe SQLite WAL state persistence (no private keys)."""

    def __init__(self, db_path: Path) -> None:
        """Initialize SQLite WAL database at ``db_path``."""
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._last_prune_at = 0.0
        self._init_schema()

    @contextmanager
    def _connect(self, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        """Open a WAL-configured SQLite connection and close it cleanly on exit."""
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=10.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            if immediate:
                conn.execute("BEGIN IMMEDIATE;")
            yield conn
            if immediate and conn.in_transaction:
                conn.execute("COMMIT;")
        except Exception:
            if immediate and conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        """Enable WAL mode, drop any legacy key table, and ensure metadata tables exist."""
        with self._lock, self._connect(immediate=False) as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.executescript(
                """
                DROP TABLE IF EXISTS ephemeral_keys;

                CREATE TABLE IF NOT EXISTS oauth_states (
                    state TEXT PRIMARY KEY,
                    code_verifier TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_oauth_states_exp ON oauth_states(expires_at);

                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    demo_mode INTEGER NOT NULL,
                    user_json TEXT NOT NULL,
                    access_token TEXT NOT NULL,
                    refresh_token TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    created_at REAL NOT NULL,
                    session_expires_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(session_expires_at);

                CREATE TABLE IF NOT EXISTS provision_jobs (
                    job_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    demo_mode INTEGER NOT NULL,
                    request_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    steps_json TEXT NOT NULL,
                    key_ready INTEGER NOT NULL,
                    key_downloaded INTEGER NOT NULL DEFAULT 0,
                    key_filename TEXT,
                    service_account_email TEXT,
                    resolved_roles_json TEXT NOT NULL,
                    error TEXT,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_provision_jobs_exp ON provision_jobs(expires_at);

                CREATE TABLE IF NOT EXISTS user_visits (
                    email TEXT PRIMARY KEY,
                    name TEXT NOT NULL DEFAULT '',
                    picture TEXT NOT NULL DEFAULT '',
                    auth_type TEXT NOT NULL DEFAULT '',
                    last_ip TEXT NOT NULL DEFAULT '',
                    user_agent TEXT NOT NULL DEFAULT '',
                    first_seen_at REAL NOT NULL,
                    last_seen_at REAL NOT NULL,
                    visit_count INTEGER NOT NULL DEFAULT 1,
                    last_project_id TEXT,
                    last_sa_email TEXT,
                    last_provision_status TEXT,
                    last_provisioned_at REAL
                );

                CREATE TABLE IF NOT EXISTS invite_codes (
                    code TEXT PRIMARY KEY,
                    max_uses INTEGER NOT NULL DEFAULT 1,
                    used_count INTEGER NOT NULL DEFAULT 0,
                    note TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_invite_codes_exp ON invite_codes(expires_at);

                CREATE TABLE IF NOT EXISTS unlock_tokens (
                    token TEXT PRIMARY KEY,
                    label TEXT NOT NULL DEFAULT '',
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_unlock_tokens_exp ON unlock_tokens(expires_at);
                """
            )
            cols = {
                str(row["name"])
                for row in conn.execute("PRAGMA table_info(provision_jobs)").fetchall()
            }
            if "key_downloaded" not in cols:
                conn.execute(
                    "ALTER TABLE provision_jobs ADD COLUMN key_downloaded INTEGER NOT NULL DEFAULT 0;"
                )

    def maybe_prune(self, force: bool = False) -> None:
        """Prune expired rows periodically across all state tables."""
        now = time.time()
        with self._lock:
            if not force and (now - self._last_prune_at) < PRUNE_INTERVAL_SECONDS:
                return
            self._last_prune_at = now
            with self._connect(immediate=True) as conn:
                conn.execute("DELETE FROM oauth_states WHERE expires_at <= ?", (now,))
                conn.execute("DELETE FROM sessions WHERE session_expires_at <= ?", (now,))
                conn.execute("DELETE FROM provision_jobs WHERE expires_at <= ?", (now,))
                conn.execute("DELETE FROM invite_codes WHERE expires_at <= ?", (now,))
                conn.execute("DELETE FROM unlock_tokens WHERE expires_at <= ?", (now,))

    # ------------------------------------------------------------------
    # OAuth states
    # ------------------------------------------------------------------

    def put_oauth_state(
        self,
        state: str,
        code_verifier: str,
        redirect_uri: str,
        created_at: float | None = None,
        ttl_seconds: float = OAUTH_STATE_TTL_SECONDS,
    ) -> None:
        """Persist a pending OAuth PKCE state."""
        self.maybe_prune()
        ts = created_at if created_at is not None else time.time()
        exp = ts + ttl_seconds
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO oauth_states (state, code_verifier, redirect_uri, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (state, code_verifier, redirect_uri, ts, exp),
            )

    def get_oauth_state(self, state: str) -> dict[str, Any] | None:
        """Read a pending OAuth state without consuming it (returns None if expired)."""
        now = time.time()
        with self._connect(immediate=False) as conn:
            row = conn.execute(
                "SELECT state, code_verifier, redirect_uri, created_at, expires_at FROM oauth_states WHERE state = ?",
                (state,),
            ).fetchone()
        if row is None:
            return None
        if float(row["expires_at"]) <= now:
            self.delete_oauth_state(state)
            return None
        return dict(row)

    def pop_oauth_state(self, state: str) -> dict[str, Any] | None:
        """Atomically fetch and delete a pending OAuth state (single-use)."""
        now = time.time()
        with self._lock, self._connect(immediate=True) as conn:
            row = conn.execute(
                "SELECT state, code_verifier, redirect_uri, created_at, expires_at FROM oauth_states WHERE state = ?",
                (state,),
            ).fetchone()
            if row is not None:
                conn.execute("DELETE FROM oauth_states WHERE state = ?", (state,))
        if row is None or float(row["expires_at"]) <= now:
            return None
        return dict(row)

    def delete_oauth_state(self, state: str) -> None:
        """Delete an OAuth state if present."""
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute("DELETE FROM oauth_states WHERE state = ?", (state,))

    # ------------------------------------------------------------------
    # Sessions
    # ------------------------------------------------------------------

    def put_session(
        self,
        session_id: str,
        demo_mode: bool,
        user: dict[str, str],
        access_token: str,
        refresh_token: str,
        expires_at: float,
        created_at: float | None = None,
        ttl_seconds: float = SESSION_TTL_SECONDS,
    ) -> None:
        """Insert or update an authenticated session."""
        self.maybe_prune()
        ts = created_at if created_at is not None else time.time()
        session_exp = ts + ttl_seconds
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO sessions
                (session_id, demo_mode, user_json, access_token, refresh_token, expires_at, created_at, session_expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    1 if demo_mode else 0,
                    json.dumps(user),
                    access_token,
                    refresh_token,
                    expires_at,
                    ts,
                    session_exp,
                ),
            )

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        """Retrieve an active session, or None if missing/expired."""
        now = time.time()
        with self._connect(immediate=False) as conn:
            row = conn.execute(
                """
                SELECT session_id, demo_mode, user_json, access_token, refresh_token, expires_at, created_at, session_expires_at
                FROM sessions WHERE session_id = ?
                """,
                (session_id,),
            ).fetchone()
        if row is None:
            return None
        if float(row["session_expires_at"]) <= now:
            self.delete_session(session_id)
            return None
        return {
            "session_id": str(row["session_id"]),
            "demo_mode": bool(row["demo_mode"]),
            "user": json.loads(str(row["user_json"])),
            "access_token": str(row["access_token"]),
            "refresh_token": str(row["refresh_token"]),
            "expires_at": float(row["expires_at"]),
            "created_at": float(row["created_at"]),
        }

    # ------------------------------------------------------------------
    # User visits & non-sensitive audit (zero keys/tokens stored)
    # ------------------------------------------------------------------

    def record_login(
        self,
        email: str,
        name: str,
        picture: str,
        auth_type: str,
        last_ip: str,
        user_agent: str,
    ) -> None:
        """Upsert visitor profile and increment visit_count in SQLite WAL."""
        clean_email = email.strip()
        if not clean_email:
            return
        now = time.time()
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO user_visits (
                    email, name, picture, auth_type, last_ip, user_agent,
                    first_seen_at, last_seen_at, visit_count
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
                ON CONFLICT(email) DO UPDATE SET
                    name = excluded.name,
                    picture = excluded.picture,
                    auth_type = excluded.auth_type,
                    last_ip = excluded.last_ip,
                    user_agent = excluded.user_agent,
                    last_seen_at = excluded.last_seen_at,
                    visit_count = user_visits.visit_count + 1
                """,
                (clean_email, name, picture, auth_type, last_ip, user_agent[:512], now, now),
            )

    def record_provision_audit(
        self,
        email: str,
        project_id: str,
        sa_email: str | None,
        status: str,
    ) -> None:
        """Record non-sensitive provisioning outcome for a visitor (never keys)."""
        clean_email = email.strip()
        if not clean_email:
            return
        now = time.time()
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO user_visits (
                    email, first_seen_at, last_seen_at, visit_count,
                    last_project_id, last_sa_email, last_provision_status, last_provisioned_at
                )
                VALUES (?, ?, ?, 1, ?, ?, ?, ?)
                ON CONFLICT(email) DO UPDATE SET
                    last_project_id = excluded.last_project_id,
                    last_sa_email = excluded.last_sa_email,
                    last_provision_status = excluded.last_provision_status,
                    last_provisioned_at = excluded.last_provisioned_at
                """,
                (clean_email, now, now, project_id, sa_email, status, now),
            )

    def get_user_visit(self, email: str) -> dict[str, Any] | None:
        """Return stored visitor audit record for ``email``, or None."""
        with self._connect(immediate=False) as conn:
            row = conn.execute(
                """
                SELECT email, name, picture, auth_type, last_ip, user_agent,
                       first_seen_at, last_seen_at, visit_count,
                       last_project_id, last_sa_email, last_provision_status, last_provisioned_at
                FROM user_visits WHERE email = ?
                """,
                (email.strip(),),
            ).fetchone()
        return dict(row) if row is not None else None

    # ------------------------------------------------------------------
    # Invite codes & unlock tokens (anti-abuse protection)
    # ------------------------------------------------------------------

    def create_invite_code(
        self,
        code: str,
        max_uses: int = 1,
        ttl_seconds: float = 604800.0,
        note: str = "",
    ) -> dict[str, Any]:
        """Persist a single-use or multi-use invite code."""
        self.maybe_prune()
        clean = code.strip()
        now = time.time()
        exp = now + max(60.0, ttl_seconds)
        uses = max(1, int(max_uses))
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO invite_codes (code, max_uses, used_count, note, created_at, expires_at)
                VALUES (?, ?, 0, ?, ?, ?)
                """,
                (clean, uses, note.strip()[:200], now, exp),
            )
        return {
            "code": clean,
            "max_uses": uses,
            "used_count": 0,
            "note": note.strip()[:200],
            "expires_at": exp,
        }

    def consume_invite_code(self, code: str) -> bool:
        """Atomically consume 1 use of ``code`` if valid, unexpired, and remaining."""
        clean = code.strip()
        if not clean:
            return False
        now = time.time()
        with self._lock, self._connect(immediate=True) as conn:
            row = conn.execute(
                "SELECT code, max_uses, used_count, expires_at FROM invite_codes WHERE code = ?",
                (clean,),
            ).fetchone()
            if row is None:
                return False
            if float(row["expires_at"]) <= now:
                conn.execute("DELETE FROM invite_codes WHERE code = ?", (clean,))
                return False
            if int(row["used_count"]) >= int(row["max_uses"]):
                return False
            conn.execute(
                "UPDATE invite_codes SET used_count = used_count + 1 WHERE code = ?",
                (clean,),
            )
            return True

    def list_invite_codes(self) -> list[dict[str, Any]]:
        """List active invite codes without exposing any session secrets."""
        self.maybe_prune(force=True)
        with self._connect(immediate=False) as conn:
            rows = conn.execute(
                """
                SELECT code, max_uses, used_count, note, created_at, expires_at
                FROM invite_codes ORDER BY created_at DESC LIMIT 200
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def revoke_invite_code(self, code: str) -> bool:
        """Delete an invite code, returning True if a row was removed."""
        with self._lock, self._connect(immediate=True) as conn:
            cur = conn.execute("DELETE FROM invite_codes WHERE code = ?", (code.strip(),))
            return cur.rowcount > 0

    def put_unlock_token(
        self,
        token: str,
        label: str = "",
        ttl_seconds: float = SESSION_TTL_SECONDS,
    ) -> None:
        """Store an issued invite-unlock cookie token."""
        self.maybe_prune()
        now = time.time()
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO unlock_tokens (token, label, created_at, expires_at)
                VALUES (?, ?, ?, ?)
                """,
                (token, label[:100], now, now + max(60.0, ttl_seconds)),
            )

    def has_valid_unlock_token(self, token: str | None) -> bool:
        """Return True if ``token`` exists in SQLite and is not expired."""
        if not token:
            return False
        now = time.time()
        with self._connect(immediate=False) as conn:
            row = conn.execute(
                "SELECT expires_at FROM unlock_tokens WHERE token = ?",
                (token.strip(),),
            ).fetchone()
        if row is None:
            return False
        if float(row["expires_at"]) <= now:
            with self._lock, self._connect(immediate=True) as conn:
                conn.execute("DELETE FROM unlock_tokens WHERE token = ?", (token.strip(),))
            return False
        return True

    def delete_session(self, session_id: str) -> None:
        """Delete a session by ID."""
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))

    # ------------------------------------------------------------------
    # Provisioning jobs (metadata only, never private keys)
    # ------------------------------------------------------------------

    def put_job(
        self,
        job_dict: dict[str, Any],
        ttl_seconds: float = PROVISION_JOB_TTL_SECONDS,
    ) -> None:
        """Insert or update a provisioning job metadata record."""
        self.maybe_prune()
        created_at = float(job_dict.get("created_at") or time.time())
        expires_at = created_at + ttl_seconds
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO provision_jobs (
                    job_id, session_id, demo_mode, request_json, status, steps_json,
                    key_ready, key_downloaded, key_filename, service_account_email,
                    resolved_roles_json, error, created_at, expires_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(job_dict["job_id"]),
                    str(job_dict["session_id"]),
                    1 if job_dict.get("demo_mode") else 0,
                    json.dumps(job_dict["request"]),
                    str(job_dict["status"]),
                    json.dumps(job_dict["steps"]),
                    1 if job_dict.get("key_ready") else 0,
                    1 if job_dict.get("key_downloaded") else 0,
                    job_dict.get("key_filename"),
                    job_dict.get("service_account_email"),
                    json.dumps(job_dict.get("resolved_roles") or []),
                    job_dict.get("error"),
                    created_at,
                    expires_at,
                ),
            )

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        """Retrieve a provisioning job metadata record, or None if missing/expired."""
        now = time.time()
        with self._connect(immediate=False) as conn:
            row = conn.execute(
                """
                SELECT job_id, session_id, demo_mode, request_json, status, steps_json,
                       key_ready, key_downloaded, key_filename, service_account_email,
                       resolved_roles_json, error, created_at, expires_at
                FROM provision_jobs WHERE job_id = ?
                """,
                (job_id,),
            ).fetchone()
        if row is None:
            return None
        if float(row["expires_at"]) <= now:
            with self._lock, self._connect(immediate=True) as conn:
                conn.execute("DELETE FROM provision_jobs WHERE job_id = ?", (job_id,))
            return None
        return {
            "job_id": str(row["job_id"]),
            "session_id": str(row["session_id"]),
            "demo_mode": bool(row["demo_mode"]),
            "request": json.loads(str(row["request_json"])),
            "status": str(row["status"]),
            "steps": json.loads(str(row["steps_json"])),
            "key_ready": bool(row["key_ready"]),
            "key_downloaded": bool(row["key_downloaded"]),
            "key_filename": row["key_filename"],
            "service_account_email": row["service_account_email"],
            "resolved_roles": json.loads(str(row["resolved_roles_json"])),
            "error": row["error"],
            "created_at": float(row["created_at"]),
        }

    # ------------------------------------------------------------------
    # User visits & non-sensitive audit (zero keys/tokens stored)
    # ------------------------------------------------------------------

    def record_login(
        self,
        email: str,
        name: str,
        picture: str,
        auth_type: str,
        last_ip: str,
        user_agent: str,
    ) -> None:
        """Upsert visitor profile and increment visit_count in SQLite WAL."""
        clean_email = email.strip()
        if not clean_email:
            return
        now = time.time()
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO user_visits (
                    email, name, picture, auth_type, last_ip, user_agent,
                    first_seen_at, last_seen_at, visit_count
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
                ON CONFLICT(email) DO UPDATE SET
                    name = excluded.name,
                    picture = excluded.picture,
                    auth_type = excluded.auth_type,
                    last_ip = excluded.last_ip,
                    user_agent = excluded.user_agent,
                    last_seen_at = excluded.last_seen_at,
                    visit_count = user_visits.visit_count + 1
                """,
                (clean_email, name, picture, auth_type, last_ip, user_agent[:512], now, now),
            )

    def record_provision_audit(
        self,
        email: str,
        project_id: str,
        sa_email: str | None,
        status: str,
    ) -> None:
        """Record non-sensitive provisioning outcome for a visitor (never keys)."""
        clean_email = email.strip()
        if not clean_email:
            return
        now = time.time()
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO user_visits (
                    email, first_seen_at, last_seen_at, visit_count,
                    last_project_id, last_sa_email, last_provision_status, last_provisioned_at
                )
                VALUES (?, ?, ?, 1, ?, ?, ?, ?)
                ON CONFLICT(email) DO UPDATE SET
                    last_project_id = excluded.last_project_id,
                    last_sa_email = excluded.last_sa_email,
                    last_provision_status = excluded.last_provision_status,
                    last_provisioned_at = excluded.last_provisioned_at
                """,
                (clean_email, now, now, project_id, sa_email, status, now),
            )

    def get_user_visit(self, email: str) -> dict[str, Any] | None:
        """Return stored visitor audit record for ``email``, or None."""
        with self._connect(immediate=False) as conn:
            row = conn.execute(
                """
                SELECT email, name, picture, auth_type, last_ip, user_agent,
                       first_seen_at, last_seen_at, visit_count,
                       last_project_id, last_sa_email, last_provision_status, last_provisioned_at
                FROM user_visits WHERE email = ?
                """,
                (email.strip(),),
            ).fetchone()
        return dict(row) if row is not None else None

    # ------------------------------------------------------------------
    # Invite codes & unlock tokens (anti-abuse protection)
    # ------------------------------------------------------------------

    def create_invite_code(
        self,
        code: str,
        max_uses: int = 1,
        ttl_seconds: float = 604800.0,
        note: str = "",
    ) -> dict[str, Any]:
        """Persist a single-use or multi-use invite code."""
        self.maybe_prune()
        clean = code.strip()
        now = time.time()
        exp = now + max(60.0, ttl_seconds)
        uses = max(1, int(max_uses))
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO invite_codes (code, max_uses, used_count, note, created_at, expires_at)
                VALUES (?, ?, 0, ?, ?, ?)
                """,
                (clean, uses, note.strip()[:200], now, exp),
            )
        return {
            "code": clean,
            "max_uses": uses,
            "used_count": 0,
            "note": note.strip()[:200],
            "expires_at": exp,
        }

    def consume_invite_code(self, code: str) -> bool:
        """Atomically consume 1 use of ``code`` if valid, unexpired, and remaining."""
        clean = code.strip()
        if not clean:
            return False
        now = time.time()
        with self._lock, self._connect(immediate=True) as conn:
            row = conn.execute(
                "SELECT code, max_uses, used_count, expires_at FROM invite_codes WHERE code = ?",
                (clean,),
            ).fetchone()
            if row is None:
                return False
            if float(row["expires_at"]) <= now:
                conn.execute("DELETE FROM invite_codes WHERE code = ?", (clean,))
                return False
            if int(row["used_count"]) >= int(row["max_uses"]):
                return False
            conn.execute(
                "UPDATE invite_codes SET used_count = used_count + 1 WHERE code = ?",
                (clean,),
            )
            return True

    def list_invite_codes(self) -> list[dict[str, Any]]:
        """List active invite codes without exposing any session secrets."""
        self.maybe_prune(force=True)
        with self._connect(immediate=False) as conn:
            rows = conn.execute(
                """
                SELECT code, max_uses, used_count, note, created_at, expires_at
                FROM invite_codes ORDER BY created_at DESC LIMIT 200
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def revoke_invite_code(self, code: str) -> bool:
        """Delete an invite code, returning True if a row was removed."""
        with self._lock, self._connect(immediate=True) as conn:
            cur = conn.execute("DELETE FROM invite_codes WHERE code = ?", (code.strip(),))
            return cur.rowcount > 0

    def put_unlock_token(
        self,
        token: str,
        label: str = "",
        ttl_seconds: float = SESSION_TTL_SECONDS,
    ) -> None:
        """Store an issued invite-unlock cookie token."""
        self.maybe_prune()
        now = time.time()
        with self._lock, self._connect(immediate=True) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO unlock_tokens (token, label, created_at, expires_at)
                VALUES (?, ?, ?, ?)
                """,
                (token, label[:100], now, now + max(60.0, ttl_seconds)),
            )

    def has_valid_unlock_token(self, token: str | None) -> bool:
        """Return True if ``token`` exists in SQLite and is not expired."""
        if not token:
            return False
        now = time.time()
        with self._connect(immediate=False) as conn:
            row = conn.execute(
                "SELECT expires_at FROM unlock_tokens WHERE token = ?",
                (token.strip(),),
            ).fetchone()
        if row is None:
            return False
        if float(row["expires_at"]) <= now:
            with self._lock, self._connect(immediate=True) as conn:
                conn.execute("DELETE FROM unlock_tokens WHERE token = ?", (token.strip(),))
            return False
        return True
