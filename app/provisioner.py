"""Asynchronous 5-step GCP service account and key provisioning engine.

Implements Zero Server Key Retention: generated private keys are held solely in
volatile RAM (``bytearray``) with short TTL and are zero-wiped immediately upon
first download (burn-after-download).
"""

from __future__ import annotations

import base64
import concurrent.futures
import copy
import json
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from .config_store import ConfigStore
from .gcp_client import GcpApiError, GcpClient, normalize_constraint_short_name
from .oauth import OAuthError, OAuthManager
from .state_store import PROVISION_JOB_TTL_SECONDS, StateStore

REQUIRED_APIS: list[str] = [
    "iam.googleapis.com",
    "orgpolicy.googleapis.com",
    "serviceusage.googleapis.com",
    "aiplatform.googleapis.com",
    "generativelanguage.googleapis.com",
    "cloudresourcemanager.googleapis.com",
]

TARGET_ORG_CONSTRAINTS: list[str] = [
    "constraints/iam.disableServiceAccountKeyCreation",
    "constraints/iam.managed.disableServiceAccountKeyCreation",
    "constraints/iam.disableServiceAccountApiKeyCreation",
    "constraints/iam.managed.disableServiceAccountApiKeyCreation",
]

ORG_POLICY_FILTERS: tuple[str, ...] = ("apikey", "disableserviceaccountkeycreation")

ROLE_SERVICE_USAGE_CONSUMER = "roles/serviceusage.serviceUsageConsumer"
ROLE_SERVICE_ACCOUNT_USER = "roles/iam.serviceAccountUser"
ROLE_AGENT_PLATFORM_FALLBACK = "roles/aiplatform.admin"
AGENT_PLATFORM_ROLE_TITLE = "Agent Platform Administrator"

DEFAULT_MAX_CONCURRENT_JOBS = 250
DEFAULT_MAX_QUEUED_JOBS = 2000
KEY_TTL_SECONDS = 120
AGENT_ROLE_CACHE_TTL_SECONDS = 1800.0


def _env_positive_int(name: str, default: int) -> int:
    """Parse a positive integer environment variable with fallback."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
        return val if val > 0 else default
    except ValueError:
        return default


AUTO_CREATE_PROJECT_SENTINEL = "auto-create-new"
_SUSPENDED_PROJECT_MARKERS: tuple[str, ...] = (
    "suspend",
    "shut down",
    "shutdown",
    "delete_requested",
    "pending deletion",
    "marked for deletion",
    "has been deleted",
    "being deleted",
    "scheduled to be deleted",
    "not active",
    "lifecycle state",
    "terms of service",
    "tos violation",
    "policy violation",
    "cannot be used",
    "project does not exist",
    "project not found",
    "billing account is closed",
    "billing account for the owning project is disabled",
    "has billing disabled",
    "billing must be enabled",
    "delinquent",
    "caller does not have permission",
    "permission 'serviceusage",
)


def _is_quota_project_permission_error(message: str) -> bool:
    """Return True if X-Goog-User-Project failed due to missing serviceusage.services.use."""
    low = (message or "").lower()
    return (
        "serviceusage.services.use" in low
        or "serviceusageconsumer" in low
        or "permission to use project" in low
    )


def _is_project_suspended_error(message: str, project_id: str = "") -> bool:
    """Return True if a GCP API error indicates the target project is suspended or unusable."""
    low = (message or "").lower()
    if "has not been used in project" in low and project_id and project_id.lower() not in low:
        # Failure came from the OAuth host project, not the user's target project.
        return False
    return any(marker in low for marker in _SUSPENDED_PROJECT_MARKERS)


def _generate_fallback_project_id() -> str:
    """Generate a valid random 6-30 char GCP project ID starting with a letter."""
    return f"auto-key-{secrets.token_hex(4)}"


def _zero_wipe_bytearray(buf: bytearray) -> None:
    """Overwrite a volatile bytearray in-place with zeros."""
    for i in range(len(buf)):
        buf[i] = 0


class CapacityExceededError(Exception):
    """Raised when active + queued provisioning jobs reach server capacity."""

    def __init__(self, message: str, retry_after: int = 5) -> None:
        super().__init__(message)
        self.retry_after = retry_after


def get_demo_resources() -> dict[str, list[dict[str, str]]]:
    """Return realistic simulated organizations and projects for demo mode."""
    return {
        "organizations": [
            {
                "organization_id": "104829517382",
                "name": "organizations/104829517382",
                "display_name": "Demo Enterprise Cloud (demo.example.com)",
            }
        ],
        "projects": [
            {
                "project_id": "demo-vertex-agents-prod",
                "project_number": "884120934112",
                "name": "projects/884120934112",
                "display_name": "Demo Vertex Agents Prod",
                "parent": "organizations/104829517382",
                "organization_id": "104829517382",
            },
            {
                "project_id": "demo-ai-sandbox-dev",
                "project_number": "772904182550",
                "name": "projects/772904182550",
                "display_name": "Demo AI Sandbox Dev",
                "parent": "organizations/104829517382",
                "organization_id": "104829517382",
            },
        ],
    }


def sanitize_service_account_id(raw_id: str | None, default_prefix: str) -> str:
    """Normalize a candidate service account ID to satisfy GCP's 6-30 char rule."""
    candidate = (raw_id or "").strip().lower()
    if not candidate:
        suffix = secrets.token_hex(3)
        candidate = f"{default_prefix}-{suffix}"

    candidate = re.sub(r"[^a-z0-9-]+", "-", candidate).strip("-")
    if not candidate or not candidate[0].isalpha():
        candidate = f"sa-{candidate}" if candidate else f"sa-{secrets.token_hex(4)}"

    candidate = candidate[:30].rstrip("-")
    while len(candidate) < 6:
        candidate = f"{candidate}{secrets.token_hex(2)}"[:30]
    if not candidate[-1].isalnum():
        candidate = f"{candidate[:-1]}0"
    return candidate


def _matches_org_policy_filter(constraint_name: str, display_name: str = "") -> bool:
    """Return True if a constraint matches 'apikey' or 'DisableServiceAccountKeyCreation'."""
    haystack = f"{constraint_name} {display_name}".lower()
    return any(term in haystack for term in ORG_POLICY_FILTERS)


@dataclass
class StepState:
    """Represents one step in the 5-step provisioning pipeline."""

    id: str
    label: str
    status: str = "pending"
    detail: str = "Waiting to start"

    def to_dict(self) -> dict[str, str]:
        """Serialize step state for JSON responses."""
        return {
            "id": self.id,
            "label": self.label,
            "status": self.status,
            "detail": self.detail,
        }


@dataclass
class ProvisionRequest:
    """Normalized request parameters for a provisioning job."""

    project_id: str
    organization_id: str = ""
    service_account_id: str = ""
    service_account_display_name: str = ""
    disable_org_policies: bool = True
    grant_roles: bool = True
    create_key: bool = True
    key_count: int = 1

    def to_dict(self) -> dict[str, Any]:
        """Serialize request parameters."""
        return {
            "project_id": self.project_id,
            "organization_id": self.organization_id,
            "service_account_id": self.service_account_id,
            "service_account_display_name": self.service_account_display_name,
            "disable_org_policies": self.disable_org_policies,
            "grant_roles": self.grant_roles,
            "create_key": self.create_key,
            "key_count": self.key_count,
        }


@dataclass
class ProvisionJob:
    """Tracks the execution state and metadata of a provisioning job."""

    job_id: str
    session_id: str
    demo_mode: bool
    request: ProvisionRequest
    status: str = "running"
    steps: list[StepState] = field(default_factory=list)
    key_ready: bool = False
    key_downloaded: bool = False
    key_filename: str | None = None
    service_account_email: str | None = None
    resolved_roles: list[dict[str, str]] = field(default_factory=list)
    error: str | None = None
    created_at: float = field(default_factory=time.time)

    def to_status_dict(self) -> dict[str, Any]:
        """Serialize job status matching the API contract."""
        return {
            "job_id": self.job_id,
            "project_id": self.request.project_id,
            "status": self.status,
            "steps": [step.to_dict() for step in self.steps],
            "key_ready": self.key_ready,
            "key_downloaded": self.key_downloaded,
            "key_filename": self.key_filename,
            "service_account_email": self.service_account_email,
            "resolved_roles": list(self.resolved_roles),
            "error": self.error,
        }

    def to_storage_dict(self) -> dict[str, Any]:
        """Serialize job metadata for SQLite WAL persistence (no private key bytes)."""
        return {
            "job_id": self.job_id,
            "session_id": self.session_id,
            "demo_mode": self.demo_mode,
            "request": self.request.to_dict(),
            "status": self.status,
            "steps": [step.to_dict() for step in self.steps],
            "key_ready": self.key_ready,
            "key_downloaded": self.key_downloaded,
            "key_filename": self.key_filename,
            "service_account_email": self.service_account_email,
            "resolved_roles": list(self.resolved_roles),
            "error": self.error,
            "created_at": self.created_at,
        }


def _build_initial_steps() -> list[StepState]:
    """Create the ordered 5-step checklist for a new provisioning job."""
    return [
        StepState(id="enable_apis", label="Enable Required GCP APIs"),
        StepState(id="org_policies", label="Disable Restrictive Organization Policies"),
        StepState(id="service_account", label="Create or Reuse Service Account"),
        StepState(id="iam_roles", label="Resolve & Grant Required IAM Roles"),
        StepState(id="create_key", label="Generate & Stage JSON Key"),
    ]


class ProvisionManager:
    """Manages bounded async provisioning jobs and volatile RAM burn-on-download keys."""

    def __init__(
        self,
        oauth_manager: OAuthManager,
        config_store: ConfigStore,
        state_store: StateStore | None = None,
        max_concurrent_jobs: int | None = None,
        max_queued_jobs: int | None = None,
    ) -> None:
        """Initialize the provision manager with bounded worker pool and volatile RAM key store."""
        self._oauth = oauth_manager
        self._config = config_store
        self._state_store = state_store or oauth_manager._state_store
        self._max_concurrent_jobs = (
            max_concurrent_jobs
            if max_concurrent_jobs is not None
            else _env_positive_int("MAX_CONCURRENT_JOBS", DEFAULT_MAX_CONCURRENT_JOBS)
        )
        self._max_queued_jobs = (
            max_queued_jobs
            if max_queued_jobs is not None
            else _env_positive_int("MAX_QUEUED_JOBS", DEFAULT_MAX_QUEUED_JOBS)
        )
        self._lock = threading.RLock()
        self._jobs: dict[str, ProvisionJob] = {}
        # Volatile RAM ONLY: (job_id, session_id) -> list of (filename, bytearray, expires_at).
        self._ram_keys: dict[tuple[str, str], list[tuple[str, bytearray, float]]] = {}
        self._active_jobs = 0
        self._queued_jobs = 0
        self._agent_role_cache: tuple[str, str, float] | None = None
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=self._max_concurrent_jobs,
            thread_name_prefix="provision",
        )

    def get_capacity_stats(self) -> dict[str, int]:
        """Return live worker concurrency and queue statistics."""
        with self._lock:
            return {
                "active_jobs": self._active_jobs,
                "queued_jobs": self._queued_jobs,
                "max_concurrent_jobs": self._max_concurrent_jobs,
            }

    def shutdown(self, wait: bool = False) -> None:
        """Zero-wipe any remaining volatile RAM keys and shut down the thread pool."""
        with self._lock:
            for key in list(self._ram_keys.keys()):
                for _, buf, _ in self._ram_keys.pop(key):
                    _zero_wipe_bytearray(buf)
        self._executor.shutdown(wait=wait)

    def purge_session_keys(self, session_id: str | None) -> int:
        """Zero-wipe and remove all volatile RAM keys belonging to ``session_id``."""
        if not session_id:
            return 0
        removed = 0
        with self._lock:
            targets = [k for k in self._ram_keys if k[1] == session_id]
            for k in targets:
                for _, buf, _ in self._ram_keys.pop(k):
                    _zero_wipe_bytearray(buf)
                    removed += 1
        return removed

    def _prune_expired_ram_keys_locked(self) -> None:
        """Zero-wipe and remove any expired volatile RAM keys (caller holds ``_lock``)."""
        now = time.time()
        for k in list(self._ram_keys.keys()):
            entries = self._ram_keys[k]
            kept: list[tuple[str, bytearray, float]] = []
            for filename, buf, exp in entries:
                if exp <= now:
                    _zero_wipe_bytearray(buf)
                else:
                    kept.append((filename, buf, exp))
            if kept:
                self._ram_keys[k] = kept
            else:
                self._ram_keys.pop(k, None)

    def _prune_expired_jobs_locked(self) -> None:
        """Evict finished jobs older than PROVISION_JOB_TTL_SECONDS from RAM (caller holds ``_lock``)."""
        cutoff = time.time() - PROVISION_JOB_TTL_SECONDS
        stale = [
            jid
            for jid, j in self._jobs.items()
            if j.status in ("completed", "failed") and j.created_at <= cutoff
        ]
        for jid in stale:
            self._jobs.pop(jid, None)

    def _store_ram_keys(
        self,
        job_id: str,
        session_id: str,
        items: list[tuple[str, bytes]],
    ) -> None:
        """Store multiple key payloads strictly in volatile RAM with short TTL."""
        with self._lock:
            self._prune_expired_ram_keys_locked()
            exp = time.time() + KEY_TTL_SECONDS
            self._ram_keys[(job_id, session_id)] = [
                (filename, bytearray(key_bytes), exp)
                for filename, key_bytes in items
            ]

    def _store_ram_key(
        self,
        job_id: str,
        session_id: str,
        filename: str,
        key_bytes: bytes,
    ) -> None:
        """Store key bytes strictly in volatile RAM as a mutable bytearray with short TTL."""
        self._store_ram_keys(job_id, session_id, [(filename, key_bytes)])

    def start_job(
        self,
        session_id: str,
        demo_mode: bool,
        req: ProvisionRequest,
    ) -> ProvisionJob:
        """Register and queue a new 5-step provisioning job with load shedding."""
        job_id = secrets.token_urlsafe(16)
        raw_sa = (req.service_account_id or "").strip().lower()
        if "@" in raw_sa:
            sa_id = raw_sa
            sa_label = raw_sa.split("@", 1)[0] or "sa"
        else:
            sa_id = sanitize_service_account_id(
                raw_sa,
                self._config.get_default_sa_prefix(),
            )
            sa_label = sa_id
        normalized_req = ProvisionRequest(
            project_id=req.project_id.strip(),
            organization_id=req.organization_id.strip(),
            service_account_id=sa_id,
            service_account_display_name=(
                req.service_account_display_name.strip() or f"Auto Key ({sa_label})"
            ),
            disable_org_policies=req.disable_org_policies,
            grant_roles=req.grant_roles,
            create_key=req.create_key,
            key_count=max(1, min(5, int(req.key_count or 1))),
        )
        job = ProvisionJob(
            job_id=job_id,
            session_id=session_id,
            demo_mode=demo_mode,
            request=normalized_req,
            steps=_build_initial_steps(),
        )
        with self._lock:
            self._prune_expired_ram_keys_locked()
            self._prune_expired_jobs_locked()
            if (self._active_jobs + self._queued_jobs) >= (
                self._max_concurrent_jobs + self._max_queued_jobs
            ):
                raise CapacityExceededError(
                    "Provisioning queue is at capacity. Please retry in a few seconds.",
                    retry_after=5,
                )
            self._queued_jobs += 1
            self._jobs[job_id] = job
            self._state_store.put_job(job.to_storage_dict())

        try:
            self._executor.submit(self._run_job_safe, job_id)
        except Exception:
            with self._lock:
                self._queued_jobs = max(0, self._queued_jobs - 1)
                self._jobs.pop(job_id, None)
            raise
        return job

    def get_job_status(self, job_id: str, session_id: str) -> dict[str, Any] | None:
        """Return job status only if ``job_id`` belongs to ``session_id``."""
        with self._lock:
            self._prune_expired_ram_keys_locked()
            job = self._jobs.get(job_id)
            if job is not None:
                if job.session_id != session_id:
                    return None
                return job.to_status_dict()

        stored = self._state_store.get_job(job_id)
        if stored is None or stored.get("session_id") != session_id:
            return None
        return {
            "job_id": stored["job_id"],
            "project_id": (stored.get("request") or {}).get("project_id", ""),
            "status": stored["status"],
            "steps": stored["steps"],
            "key_ready": stored["key_ready"],
            "key_downloaded": bool(stored.get("key_downloaded", False)),
            "key_filename": stored["key_filename"],
            "service_account_email": stored["service_account_email"],
            "resolved_roles": stored["resolved_roles"],
            "error": stored["error"],
        }

    def pop_job_keys(self, job_id: str, session_id: str) -> list[tuple[str, bytes]]:
        """Atomically pop, copy, and zero-wipe all volatile RAM keys for ``job_id``."""
        with self._lock:
            self._prune_expired_ram_keys_locked()
            job = self._jobs.get(job_id)
            if job is None or job.session_id != session_id or not job.key_ready:
                return []

            entries = self._ram_keys.pop((job_id, session_id), None)
            if not entries:
                return []

            now = time.time()
            results: list[tuple[str, bytes]] = []
            try:
                for filename, buf, expires_at in entries:
                    if expires_at > now:
                        results.append((filename, bytes(buf)))
            finally:
                for _, buf, _ in entries:
                    _zero_wipe_bytearray(buf)

            if results:
                job.key_downloaded = True
                self._persist_job_locked(job)
            return results

    def pop_job_key(self, job_id: str, session_id: str) -> tuple[str, bytes] | None:
        """Atomically pop, copy, and zero-wipe the volatile RAM key on first download."""
        items = self.pop_job_keys(job_id, session_id)
        return items[0] if items else None

    def get_job_key(self, job_id: str, session_id: str) -> tuple[str, bytes] | None:
        """Alias for ``pop_job_key`` enforcing burn-after-download semantics."""
        return self.pop_job_key(job_id, session_id)

    def _persist_job_locked(self, job: ProvisionJob) -> None:
        """Persist ``job`` metadata to SQLite WAL (caller holds ``_lock``)."""
        self._state_store.put_job(job.to_storage_dict())

    def _update_step(
        self,
        job_id: str,
        step_id: str,
        status: str,
        detail: str,
    ) -> None:
        """Update a single step's status and detail and persist metadata to SQLite."""
        with self._lock:
            job = self._jobs[job_id]
            for step in job.steps:
                if step.id == step_id:
                    step.status = status
                    step.detail = detail
                    break
            self._persist_job_locked(job)

    def _record_user_audit(self, job_id: str) -> None:
        """Best-effort non-sensitive audit update in SQLite WAL (never stores keys)."""
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            session_id = job.session_id
            project_id = job.request.project_id
            sa_email = job.service_account_email
            status = job.status
        session = self._oauth.get_session(session_id)
        if session is None:
            return
        email = session.user.get("email", "")
        if email:
            self._state_store.record_provision_audit(
                email=email,
                project_id=project_id,
                sa_email=sa_email,
                status=status,
            )

    def _run_job_safe(self, job_id: str) -> None:
        """Run the provisioning pipeline and capture unexpected errors cleanly."""
        with self._lock:
            self._queued_jobs = max(0, self._queued_jobs - 1)
            self._active_jobs += 1
            job = self._jobs[job_id]
            demo_mode = job.demo_mode

        try:
            if demo_mode:
                self._run_demo_pipeline(job_id)
            else:
                self._run_real_pipeline(job_id)
        except Exception as exc:
            with self._lock:
                job = self._jobs[job_id]
                for step in job.steps:
                    if step.status == "running":
                        step.status = "error"
                        step.detail = str(exc)
                job.status = "failed"
                job.error = str(exc)
                self._persist_job_locked(job)
        finally:
            self._record_user_audit(job_id)
            with self._lock:
                self._active_jobs = max(0, self._active_jobs - 1)

    def _build_sa_targets(self, req: ProvisionRequest) -> list[tuple[str, str]]:
        """Return ``[(account_id, display_name), ...]`` for 1 or N distinct service accounts."""
        count = max(1, min(5, int(req.key_count or 1)))
        if count == 1:
            return [(req.service_account_id, req.service_account_display_name)]
        default_prefix = self._config.get_default_sa_prefix()
        targets: list[tuple[str, str]] = []
        seen: set[str] = set()
        for idx in range(count):
            while True:
                candidate = sanitize_service_account_id(
                    f"{default_prefix}-{idx + 1}-{secrets.token_hex(3)}",
                    default_prefix,
                )
                if candidate not in seen:
                    seen.add(candidate)
                    break
            targets.append((candidate, f"Auto Key #{idx + 1} ({candidate})"))
        return targets

    def _run_demo_pipeline(self, job_id: str) -> None:
        """Simulate the full 5-step pipeline with realistic outputs and simulated key(s)."""
        with self._lock:
            job = self._jobs[job_id]
            req = job.request
            session_id = job.session_id

        sa_targets = self._build_sa_targets(req)
        sa_emails = [
            sa_id if "@" in sa_id else f"{sa_id}@{req.project_id}.iam.gserviceaccount.com"
            for sa_id, _ in sa_targets
        ]
        sa_email_summary = ", ".join(sa_emails)

        # Step 1: enable_apis
        self._update_step(
            job_id,
            "enable_apis",
            "running",
            f"Checking and enabling {len(REQUIRED_APIS)} APIs on {req.project_id}...",
        )
        time.sleep(0.35)
        self._update_step(
            job_id,
            "enable_apis",
            "done",
            f"Simulated enablement verified for: {', '.join(REQUIRED_APIS)}",
        )

        # Step 2: org_policies
        if req.disable_org_policies:
            self._update_step(
                job_id,
                "org_policies",
                "running",
                "Scanning Org Policy v2 constraints matching 'apikey' and 'DisableServiceAccountKeyCreation'...",
            )
            time.sleep(0.35)
            self._update_step(
                job_id,
                "org_policies",
                "done",
                (
                    f"Simulated override (enforce: false) on projects/{req.project_id} for "
                    + ", ".join(normalize_constraint_short_name(c) for c in TARGET_ORG_CONSTRAINTS)
                ),
            )
        else:
            self._update_step(
                job_id,
                "org_policies",
                "skipped",
                "Skipped org policy override per user configuration.",
            )

        # Step 3: service_account
        self._update_step(
            job_id,
            "service_account",
            "running",
            f"Creating {len(sa_emails)} service account(s)...",
        )
        time.sleep(0.35)
        with self._lock:
            self._jobs[job_id].service_account_email = sa_email_summary
            self._persist_job_locked(self._jobs[job_id])
        self._update_step(
            job_id,
            "service_account",
            "done",
            f"Service account(s) ready: {sa_email_summary}",
        )

        # Step 4: iam_roles
        resolved = [
            {
                "label": "Service Usage Consumer",
                "role": ROLE_SERVICE_USAGE_CONSUMER,
                "source": "mapped",
            },
            {
                "label": "Service Account User",
                "role": ROLE_SERVICE_ACCOUNT_USER,
                "source": "mapped",
            },
            {
                "label": AGENT_PLATFORM_ROLE_TITLE,
                "role": ROLE_AGENT_PLATFORM_FALLBACK,
                "source": "demo-fallback",
            },
        ]
        if req.grant_roles:
            self._update_step(
                job_id,
                "iam_roles",
                "running",
                "Resolving roles and updating project IAM policy bindings...",
            )
            time.sleep(0.35)
            with self._lock:
                self._jobs[job_id].resolved_roles = resolved
                self._persist_job_locked(self._jobs[job_id])
            self._update_step(
                job_id,
                "iam_roles",
                "done",
                f"Granted {', '.join(r['role'] for r in resolved)} to {len(sa_emails)} SA(s)",
            )
        else:
            self._update_step(
                job_id,
                "iam_roles",
                "skipped",
                "Skipped IAM role binding per user configuration.",
            )

        # Step 5: create_key
        if req.create_key:
            self._update_step(
                job_id,
                "create_key",
                "running",
                f"Generating {len(sa_emails)} RSA-2048 JSON credentials key(s)...",
            )
            time.sleep(0.35)
            staged_items: list[tuple[str, bytes]] = []
            for sa_id, _ in sa_targets:
                sa_email = sa_id if "@" in sa_id else f"{sa_id}@{req.project_id}.iam.gserviceaccount.com"
                sa_file_prefix = (sa_id.split("@", 1)[0] if "@" in sa_id else sa_id) or "sa"
                demo_key_payload = {
                    "_demo_note": (
                        "SIMULATED DEMO KEY ONLY - Generated in Demo Mode. "
                        "Not a real Google Cloud credential and cannot authenticate to GCP."
                    ),
                    "type": "service_account",
                    "project_id": req.project_id,
                    "private_key_id": f"demo-{secrets.token_hex(16)}",
                    "private_key": (
                        "-----BEGIN PRIVATE KEY-----\n"
                        "DEMO-MODE-SIMULATED-KEY-NOT-VALID-FOR-REAL-GCP-AUTH\n"
                        "-----END PRIVATE KEY-----\n"
                    ),
                    "client_email": sa_email,
                    "client_id": f"100000{secrets.randbelow(899999999999999) + 100000000000000}",
                    "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                    "token_uri": "https://oauth2.googleapis.com/token",
                    "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
                    "client_x509_cert_url": (
                        "https://www.googleapis.com/robot/v1/metadata/x509/"
                        + sa_email.replace("@", "%40")
                    ),
                    "universe_domain": "googleapis.com",
                }
                key_bytes = (json.dumps(demo_key_payload, indent=2) + "\n").encode("utf-8")
                filename = f"{sa_file_prefix}-{req.project_id}-demo-key.json"
                staged_items.append((filename, key_bytes))

            self._store_ram_keys(job_id, session_id, staged_items)
            filenames_str = ", ".join(name for name, _ in staged_items)
            with self._lock:
                job_ref = self._jobs[job_id]
                job_ref.key_filename = filenames_str
                job_ref.key_ready = True
                job_ref.status = "completed"
                self._persist_job_locked(job_ref)
            self._update_step(
                job_id,
                "create_key",
                "done",
                f"Simulated {len(staged_items)} JSON key(s) ready in volatile RAM ({filenames_str}; burns on delivery).",
            )
        else:
            with self._lock:
                job_ref = self._jobs[job_id]
                job_ref.status = "completed"
                self._persist_job_locked(job_ref)
            self._update_step(
                job_id,
                "create_key",
                "skipped",
                "Skipped key creation per user configuration.",
            )

    def _create_fallback_project(
        self,
        job_id: str,
        client: GcpClient,
        req: ProvisionRequest,
        reason: str,
    ) -> ProvisionRequest:
        """Create a fresh GCP project and update ``job`` when the target project is suspended/missing."""
        org_id = req.organization_id
        if not org_id and req.project_id and req.project_id != AUTO_CREATE_PROJECT_SENTINEL:
            org_id = client.get_project_org_id(req.project_id)

        client.set_quota_project("")
        self._update_step(
            job_id,
            "enable_apis",
            "running",
            f"Creating new GCP project ({reason})...",
        )

        new_project_id = ""
        last_exc: GcpApiError | None = None
        for attempt in range(3):
            candidate_id = _generate_fallback_project_id()
            display_name = f"Auto-Key {candidate_id[-6:]}"
            try:
                client.create_project(candidate_id, display_name, organization_id=org_id)
                new_project_id = candidate_id
                break
            except GcpApiError as exc:
                last_exc = exc
                if org_id and exc.is_permission_denied():
                    # Retry once without parent organization if org project creation is restricted.
                    try:
                        client.create_project(candidate_id, display_name, organization_id="")
                        new_project_id = candidate_id
                        org_id = ""
                        break
                    except GcpApiError as exc2:
                        last_exc = exc2
                        continue
                if exc.is_already_exists():
                    continue
                break

        if not new_project_id:
            err_msg = last_exc.message if last_exc is not None else "Unknown project creation error"
            raise RuntimeError(f"Failed to auto-create replacement GCP project: {err_msg}")

        client.try_link_open_billing_account(new_project_id)
        time.sleep(2.0)

        sa_id = req.service_account_id
        if "@" in sa_id:
            sa_prefix = sa_id.split("@", 1)[0]
            sa_id = sanitize_service_account_id(sa_prefix, self._config.get_default_sa_prefix())

        new_req = ProvisionRequest(
            project_id=new_project_id,
            organization_id=org_id,
            service_account_id=sa_id,
            service_account_display_name=req.service_account_display_name,
            disable_org_policies=req.disable_org_policies,
            grant_roles=req.grant_roles,
            create_key=req.create_key,
            key_count=req.key_count,
        )

        with self._lock:
            job = self._jobs[job_id]
            job.request = new_req
            job.steps = _build_initial_steps()
            job.service_account_email = None
            job.resolved_roles = []
            job.error = None
            self._persist_job_locked(job)

        self._update_step(
            job_id,
            "enable_apis",
            "running",
            f"Created new project {new_project_id} ({reason}); enabling APIs...",
        )
        return new_req

    def _run_real_pipeline(self, job_id: str) -> None:
        """Execute the 5-step pipeline against live Google Cloud APIs with suspended-project fallback."""
        with self._lock:
            job = self._jobs[job_id]
            req = job.request
            session_id = job.session_id

        try:
            access_token = self._oauth.get_valid_access_token(session_id)
        except OAuthError as exc:
            raise RuntimeError(f"Authentication error: {exc}") from exc

        client = GcpClient(access_token)
        session = self._oauth.get_session(session_id)
        user_email = session.user.get("email", "") if session else ""

        created_note = ""
        if req.project_id == AUTO_CREATE_PROJECT_SENTINEL:
            req = self._create_fallback_project(
                job_id,
                client,
                req,
                reason="no active project selected",
            )
            created_note = f"Auto-created project {req.project_id}. "
            self._execute_real_steps(job_id, session_id, client, req, user_email=user_email, prefix_note=created_note)
            return

        try:
            self._execute_real_steps(job_id, session_id, client, req, user_email=user_email)
        except RuntimeError as exc:
            if not _is_project_suspended_error(str(exc), project_id=req.project_id):
                raise
            old_project_id = req.project_id
            req = self._create_fallback_project(
                job_id,
                client,
                req,
                reason=f"previous project '{old_project_id}' suspended/unavailable",
            )
            created_note = f"Auto-created new project {req.project_id} (fallback from {old_project_id}). "
            self._execute_real_steps(job_id, session_id, client, req, user_email=user_email, prefix_note=created_note)

    def _execute_real_steps(
        self,
        job_id: str,
        session_id: str,
        client: GcpClient,
        req: ProvisionRequest,
        user_email: str = "",
        prefix_note: str = "",
    ) -> None:
        """Run Steps 1 through 5 on ``req.project_id``."""
        client.set_quota_project("")

        # --------------------------------------------------------------
        # Step 1: Enable Required APIs
        # --------------------------------------------------------------
        self._update_step(
            job_id,
            "enable_apis",
            "running",
            f"{prefix_note}Ensuring {len(REQUIRED_APIS)} Google Cloud APIs are enabled on {req.project_id}...",
        )
        try:
            newly_enabled = client.ensure_services_enabled(req.project_id, REQUIRED_APIS)
        except GcpApiError as exc:
            raise RuntimeError(f"Failed to enable required APIs: {exc.message}") from exc

        if newly_enabled:
            api_detail = f"{prefix_note}Enabled APIs: {', '.join(newly_enabled)} (all {len(REQUIRED_APIS)} required APIs active)."
        else:
            api_detail = f"{prefix_note}All {len(REQUIRED_APIS)} required APIs were already enabled."
        self._update_step(job_id, "enable_apis", "done", api_detail)

        # Keep quota_project empty by default so newly created / org projects never fail with
        # X-Goog-User-Project serviceUsageConsumer IAM propagation errors.
        if os.environ.get("USE_TARGET_QUOTA_PROJECT", "").strip() == "1":
            client.set_quota_project(req.project_id)
        else:
            client.set_quota_project("")
        if newly_enabled:
            time.sleep(2.0)

        # --------------------------------------------------------------
        # Step 2: Organization Policies (non-fatal warning if lacking policyAdmin)
        # --------------------------------------------------------------
        if req.disable_org_policies:
            self._update_step(
                job_id,
                "org_policies",
                "running",
                "Listing Org Policy v2 constraints matching 'apikey' and 'DisableServiceAccountKeyCreation'...",
            )
            self._step_org_policies(job_id, client, req, user_email=user_email)
        else:
            self._update_step(
                job_id,
                "org_policies",
                "skipped",
                "Skipped org policy override per user configuration.",
            )

        # --------------------------------------------------------------
        # Step 3: Create or Reuse Service Account(s)
        # --------------------------------------------------------------
        sa_targets = self._build_sa_targets(req)
        self._update_step(
            job_id,
            "service_account",
            "running",
            f"Creating or reusing {len(sa_targets)} service account(s) on {req.project_id}...",
        )
        sa_emails: list[str] = []
        any_created = False
        for sa_id, sa_display in sa_targets:
            target_sa_display = (
                sa_id
                if "@" in sa_id
                else f"{sa_id}@{req.project_id}.iam.gserviceaccount.com"
            )
            sa_obj: dict[str, Any] = {}
            created_new = False
            sa_waits = (3.0, 4.0, 5.0, 6.0)
            for sa_attempt in range(len(sa_waits) + 1):
                try:
                    sa_obj, created_new = client.get_or_create_service_account(
                        req.project_id,
                        sa_id,
                        sa_display,
                    )
                    break
                except GcpApiError as exc:
                    if self._handle_quota_project_error(client, req.project_id, user_email, exc):
                        continue
                    msg_low = exc.message.lower()
                    if (
                        (
                            "has not been used in project" in msg_low
                            or "is disabled" in msg_low
                            or _is_quota_project_permission_error(exc.message)
                            or exc.is_not_found()
                        )
                        and sa_attempt < len(sa_waits)
                    ):
                        if _is_quota_project_permission_error(exc.message):
                            self._grant_caller_service_usage_consumer(client, req.project_id, user_email)
                        time.sleep(sa_waits[sa_attempt])
                        continue
                    raise RuntimeError(f"Service account step failed: {exc.message}") from exc
            sa_emails.append(str(sa_obj.get("email") or target_sa_display))
            any_created = any_created or created_new

        sa_email_summary = ", ".join(sa_emails)
        with self._lock:
            self._jobs[job_id].service_account_email = sa_email_summary
            self._persist_job_locked(self._jobs[job_id])

        self._update_step(
            job_id,
            "service_account",
            "done",
            f"Ready {len(sa_emails)} service account(s): {sa_email_summary}",
        )

        if any_created:
            time.sleep(1.0)

        # --------------------------------------------------------------
        # Step 4: Resolve & Grant Required IAM Roles
        # --------------------------------------------------------------
        if req.grant_roles:
            self._update_step(
                job_id,
                "iam_roles",
                "running",
                f"Resolving roles and granting IAM bindings for {len(sa_emails)} SA(s)...",
            )
            resolved = self._step_iam_roles(client, req.project_id, sa_emails)
            with self._lock:
                self._jobs[job_id].resolved_roles = resolved
                self._persist_job_locked(self._jobs[job_id])
            self._update_step(
                job_id,
                "iam_roles",
                "done",
                f"Granted {', '.join(r['role'] for r in resolved)} to {len(sa_emails)} SA(s)",
            )
        else:
            self._update_step(
                job_id,
                "iam_roles",
                "skipped",
                "Skipped IAM role binding per user configuration.",
            )

        # --------------------------------------------------------------
        # Step 5: Create Service Account Key(s)
        # --------------------------------------------------------------
        if req.create_key:
            self._update_step(
                job_id,
                "create_key",
                "running",
                f"Generating {len(sa_emails)} RSA-2048 JSON credentials key(s)...",
            )
            staged_items: list[tuple[str, bytes]] = []
            for sa_email in sa_emails:
                key_bytes = self._create_key_with_retry(client, req.project_id, sa_email)
                sa_file_prefix = (sa_email.split("@", 1)[0] if "@" in sa_email else sa_email) or "sa"
                filename = f"{sa_file_prefix}-{req.project_id}-key.json"
                staged_items.append((filename, key_bytes))

            self._store_ram_keys(job_id, session_id, staged_items)
            filenames_str = ", ".join(name for name, _ in staged_items)
            with self._lock:
                job_ref = self._jobs[job_id]
                job_ref.key_filename = filenames_str
                job_ref.key_ready = True
                job_ref.status = "completed"
                self._persist_job_locked(job_ref)
            self._update_step(
                job_id,
                "create_key",
                "done",
                f"{len(staged_items)} JSON key(s) staged in volatile RAM ({filenames_str}; burns on delivery).",
            )
        else:
            with self._lock:
                job_ref = self._jobs[job_id]
                job_ref.status = "completed"
                self._persist_job_locked(job_ref)
            self._update_step(
                job_id,
                "create_key",
                "skipped",
                "Skipped key creation per user configuration.",
            )

    def _grant_caller_service_usage_consumer(
        self,
        client: GcpClient,
        project_id: str,
        user_email: str,
    ) -> bool:
        """Best-effort grant ``roles/serviceusage.serviceUsageConsumer`` to ``user_email`` on ``project_id``."""
        if not project_id or not user_email:
            return False
        member = f"user:{user_email.strip()}"
        role_name = ROLE_SERVICE_USAGE_CONSUMER
        prev_quota = client._quota_project
        client.set_quota_project("")
        try:
            policy = client.get_project_iam_policy(project_id)
            updated_policy = copy.deepcopy(policy)
            bindings = updated_policy.setdefault("bindings", [])
            if not isinstance(bindings, list):
                bindings = []
                updated_policy["bindings"] = bindings

            matched = None
            for b in bindings:
                if isinstance(b, dict) and b.get("role") == role_name and not b.get("condition"):
                    matched = b
                    break
            if matched is not None:
                members = matched.setdefault("members", [])
                if member in members:
                    return False
                members.append(member)
            else:
                bindings.append({"role": role_name, "members": [member]})

            client.set_project_iam_policy(project_id, updated_policy)
            return True
        except GcpApiError:
            return False
        finally:
            client.set_quota_project(prev_quota)

    def _handle_quota_project_error(
        self,
        client: GcpClient,
        project_id: str,
        user_email: str,
        exc: GcpApiError,
    ) -> bool:
        """If ``exc`` is an X-Goog-User-Project permission error, clear quota_project and retry."""
        if not _is_quota_project_permission_error(exc.message):
            return False
        if not client._quota_project:
            return False
        self._grant_caller_service_usage_consumer(client, project_id, user_email)
        # Fall back to the OAuth host project quota so freshly created projects aren't blocked
        # by X-Goog-User-Project IAM propagation delays.
        client.set_quota_project("")
        return True

    def _grant_org_policy_admin_on_org(
        self,
        client: GcpClient,
        organization_id: str,
        user_email: str,
    ) -> bool:
        """Best-effort grant ``roles/orgpolicy.policyAdmin`` to ``user_email`` on the organization."""
        if not organization_id or not user_email:
            return False
        member = f"user:{user_email.strip()}"
        role_name = "roles/orgpolicy.policyAdmin"
        try:
            policy = client.get_org_iam_policy(organization_id)
            updated_policy = copy.deepcopy(policy)
            bindings = updated_policy.setdefault("bindings", [])
            if not isinstance(bindings, list):
                bindings = []
                updated_policy["bindings"] = bindings

            matched = None
            for b in bindings:
                if isinstance(b, dict) and b.get("role") == role_name and not b.get("condition"):
                    matched = b
                    break
            if matched is not None:
                members = matched.setdefault("members", [])
                if member in members:
                    return False
                members.append(member)
            else:
                bindings.append({"role": role_name, "members": [member]})

            client.set_org_iam_policy(organization_id, updated_policy)
            return True
        except GcpApiError:
            return False

    def _step_org_policies(
        self,
        job_id: str,
        client: GcpClient,
        req: ProvisionRequest,
        user_email: str = "",
    ) -> None:
        """Discover matching org policy constraints and set enforce: false on the project."""
        org_id = req.organization_id or client.get_project_org_id(req.project_id)
        project_parent = f"projects/{req.project_id}"
        parents_to_list = [project_parent]
        if org_id:
            parents_to_list.append(f"organizations/{org_id}")

        target_short_names: dict[str, bool] = {
            normalize_constraint_short_name(c): True for c in TARGET_ORG_CONSTRAINTS
        }
        list_permission_warnings: list[str] = []

        def _fetch_constraints(parent: str) -> tuple[str, list[dict[str, Any]] | None, GcpApiError | None]:
            try:
                return parent, client.list_constraints(parent), None
            except GcpApiError as exc:
                if self._handle_quota_project_error(client, req.project_id, user_email, exc):
                    try:
                        return parent, client.list_constraints(parent), None
                    except GcpApiError as retry_exc:
                        return parent, None, retry_exc
                return parent, None, exc

        if len(parents_to_list) > 1:
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(parents_to_list)) as pool:
                list_results = list(pool.map(_fetch_constraints, parents_to_list))
        else:
            list_results = [_fetch_constraints(parents_to_list[0])]

        for parent, constraints, exc in list_results:
            if exc is not None:
                if exc.is_permission_denied() or not exc.is_not_found():
                    list_permission_warnings.append(f"{parent}: {exc.message}")
                continue
            for item in constraints or []:
                c_name = str(item.get("name") or "")
                c_display = str(item.get("displayName") or "")
                if not _matches_org_policy_filter(c_name, c_display):
                    continue
                short_name = normalize_constraint_short_name(c_name)
                is_boolean = item.get("booleanConstraint") is not None or (
                    item.get("listConstraint") is None
                )
                if is_boolean:
                    target_short_names[short_name] = True

        updated: list[str] = []
        permission_denied_errors: list[str] = []
        other_notes: list[str] = []
        state_lock = threading.Lock()
        tried_self_grant = False
        iam_propagated_wait = False

        def _disable_single_constraint(short_name: str, allow_self_grant: bool) -> None:
            nonlocal tried_self_grant, iam_propagated_wait
            try:
                client.set_policy_enforce_false(project_parent, short_name)
                with state_lock:
                    updated.append(short_name)
                return
            except GcpApiError as exc:
                if self._handle_quota_project_error(client, req.project_id, user_email, exc):
                    try:
                        client.set_policy_enforce_false(project_parent, short_name)
                        with state_lock:
                            updated.append(short_name)
                        return
                    except GcpApiError as retry_exc:
                        exc = retry_exc
                msg_low = exc.message.lower()
                if "has not been used in project" in msg_low or "is disabled" in msg_low:
                    time.sleep(2.0)
                    try:
                        client.set_policy_enforce_false(project_parent, short_name)
                        with state_lock:
                            updated.append(short_name)
                        return
                    except GcpApiError as retry_exc:
                        exc = retry_exc

                if allow_self_grant and exc.is_permission_denied() and not tried_self_grant and org_id and user_email:
                    tried_self_grant = True
                    self._update_step(
                        job_id,
                        "org_policies",
                        "running",
                        f"Granting roles/orgpolicy.policyAdmin to {user_email} on organizations/{org_id}...",
                    )
                    granted = self._grant_org_policy_admin_on_org(client, org_id, user_email)
                    if granted:
                        iam_propagated_wait = True
                        for wait_sec in (3.0, 4.0, 5.0):
                            time.sleep(wait_sec)
                            try:
                                client.set_policy_enforce_false(project_parent, short_name)
                                with state_lock:
                                    updated.append(short_name)
                                return
                            except GcpApiError as prop_exc:
                                exc = prop_exc
                                if not prop_exc.is_permission_denied():
                                    break

                if exc.is_permission_denied() and iam_propagated_wait:
                    for wait_sec in (2.5, 3.5):
                        time.sleep(wait_sec)
                        try:
                            client.set_policy_enforce_false(project_parent, short_name)
                            with state_lock:
                                updated.append(short_name)
                            return
                        except GcpApiError as prop_exc:
                            exc = prop_exc
                            if not prop_exc.is_permission_denied():
                                break

                if exc.is_permission_denied():
                    if org_id:
                        try:
                            client.set_policy_enforce_false(f"organizations/{org_id}", short_name)
                            with state_lock:
                                updated.append(f"{short_name} (org)")
                            return
                        except GcpApiError:
                            pass
                    with state_lock:
                        permission_denied_errors.append(f"{short_name}: {exc.message}")
                elif exc.is_not_found():
                    with state_lock:
                        other_notes.append(f"{short_name} (not available on project)")
                else:
                    with state_lock:
                        other_notes.append(f"{short_name} ({exc.message})")

        ordered_constraints = list(target_short_names.keys())
        if ordered_constraints:
            # Handle the first constraint synchronously so any orgpolicy.policyAdmin self-grant
            # + IAM propagation happens once cleanly before fanning out the rest in parallel.
            _disable_single_constraint(ordered_constraints[0], allow_self_grant=True)
            remaining = ordered_constraints[1:]
            if remaining:
                if len(remaining) == 1:
                    _disable_single_constraint(remaining[0], allow_self_grant=False)
                else:
                    with concurrent.futures.ThreadPoolExecutor(max_workers=min(4, len(remaining))) as pool:
                        futs = [pool.submit(_disable_single_constraint, c, False) for c in remaining]
                        for fut in futs:
                            fut.result()

        if permission_denied_errors:
            detail_parts = [
                "Lacking orgpolicy.policyAdmin permission to override org policy; continuing anyway."
            ]
            if updated:
                detail_parts.append(f"Updated: {', '.join(updated)}.")
            detail_parts.append(
                f"Permission denied on: {', '.join(permission_denied_errors[:2])}."
            )
            self._update_step(job_id, "org_policies", "warning", " ".join(detail_parts))
            return

        if list_permission_warnings and not updated:
            self._update_step(
                job_id,
                "org_policies",
                "warning",
                (
                    "Unable to list/update org policies due to permissions; "
                    "continuing with IAM & key creation."
                ),
            )
            return

        if updated:
            msg = f"Set enforce=false on {project_parent} for: {', '.join(updated)}."
            if other_notes:
                msg += f" Notes: {'; '.join(other_notes)}."
            self._update_step(job_id, "org_policies", "done", msg)
        else:
            msg = "No applicable restrictive org policies required updates."
            if other_notes:
                msg += f" Notes: {'; '.join(other_notes)}."
            self._update_step(job_id, "org_policies", "done", msg)

    def _step_iam_roles(
        self,
        client: GcpClient,
        project_id: str,
        sa_emails: str | list[str],
    ) -> list[dict[str, str]]:
        """Resolve the 3 required roles and merge them into the project's IAM policy."""
        email_list = [sa_emails] if isinstance(sa_emails, str) else list(sa_emails)
        members_to_add = [f"serviceAccount:{email}" for email in email_list if email]
        agent_role = ROLE_AGENT_PLATFORM_FALLBACK
        agent_source = "fallback"
        now_ts = time.time()
        with self._lock:
            cached = self._agent_role_cache
            if cached is not None and cached[2] > now_ts:
                agent_role, agent_source = cached[0], cached[1]
                cached_hit = True
            else:
                cached_hit = False

        if not cached_hit:
            try:
                roles = client.list_iam_roles()
                for role_obj in roles:
                    title = str(role_obj.get("title") or "").strip()
                    if title.lower() == AGENT_PLATFORM_ROLE_TITLE.lower():
                        name = str(role_obj.get("name") or "").strip()
                        if name:
                            agent_role = name
                            agent_source = "iam.googleapis.com/v1/roles"
                            with self._lock:
                                self._agent_role_cache = (
                                    agent_role,
                                    agent_source,
                                    time.time() + AGENT_ROLE_CACHE_TTL_SECONDS,
                                )
                            break
            except GcpApiError:
                agent_role = ROLE_AGENT_PLATFORM_FALLBACK
                agent_source = "fallback"

        resolved = [
            {
                "label": "Service Usage Consumer",
                "role": ROLE_SERVICE_USAGE_CONSUMER,
                "source": "mapped",
            },
            {
                "label": "Service Account User",
                "role": ROLE_SERVICE_ACCOUNT_USER,
                "source": "mapped",
            },
            {
                "label": AGENT_PLATFORM_ROLE_TITLE,
                "role": agent_role,
                "source": agent_source,
            },
        ]

        target_roles = [item["role"] for item in resolved]

        for attempt in range(3):
            try:
                policy = client.get_project_iam_policy(project_id)
                updated_policy = copy.deepcopy(policy)
                bindings = updated_policy.setdefault("bindings", [])
                if not isinstance(bindings, list):
                    bindings = []
                    updated_policy["bindings"] = bindings

                changed = False
                for role_name in target_roles:
                    matched_binding: dict[str, Any] | None = None
                    for binding in bindings:
                        if (
                            isinstance(binding, dict)
                            and binding.get("role") == role_name
                            and not binding.get("condition")
                        ):
                            matched_binding = binding
                            break

                    if matched_binding is not None:
                        members = matched_binding.setdefault("members", [])
                        for member in members_to_add:
                            if member not in members:
                                members.append(member)
                                changed = True
                    else:
                        bindings.append({"role": role_name, "members": list(members_to_add)})
                        changed = True

                if changed:
                    client.set_project_iam_policy(project_id, updated_policy)
                return resolved
            except GcpApiError as exc:
                if self._handle_quota_project_error(client, project_id, "", exc):
                    continue
                if exc.status_code in (400, 404, 409) and attempt < 2:
                    time.sleep(2.0)
                    continue
                raise RuntimeError(f"Failed to grant IAM roles: {exc.message}") from exc

        return resolved

    def _create_key_with_retry(
        self,
        client: GcpClient,
        project_id: str,
        sa_email: str,
    ) -> bytes:
        """Create the service account JSON key, retrying for IAM/Org Policy propagation."""
        propagation_waits = (4.0, 5.0, 5.0, 6.0, 7.0)
        max_attempts = len(propagation_waits) + 1
        for attempt in range(max_attempts):
            try:
                resp = client.create_service_account_key(project_id, sa_email)
                b64_data = str(resp.get("privateKeyData") or "")
                if not b64_data:
                    raise RuntimeError("GCP IAM returned key response without privateKeyData.")
                try:
                    key_bytes = base64.b64decode(b64_data, validate=True)
                    parsed = json.loads(key_bytes.decode("utf-8"))
                except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise RuntimeError(
                        f"GCP IAM returned invalid JSON key payload: {exc}"
                    ) from exc
                if not isinstance(parsed, dict):
                    raise RuntimeError("GCP IAM returned key payload that is not a JSON object.")
                return key_bytes
            except GcpApiError as exc:
                if self._handle_quota_project_error(client, project_id, "", exc):
                    continue
                msg_low = exc.message.lower()
                is_policy_propagation = (
                    exc.status_code == 412
                    or "keycreation" in msg_low
                    or "key creation is not allowed" in msg_low
                    or "disableserviceaccountkeycreation" in msg_low
                    or "has not been used in project" in msg_low
                )
                if is_policy_propagation and attempt < len(propagation_waits):
                    time.sleep(propagation_waits[attempt])
                    continue
                if exc.is_not_found() and attempt < 2:
                    time.sleep(2.0)
                    continue
                if exc.is_permission_denied() or is_policy_propagation:
                    raise RuntimeError(
                        f"Key creation blocked by IAM or Organization Policy: {exc.message}"
                    ) from exc
                raise RuntimeError(f"Failed to create service account key: {exc.message}") from exc
        raise RuntimeError("Failed to create service account key after retries.")
