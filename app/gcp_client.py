"""Pure-stdlib REST client for Google Cloud APIs using urllib.request."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


CRM_V1_BASE = "https://cloudresourcemanager.googleapis.com/v1"
CRM_V3_BASE = "https://cloudresourcemanager.googleapis.com/v3"
BILLING_V1_BASE = "https://cloudbilling.googleapis.com/v1"
SERVICE_USAGE_BASE = "https://serviceusage.googleapis.com/v1"
ORG_POLICY_BASE = "https://orgpolicy.googleapis.com/v2"
IAM_V1_BASE = "https://iam.googleapis.com/v1"

DEFAULT_TIMEOUT_SECONDS = 30
OPERATION_TIMEOUT_SECONDS = 150


class GcpApiError(Exception):
    """Structured exception for Google Cloud REST API failures."""

    def __init__(
        self,
        status_code: int,
        message: str,
        status: str = "",
        details: list[dict[str, Any]] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.status = status
        self.details = details or []

    def is_permission_denied(self) -> bool:
        """Return True when the failure is HTTP 403 / PERMISSION_DENIED."""
        return self.status_code == 403 or self.status == "PERMISSION_DENIED"

    def is_already_exists(self) -> bool:
        """Return True when the failure is HTTP 409 / ALREADY_EXISTS."""
        return self.status_code == 409 or self.status == "ALREADY_EXISTS"

    def is_not_found(self) -> bool:
        """Return True when the failure is HTTP 404 / NOT_FOUND."""
        return self.status_code == 404 or self.status == "NOT_FOUND"


def normalize_constraint_short_name(constraint_name: str) -> str:
    """Strip the ``constraints/`` prefix (or full resource prefix) to get the constraint ID."""
    if "/constraints/" in constraint_name:
        return constraint_name.split("/constraints/", 1)[1]
    if constraint_name.startswith("constraints/"):
        return constraint_name[len("constraints/") :]
    return constraint_name


class GcpClient:
    """Stateless REST client bound to an OAuth2 Bearer access token."""

    def __init__(
        self,
        access_token: str,
        timeout: int = DEFAULT_TIMEOUT_SECONDS,
        quota_project: str = "",
    ) -> None:
        """Initialize the client with a Google OAuth2 access token."""
        self._access_token = access_token
        self._timeout = timeout
        self._quota_project = quota_project.strip()

    def set_quota_project(self, project_id: str) -> None:
        """Attribute subsequent GCP API quota and enablement checks to ``project_id``."""
        self._quota_project = project_id.strip()

    def _request(
        self,
        method: str,
        url: str,
        body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute an authenticated JSON HTTP request against a GCP API endpoint."""
        headers = {
            "Authorization": f"Bearer {self._access_token}",
            "Accept": "application/json",
        }
        if self._quota_project:
            headers["X-Goog-User-Project"] = self._quota_project
        data: bytes | None = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            raw_err = exc.read().decode("utf-8", errors="replace")
            message = f"HTTP {exc.code} calling {url}"
            status = ""
            details: list[dict[str, Any]] = []
            try:
                parsed = json.loads(raw_err)
                err_obj = parsed.get("error", {})
                if isinstance(err_obj, dict):
                    message = str(err_obj.get("message") or message)
                    status = str(err_obj.get("status") or "")
                    raw_details = err_obj.get("details")
                    if isinstance(raw_details, list):
                        details = raw_details
            except json.JSONDecodeError:
                if raw_err:
                    message = f"{message}: {raw_err[:300]}"
            raise GcpApiError(
                status_code=exc.code,
                message=message,
                status=status,
                details=details,
            ) from exc
        except urllib.error.URLError as exc:
            raise GcpApiError(
                status_code=0,
                message=f"Network error calling GCP API: {exc.reason}",
                status="UNAVAILABLE",
            ) from exc

    # ------------------------------------------------------------------
    # Cloud Resource Manager (v3 & v1)
    # ------------------------------------------------------------------

    def list_organizations(self) -> list[dict[str, str]]:
        """List organizations accessible to the user (best-effort across v3 and v1)."""
        orgs: list[dict[str, str]] = []
        try:
            page_token = ""
            while True:
                query = urllib.parse.urlencode(
                    {"pageSize": 100, **({"pageToken": page_token} if page_token else {})}
                )
                resp = self._request("GET", f"{CRM_V3_BASE}/organizations:search?{query}")
                for item in resp.get("organizations", []):
                    name = str(item.get("name") or "")
                    org_id = name.split("/")[-1] if "/" in name else name
                    orgs.append(
                        {
                            "organization_id": org_id,
                            "name": name,
                            "display_name": str(item.get("displayName") or org_id),
                        }
                    )
                page_token = str(resp.get("nextPageToken") or "")
                if not page_token:
                    return orgs
        except GcpApiError as exc:
            if exc.is_permission_denied():
                return []
            # Fallback to v1 organizations:search if v3 is unavailable.
            try:
                resp = self._request("POST", f"{CRM_V1_BASE}/organizations:search", {})
                for item in resp.get("organizations", []):
                    name = str(item.get("name") or "")
                    org_id = name.split("/")[-1] if "/" in name else name
                    orgs.append(
                        {
                            "organization_id": org_id,
                            "name": name,
                            "display_name": str(item.get("displayName") or org_id),
                        }
                    )
                return orgs
            except GcpApiError:
                return []

    def list_projects(self) -> list[dict[str, str]]:
        """List active GCP projects accessible to the user."""
        projects: list[dict[str, str]] = []
        try:
            page_token = ""
            while True:
                params: dict[str, Any] = {"pageSize": 200}
                if page_token:
                    params["pageToken"] = page_token
                query = urllib.parse.urlencode(params)
                resp = self._request("GET", f"{CRM_V3_BASE}/projects:search?{query}")
                for item in resp.get("projects", []):
                    if item.get("state") and item.get("state") != "ACTIVE":
                        continue
                    parent = str(item.get("parent") or "")
                    org_id = ""
                    if parent.startswith("organizations/"):
                        org_id = parent.split("/", 1)[1]
                    name = str(item.get("name") or "")
                    project_number = name.split("/")[-1] if "/" in name else ""
                    project_id = str(item.get("projectId") or "")
                    if not project_id:
                        continue
                    projects.append(
                        {
                            "project_id": project_id,
                            "project_number": project_number,
                            "name": name or f"projects/{project_id}",
                            "display_name": str(item.get("displayName") or project_id),
                            "parent": parent,
                            "organization_id": org_id,
                        }
                    )
                page_token = str(resp.get("nextPageToken") or "")
                if not page_token:
                    return projects
        except GcpApiError:
            # Fallback to Resource Manager v1 projects.list
            page_token = ""
            while True:
                params = {"filter": "lifecycleState:ACTIVE", "pageSize": 200}
                if page_token:
                    params["pageToken"] = page_token
                query = urllib.parse.urlencode(params)
                resp = self._request("GET", f"{CRM_V1_BASE}/projects?{query}")
                for item in resp.get("projects", []):
                    project_id = str(item.get("projectId") or "")
                    if not project_id:
                        continue
                    parent_obj = item.get("parent") or {}
                    parent_str = ""
                    org_id = ""
                    if isinstance(parent_obj, dict) and parent_obj.get("type") and parent_obj.get("id"):
                        p_type = str(parent_obj["type"])
                        p_id = str(parent_obj["id"])
                        parent_str = f"{p_type}s/{p_id}"
                        if p_type == "organization":
                            org_id = p_id
                    project_number = str(item.get("projectNumber") or "")
                    projects.append(
                        {
                            "project_id": project_id,
                            "project_number": project_number,
                            "name": f"projects/{project_number or project_id}",
                            "display_name": str(item.get("name") or project_id),
                            "parent": parent_str,
                            "organization_id": org_id,
                        }
                    )
                page_token = str(resp.get("nextPageToken") or "")
                if not page_token:
                    return projects

    def get_project_iam_policy(self, project_id: str) -> dict[str, Any]:
        """Fetch the IAM policy (version 3) for ``project_id``."""
        return self._request(
            "POST",
            f"{CRM_V1_BASE}/projects/{urllib.parse.quote(project_id)}:getIamPolicy",
            {"options": {"requestedPolicyVersion": 3}},
        )

    def set_project_iam_policy(self, project_id: str, policy: dict[str, Any]) -> dict[str, Any]:
        """Set the IAM policy for ``project_id``."""
        return self._request(
            "POST",
            f"{CRM_V1_BASE}/projects/{urllib.parse.quote(project_id)}:setIamPolicy",
            {"policy": policy},
        )

    def get_project_org_id(self, project_id: str) -> str:
        """Discover parent organization ID for ``project_id``, or return empty string."""
        try:
            resp = self._request("GET", f"{CRM_V3_BASE}/projects/{urllib.parse.quote(project_id)}")
            parent = str(resp.get("parent") or "")
            if parent.startswith("organizations/"):
                return parent.split("/", 1)[1].strip()
        except GcpApiError:
            pass
        return ""

    def get_org_iam_policy(self, organization_id: str) -> dict[str, Any]:
        """Fetch the IAM policy (version 3) for ``organization_id``."""
        return self._request(
            "POST",
            f"{CRM_V1_BASE}/organizations/{urllib.parse.quote(organization_id)}:getIamPolicy",
            {"options": {"requestedPolicyVersion": 3}},
        )

    def set_org_iam_policy(self, organization_id: str, policy: dict[str, Any]) -> dict[str, Any]:
        """Set the IAM policy for ``organization_id``."""
        return self._request(
            "POST",
            f"{CRM_V1_BASE}/organizations/{urllib.parse.quote(organization_id)}:setIamPolicy",
            {"policy": policy},
        )

    def create_project(
        self,
        project_id: str,
        display_name: str,
        organization_id: str = "",
    ) -> dict[str, Any]:
        """Create a new GCP project via CRM v3 and wait for its operation to finish."""
        payload: dict[str, Any] = {
            "projectId": project_id,
            "displayName": display_name,
        }
        if organization_id:
            payload["parent"] = f"organizations/{organization_id}"

        prev_quota = self._quota_project
        self._quota_project = ""
        try:
            op = self._request("POST", f"{CRM_V3_BASE}/projects", payload)
            op_name = str(op.get("name") or "")
            if op_name and not op.get("done"):
                deadline = time.time() + 60.0
                while time.time() < deadline:
                    time.sleep(1.5)
                    op = self._request("GET", f"{CRM_V3_BASE}/{op_name}")
                    if op.get("done"):
                        break
                else:
                    raise GcpApiError(
                        status_code=504,
                        message=f"Timed out waiting for project creation operation {op_name}",
                        status="DEADLINE_EXCEEDED",
                    )
            if "error" in op and op["error"]:
                err = op["error"]
                raise GcpApiError(
                    status_code=int(err.get("code") or 500),
                    message=str(err.get("message") or "Project creation failed"),
                    status=str(err.get("status") or ""),
                )
            resp = op.get("response")
            return resp if isinstance(resp, dict) else op
        finally:
            self._quota_project = prev_quota

    def try_link_open_billing_account(self, project_id: str) -> str:
        """Best-effort link the first open Cloud Billing account to ``project_id``."""
        prev_quota = self._quota_project
        self._quota_project = ""
        try:
            resp = self._request("GET", f"{BILLING_V1_BASE}/billingAccounts")
            accounts = resp.get("billingAccounts", [])
            if not isinstance(accounts, list):
                return ""
            for acct in accounts:
                if isinstance(acct, dict) and acct.get("open") and acct.get("name"):
                    billing_name = str(acct["name"])
                    self._request(
                        "PUT",
                        f"{BILLING_V1_BASE}/projects/{urllib.parse.quote(project_id)}/billingInfo",
                        {"billingAccountName": billing_name},
                    )
                    return billing_name
        except GcpApiError:
            return ""
        finally:
            self._quota_project = prev_quota
        return ""

    # ------------------------------------------------------------------
    # Service Usage v1
    # ------------------------------------------------------------------

    def get_enabled_services(self, project_id: str, service_ids: list[str]) -> set[str]:
        """Return the subset of ``service_ids`` currently enabled on ``project_id``."""
        proj = urllib.parse.quote(project_id)
        params = [("names", f"projects/{project_id}/services/{svc}") for svc in service_ids]
        query = urllib.parse.urlencode(params)
        resp = self._request("GET", f"{SERVICE_USAGE_BASE}/projects/{proj}/services:batchGet?{query}")
        enabled: set[str] = set()
        for svc_obj in resp.get("services", []):
            if svc_obj.get("state") == "ENABLED":
                config_name = svc_obj.get("config", {}).get("name")
                full_name = str(svc_obj.get("name") or "")
                svc_id = str(config_name or full_name.split("/")[-1])
                if svc_id:
                    enabled.add(svc_id)
        return enabled

    def wait_service_usage_operation(self, op_name: str) -> dict[str, Any]:
        """Poll a Service Usage long-running operation until completion."""
        deadline = time.time() + OPERATION_TIMEOUT_SECONDS
        while time.time() < deadline:
            op = self._request("GET", f"{SERVICE_USAGE_BASE}/{op_name}")
            if op.get("done"):
                if "error" in op and op["error"]:
                    err = op["error"]
                    raise GcpApiError(
                        status_code=int(err.get("code") or 500),
                        message=str(err.get("message") or "Service Usage operation failed"),
                        status=str(err.get("status") or ""),
                    )
                return op
            time.sleep(2.0)
        raise GcpApiError(
            status_code=504,
            message=f"Timed out waiting for Service Usage operation {op_name}",
            status="DEADLINE_EXCEEDED",
        )

    def ensure_services_enabled(self, project_id: str, service_ids: list[str]) -> list[str]:
        """Ensure all ``service_ids`` are enabled, returning newly enabled service IDs."""
        proj = urllib.parse.quote(project_id)
        try:
            already_enabled = self.get_enabled_services(project_id, service_ids)
        except GcpApiError as exc:
            # If serviceusage.googleapis.com itself is not yet enabled, enable it first.
            if exc.status_code in (400, 403):
                op = self._request(
                    "POST",
                    f"{SERVICE_USAGE_BASE}/projects/{proj}/services/serviceusage.googleapis.com:enable",
                    {},
                )
                if op.get("name") and not op.get("done"):
                    self.wait_service_usage_operation(str(op["name"]))
                already_enabled = self.get_enabled_services(project_id, service_ids)
            else:
                raise

        missing = [svc for svc in service_ids if svc not in already_enabled]
        if not missing:
            return []

        try:
            op = self._request(
                "POST",
                f"{SERVICE_USAGE_BASE}/projects/{proj}/services:batchEnable",
                {"serviceIds": missing},
            )
            if op.get("name") and not op.get("done"):
                self.wait_service_usage_operation(str(op["name"]))
            return missing
        except GcpApiError as batch_exc:
            # Fall back to individual enablement so one optional/billing-gated API
            # (e.g. aiplatform.googleapis.com) does not block IAM/OrgPolicy APIs.
            core_apis = {"iam.googleapis.com", "cloudresourcemanager.googleapis.com", "serviceusage.googleapis.com"}
            enabled_now: list[str] = []
            for svc in missing:
                try:
                    op = self._request(
                        "POST",
                        f"{SERVICE_USAGE_BASE}/projects/{proj}/services/{urllib.parse.quote(svc)}:enable",
                        {},
                    )
                    if op.get("name") and not op.get("done"):
                        self.wait_service_usage_operation(str(op["name"]))
                    enabled_now.append(svc)
                except GcpApiError:
                    if svc in core_apis:
                        raise batch_exc
            return enabled_now

    # ------------------------------------------------------------------
    # Organization Policy v2
    # ------------------------------------------------------------------

    def list_constraints(self, parent: str) -> list[dict[str, Any]]:
        """List org policy constraints on ``parent`` (e.g., ``projects/foo`` or ``organizations/123``)."""
        constraints: list[dict[str, Any]] = []
        page_token = ""
        while True:
            params: dict[str, Any] = {"pageSize": 500}
            if page_token:
                params["pageToken"] = page_token
            query = urllib.parse.urlencode(params)
            resp = self._request("GET", f"{ORG_POLICY_BASE}/{parent}/constraints?{query}")
            items = resp.get("constraints", [])
            if isinstance(items, list):
                constraints.extend(items)
            page_token = str(resp.get("nextPageToken") or "")
            if not page_token:
                break
        return constraints

    def set_policy_enforce_false(self, parent: str, constraint_name: str) -> dict[str, Any]:
        """Create or update an Org Policy v2 policy on ``parent`` with ``enforce: false``."""
        short_name = normalize_constraint_short_name(constraint_name)
        policy_name = f"{parent}/policies/{short_name}"
        payload = {
            "name": policy_name,
            "spec": {
                "rules": [{"enforce": False}],
            },
        }
        try:
            self._request("GET", f"{ORG_POLICY_BASE}/{policy_name}")
            exists = True
        except GcpApiError as exc:
            if exc.is_not_found():
                exists = False
            else:
                raise

        if exists:
            return self._request(
                "PATCH",
                f"{ORG_POLICY_BASE}/{policy_name}?updateMask=policy.spec",
                payload,
            )

        try:
            return self._request(
                "POST",
                f"{ORG_POLICY_BASE}/{parent}/policies",
                payload,
            )
        except GcpApiError as exc:
            if exc.is_already_exists():
                return self._request(
                    "PATCH",
                    f"{ORG_POLICY_BASE}/{policy_name}?updateMask=policy.spec",
                    payload,
                )
            raise

    # ------------------------------------------------------------------
    # IAM v1
    # ------------------------------------------------------------------

    def list_iam_roles(self) -> list[dict[str, Any]]:
        """List predefined IAM roles from ``iam.googleapis.com/v1/roles``."""
        roles: list[dict[str, Any]] = []
        page_token = ""
        while True:
            params: dict[str, Any] = {"pageSize": 1000, "view": "BASIC"}
            if page_token:
                params["pageToken"] = page_token
            query = urllib.parse.urlencode(params)
            resp = self._request("GET", f"{IAM_V1_BASE}/roles?{query}")
            items = resp.get("roles", [])
            if isinstance(items, list):
                roles.extend(items)
            page_token = str(resp.get("nextPageToken") or "")
            if not page_token:
                break
        return roles

    def get_or_create_service_account(
        self,
        project_id: str,
        account_id: str,
        display_name: str,
    ) -> tuple[dict[str, Any], bool]:
        """Create a service account or reuse it if it already exists.

        If ``account_id`` is already a full service account email (contains ``@``),
        look up and reuse that existing service account directly.

        Returns ``(service_account_dict, created_new)``.
        """
        proj = urllib.parse.quote(project_id)
        if "@" in account_id:
            sa = self._request(
                "GET",
                f"{IAM_V1_BASE}/projects/{proj}/serviceAccounts/{urllib.parse.quote(account_id)}",
            )
            return sa, False

        email = f"{account_id}@{project_id}.iam.gserviceaccount.com"
        payload = {
            "accountId": account_id,
            "serviceAccount": {
                "displayName": display_name,
                "description": "Provisioned automatically by GCP Auto-Key",
            },
        }
        try:
            sa = self._request(
                "POST",
                f"{IAM_V1_BASE}/projects/{proj}/serviceAccounts",
                payload,
            )
            return sa, True
        except GcpApiError as exc:
            if exc.is_already_exists():
                sa = self._request(
                    "GET",
                    f"{IAM_V1_BASE}/projects/{proj}/serviceAccounts/{urllib.parse.quote(email)}",
                )
                return sa, False
            raise

    def create_service_account_key(self, project_id: str, email: str) -> dict[str, Any]:
        """Create an RSA-2048 JSON credentials key for ``email``."""
        proj = urllib.parse.quote(project_id)
        sa_email = urllib.parse.quote(email)
        return self._request(
            "POST",
            f"{IAM_V1_BASE}/projects/{proj}/serviceAccounts/{sa_email}/keys",
            {
                "privateKeyType": "TYPE_GOOGLE_CREDENTIALS_FILE",
                "keyAlgorithm": "KEY_ALG_RSA_2048",
            },
        )
