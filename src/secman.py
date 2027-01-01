"""Version-1 SecMan integration-result client for web-security scans."""

from __future__ import annotations

import ssl
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Self
from urllib.parse import urlsplit, urlunsplit

import httpx
import truststore

from .integration_outbox import DeliveryError
from .targets import NormalizedTarget, TargetError, normalize_target

_TIMEOUT_SECONDS = 30.0
DIRECT_MODES = ("security", "security-extended", "visual", "pqc")


def _is_temporary(status: int) -> bool:
    return status in {408, 429} or status >= 500


def _retry_after(response: httpx.Response) -> float:
    value = response.headers.get("Retry-After", "0")
    return float(value) if value.isdigit() else 0


def _system_ca_context() -> ssl.SSLContext:
    """Use the native OS trust store while retaining TLS and hostname verification."""
    return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)


class SecmanIntegrationError(DeliveryError):
    """Raised when the SecMan integration contract cannot be satisfied."""


class LoginError(SecmanIntegrationError):
    """No session could be opened; repeating it would count towards the account lockout."""


class AmbiguousSubject(SecmanIntegrationError):
    """Raised when a target does not map to exactly one authorized subject."""


@dataclass(frozen=True, slots=True)
class IntegrationSubject:
    id: int
    scanner_id: int
    asset_id: int
    name: str
    uri: str | None
    cloud_account_id: str | None = None

    @classmethod
    def from_api(cls, value: Mapping[str, Any]) -> IntegrationSubject:
        try:
            return cls(
                id=int(value["id"]),
                scanner_id=int(value["scannerId"]),
                asset_id=int(value["assetId"]),
                name=str(value["name"]),
                uri=None if value.get("uri") is None else str(value["uri"]),
                cloud_account_id=(
                    None if value.get("cloudAccountId") is None else str(value["cloudAccountId"])
                ),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise SecmanIntegrationError(
                "SecMan returned an invalid integration subject"
            ) from error


def validate_base_url(value: str) -> str:
    """Accept only an absolute HTTPS origin without embedded credentials."""
    parts = urlsplit(value.strip())
    if parts.scheme != "https" or not parts.hostname:
        raise SecmanIntegrationError("SecMan URL must be an absolute HTTPS URL")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise SecmanIntegrationError(
            "SecMan URL must not contain credentials, a query, or a fragment"
        )
    return urlunsplit((parts.scheme, parts.netloc, parts.path.rstrip("/"), "", ""))


def match_subject(
    subjects: Iterable[IntegrationSubject],
    target_url: str,
    *,
    aws_account_number: str | None = None,
) -> IntegrationSubject | None:
    """Match by AWS account when supplied, then canonical URL or hostname."""
    available = tuple(subjects)
    if aws_account_number is not None:
        available = tuple(
            subject for subject in available if subject.cloud_account_id == aws_account_number
        )
    target = urlsplit(target_url)
    exact = tuple(
        subject
        for subject in available
        if subject.uri and subject.uri.rstrip("/") == target_url.rstrip("/")
    )
    if len(exact) > 1:
        raise AmbiguousSubject("multiple SecMan subjects match the target URI")
    if exact:
        return exact[0]
    hostname = tuple(
        subject for subject in available if subject.name.lower() == (target.hostname or "").lower()
    )
    if len(hostname) > 1:
        raise AmbiguousSubject("multiple SecMan subjects match the target hostname")
    return hostname[0] if hostname else None


def _timestamp(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def targets_from_subjects(subjects: Iterable[IntegrationSubject]) -> tuple[NormalizedTarget, ...]:
    """Convert explicitly bound SecMan subjects into scan targets without guessing URLs."""
    targets: list[NormalizedTarget] = []
    for subject in subjects:
        if subject.uri is None:
            continue
        try:
            target = normalize_target(subject.uri)
        except TargetError as error:
            raise SecmanIntegrationError(
                f"SecMan subject {subject.id} has an invalid HTTP(S) URI"
            ) from error
        targets.append(
            NormalizedTarget(
                url=target.url,
                scheme=target.scheme,
                host=target.host,
                port=target.port,
                secman_subject_id=subject.id,
                secman_asset_id=subject.asset_id,
            )
        )
    return tuple(targets)


def pqc_endpoint(target_url: str) -> str:
    """Canonical TLS endpoint ``https://host:port/`` for a target URL (default port 443)."""
    parts = urlsplit(target_url)
    host = parts.hostname or ""
    authority = f"[{host}]" if ":" in host else host
    return f"https://{authority}:{parts.port or 443}/"


def _page_content(payload: Any) -> Any:
    """Rows of one page. SecMan leaves an empty list out, so accept that only for an empty page."""
    if "content" in payload:
        return payload["content"]
    reported = payload["totalElements"] if "totalElements" in payload else payload["totalPages"]
    if reported != 0:
        raise KeyError("content")
    return []


class IntegrationClient:
    """Authenticated client for subject discovery and atomic run submission."""

    _credentials: tuple[str, str] | None = None
    _relogin_used = False
    _subject_cache: dict[int, list[IntegrationSubject]]
    _capabilities: dict[str, Any] | None = None
    _capabilities_loaded = False

    def __init__(self, base_url: str, token: str) -> None:
        if not token:
            raise SecmanIntegrationError("SecMan token must not be empty")
        self._client = self._open(base_url, {"Authorization": f"Bearer {token}"})
        self._subject_cache = {}

    @staticmethod
    def _open(base_url: str, headers: Mapping[str, str] | None = None) -> httpx.Client:
        return httpx.Client(
            base_url=validate_base_url(base_url),
            headers=dict(headers or {}),
            verify=_system_ca_context(),
            timeout=_TIMEOUT_SECONDS,
            follow_redirects=False,
            trust_env=False,
        )

    @classmethod
    def login(cls, base_url: str, username: str, password: str) -> IntegrationClient:
        if not username or not password:
            raise SecmanIntegrationError("SecMan credentials must not be empty")
        instance = cls.__new__(cls)
        instance._client = cls._open(base_url)
        instance._subject_cache = {}
        # Kept in memory only so one expired session can be renewed; never queued or logged.
        instance._credentials = (username, password)
        instance._authenticate()
        return instance

    def _authenticate(self) -> None:
        assert self._credentials is not None
        username, password = self._credentials
        try:
            response = self._client.post(
                "/api/auth/login", json={"username": username, "password": password}
            )
        except httpx.HTTPError as error:
            self.close()
            raise LoginError("SecMan login request failed", True) from error
        if response.status_code not in {200, 204}:
            self.close()
            raise LoginError(
                f"SecMan login failed with HTTP {response.status_code}",
                _is_temporary(response.status_code),
                _retry_after(response),
            )
        if not self._client.cookies.get("secman_auth"):
            self.close()
            raise LoginError("SecMan login returned no session (MFA account?)")

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def capabilities(self) -> dict[str, Any] | None:
        """Server limits, or ``None`` when the server predates the capabilities endpoint."""
        if not self._capabilities_loaded:
            response = self._get("/api/integrations/v1/capabilities", "capabilities")
            # Only a missing endpoint means an old server. Any other failure must not
            # silently turn into "old server", or new fields would be dropped for good.
            if response.status_code == 200:
                try:
                    payload = response.json()
                except ValueError as error:
                    raise SecmanIntegrationError(
                        "SecMan capabilities returned invalid JSON", True
                    ) from error
                self._capabilities = payload if isinstance(payload, dict) else None
            elif response.status_code != 404:
                raise SecmanIntegrationError(
                    f"http_{response.status_code}", _is_temporary(response.status_code)
                )
            self._capabilities_loaded = True
        return self._capabilities

    def contract_version(self) -> int:
        version = (self.capabilities() or {}).get("contractVersion")
        return version if isinstance(version, int) else 1

    def list_scan_targets(
        self, mode: str, *, size: int = 100, selection: Mapping[str, str] | None = None
    ) -> list[dict[str, Any]]:
        """Web assets SecMan knows, visible to this user (contract version 2).

        ``selection`` adds the ``awsIps`` and ``includeUnscannable`` filters. An older
        SecMan ignores them.
        """
        rows: list[dict[str, Any]] = []
        page = 0
        while True:
            response = self._get(
                "/api/integrations/v1/scan-targets",
                "scan target discovery",
                {"mode": mode, "page": page, "size": size, **(selection or {})},
            )
            if response.status_code != 200:
                raise SecmanIntegrationError(
                    f"SecMan scan target discovery failed with HTTP {response.status_code}"
                )
            try:
                payload = response.json()
                rows.extend(dict(row) for row in _page_content(payload))
                total_pages = int(payload["totalPages"])
            except (KeyError, TypeError, ValueError) as error:
                raise SecmanIntegrationError(
                    "SecMan scan target discovery returned an invalid response"
                ) from error
            page += 1
            if page >= total_pages:
                return rows

    def _get(
        self, path: str, label: str, params: Mapping[str, str | int] | None = None
    ) -> httpx.Response:
        try:
            response = self._client.get(path, params=dict(params) if params else None)
            if response.status_code == 401 and self._credentials and not self._relogin_used:
                self._relogin_used = True
                self._authenticate()
                response = self._client.get(path, params=dict(params) if params else None)
        except httpx.HTTPError as error:
            raise SecmanIntegrationError(f"SecMan {label} request failed", True) from error
        return response

    def list_subjects(
        self, scanner_id: int, *, size: int = 100, use_cache: bool = False
    ) -> list[IntegrationSubject]:
        """List a scanner's authorized subjects; ``use_cache`` reuses this client's listing."""
        if size < 1 or size > 100:
            raise ValueError("subject page size must be between 1 and 100")
        if use_cache and scanner_id in self._subject_cache:
            return list(self._subject_cache[scanner_id])
        subjects: list[IntegrationSubject] = []
        page = 0
        while True:
            try:
                response = self._client.get(
                    f"/api/integrations/v1/scanners/{scanner_id}/subjects",
                    params={"page": page, "size": size},
                )
            except httpx.HTTPError as error:
                raise SecmanIntegrationError(
                    "SecMan subject discovery request failed", True
                ) from error
            if response.status_code != 200:
                raise SecmanIntegrationError(
                    f"SecMan subject discovery failed with HTTP {response.status_code}"
                )
            try:
                payload = response.json()
                subjects.extend(IntegrationSubject.from_api(row) for row in _page_content(payload))
                total_pages = int(payload["totalPages"])
            except (KeyError, TypeError, ValueError) as error:
                raise SecmanIntegrationError(
                    "SecMan subject discovery returned an invalid response"
                ) from error
            page += 1
            if page >= total_pages:
                if use_cache:
                    self._subject_cache[scanner_id] = list(subjects)
                return subjects

    def submit_run(self, body: Mapping[str, Any]) -> dict[str, Any]:
        return self._submit("/api/integrations/v1/runs", body, "run submission")

    def submit_direct_run(self, body: Mapping[str, Any]) -> dict[str, Any]:
        """POST a scanner-less snapshot; the ack carries runId, assetId and assetCreated."""
        ack = self._submit("/api/integrations/v1/direct-runs", body, "direct run submission")
        if not isinstance(ack.get("runId"), int) or not isinstance(ack.get("assetId"), int):
            raise SecmanIntegrationError("SecMan direct run submission returned an invalid ack")
        return ack

    def _post(self, path: str, body: Mapping[str, Any], label: str) -> httpx.Response:
        try:
            return self._client.post(path, json=dict(body))
        except httpx.HTTPError as error:
            raise SecmanIntegrationError(f"SecMan {label} request failed", True) from error

    def _submit(self, path: str, body: Mapping[str, Any], label: str) -> dict[str, Any]:
        response = self._post(path, body, label)
        if response.status_code == 401 and self._credentials and not self._relogin_used:
            # One renewal per client: a revoked account must not turn into a login loop.
            # The identical persisted body (same run key) is sent again.
            self._relogin_used = True
            self._authenticate()
            response = self._post(path, body, label)
        if response.status_code not in {200, 201}:
            raise SecmanIntegrationError(
                f"http_{response.status_code}",
                _is_temporary(response.status_code),
                _retry_after(response),
            )
        try:
            payload = response.json()
        except ValueError as error:
            raise SecmanIntegrationError(f"SecMan {label} returned invalid JSON", True) from error
        if not isinstance(payload, dict):
            raise SecmanIntegrationError(f"SecMan {label} returned an invalid response")
        return payload
