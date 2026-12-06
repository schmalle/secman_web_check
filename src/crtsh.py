"""Passive target discovery from Certificate Transparency logs via crt.sh.

Only the queried domain leaves this machine (to crt.sh). Discovered names are
candidates: callers must still run them through the normal target normalization
and network policy before any scan traffic is sent.
"""

from __future__ import annotations

import json
import re
import socket
import ssl
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass
from typing import Any

import httpx
import truststore

CRTSH_URL = "https://crt.sh/"
DEFAULT_MAX_TARGETS = 100
MAX_TARGETS_LIMIT = 1000
_MAX_RESPONSE_BYTES = 32 * 1024 * 1024
_TIMEOUT_SECONDS = 60.0
_DNS_WORKERS = 16
_DNS_TIMEOUT_SECONDS = 5.0
_USER_AGENT = "secman-web-check (certificate transparency target discovery)"
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")

Resolver = Callable[[str], bool]


class CrtshError(RuntimeError):
    """Raised when crt.sh cannot be queried or returns an unusable response."""


@dataclass(frozen=True, slots=True)
class SkippedName:
    name: str
    reason: str


@dataclass(frozen=True, slots=True)
class CrtshResult:
    domain: str
    found: int  # distinct in-scope hostnames in the certificates
    targets: tuple[str, ...]
    skipped: tuple[SkippedName, ...]
    truncated: bool = False

    def summary(self) -> dict[str, Any]:
        """Counts only; never the raw crt.sh body."""
        return {
            "source": "crt.sh",
            "domain": self.domain,
            "found": self.found,
            "kept": len(self.targets),
            "skippedUnresolvable": sum(1 for item in self.skipped if item.reason == "unresolvable"),
            "truncated": self.truncated,
        }


def _system_ca_context() -> ssl.SSLContext:
    """Use the native OS trust store while retaining TLS and hostname verification."""
    return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)


def _valid_hostname(value: str) -> bool:
    if not 1 <= len(value) <= 253:
        return False
    labels = value.split(".")
    return len(labels) >= 2 and all(len(label) <= 63 and _LABEL.match(label) for label in labels)


def validate_domain(value: str) -> str:
    """Return the lower-case ASCII (IDNA) form of a bare registrable domain or subdomain."""
    domain = value.strip().lower().rstrip(".")
    if not domain or any(character in domain for character in "/:*@?#% \t\r\n[]"):
        raise ValueError("domain must be a bare DNS name without scheme, path, port or wildcard")
    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise ValueError("domain is not a valid IDNA name") from error
    if re.fullmatch(r"[0-9.]+", domain):
        raise ValueError("domain must not be an IP address")
    if not _valid_hostname(domain):
        raise ValueError("domain must have at least two valid DNS labels")
    return domain


def _default_resolver(name: str) -> bool:
    try:
        return bool(socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM))
    except OSError:
        return False


def fetch_certificates(domain: str, client: httpx.Client | None = None) -> list[Any]:
    """Query crt.sh for unexpired certificates of ``%.domain`` (no redirects, size-capped)."""
    owned = client is None
    http = client or httpx.Client(
        verify=_system_ca_context(),
        timeout=_TIMEOUT_SECONDS,
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": _USER_AGENT},
    )
    try:
        with http.stream(
            "GET",
            CRTSH_URL,
            params={"q": f"%.{domain}", "output": "json", "exclude": "expired"},
        ) as response:
            if response.status_code != 200:
                raise CrtshError(f"crt.sh returned HTTP {response.status_code}")
            chunks: list[bytes] = []
            size = 0
            for chunk in response.iter_bytes():
                size += len(chunk)
                if size > _MAX_RESPONSE_BYTES:
                    raise CrtshError("crt.sh response exceeds the size limit")
                chunks.append(chunk)
    except httpx.HTTPError as error:
        raise CrtshError(f"crt.sh request failed: {type(error).__name__}") from error
    finally:
        if owned:
            http.close()
    try:
        payload = json.loads(b"".join(chunks))
    except ValueError as error:
        raise CrtshError("crt.sh returned invalid JSON") from error
    if not isinstance(payload, list):
        raise CrtshError("crt.sh returned an unexpected JSON document")
    return payload


def extract_names(domain: str, certificates: Iterable[Any]) -> list[str]:
    """Distinct, sorted, in-scope, non-wildcard hostnames from ``name_value`` fields."""
    names: set[str] = set()
    for certificate in certificates:
        value = certificate.get("name_value") if isinstance(certificate, dict) else None
        if not isinstance(value, str):
            continue
        for raw in value.split("\n"):
            name = raw.strip().lower().rstrip(".")
            if not name or "@" in name or any(c.isspace() for c in name) or name.startswith("*"):
                continue
            if name != domain and not name.endswith("." + domain):
                continue
            if _valid_hostname(name):
                names.add(name)
    return sorted(names)


def discover(
    domain: str,
    *,
    max_targets: int = DEFAULT_MAX_TARGETS,
    client: httpx.Client | None = None,
    resolver: Resolver | None = None,
) -> CrtshResult:
    """Discover resolvable hostnames under ``domain``; at most ``max_targets`` are kept."""
    if not 1 <= max_targets <= MAX_TARGETS_LIMIT:
        raise ValueError(f"max targets must be between 1 and {MAX_TARGETS_LIMIT}")
    domain = validate_domain(domain)
    names = extract_names(domain, fetch_certificates(domain, client))
    resolve = resolver or _default_resolver
    resolved: dict[str, bool] = {}
    with ThreadPoolExecutor(max_workers=_DNS_WORKERS) as pool:
        futures = {name: pool.submit(resolve, name) for name in names}
        for name, future in futures.items():
            try:
                resolved[name] = bool(future.result(timeout=_DNS_TIMEOUT_SECONDS))
            except (FutureTimeout, OSError):
                resolved[name] = False
    live = [name for name in names if resolved[name]]
    skipped = [SkippedName(name, "unresolvable") for name in names if not resolved[name]]
    truncated = len(live) > max_targets
    for name in live[max_targets:]:
        skipped.append(SkippedName(name, "over target cap"))
    return CrtshResult(
        domain=domain,
        found=len(names),
        targets=tuple(live[:max_targets]),
        skipped=tuple(skipped),
        truncated=truncated,
    )
