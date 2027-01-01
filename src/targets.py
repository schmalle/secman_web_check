"""Target normalization and address policy for scanner network boundaries."""

from __future__ import annotations

import csv
import ipaddress
import re
import socket
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import cast
from urllib.parse import SplitResult, urlsplit, urlunsplit

from .config import Exclusions, ScannerConfig

_EXPLICIT_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
# A comma or semicolon separates only before a space, a URL or the end: URL paths may contain them.
_LIST_SEPARATOR = re.compile(r"\s+|[,;](?=\s|https?://|$)", re.IGNORECASE)
_RFC1918_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_ULA_NETWORK = ipaddress.IPv6Network("fc00::/7")

# IANA IPv4/IPv6 Special-Purpose Address Registries, snapshot 2026-09-10.
# RFC1918 and ULA ranges are deliberately excluded: allow_private controls them below.
_IANA_IPV4_SPECIAL_PURPOSE_DENY_NETWORKS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.31.196.0/24"),
    ipaddress.IPv4Network("192.52.193.0/24"),
    ipaddress.IPv4Network("192.88.99.0/24"),
    ipaddress.IPv4Network("192.175.48.0/24"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)
_IANA_IPV6_SPECIAL_PURPOSE_DENY_NETWORKS = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("64:ff9b::/96"),
    ipaddress.IPv6Network("64:ff9b:1::/48"),
    ipaddress.IPv6Network("100::/64"),
    ipaddress.IPv6Network("100:0:0:1::/64"),
    ipaddress.IPv6Network("2001::/23"),
    ipaddress.IPv6Network("2001:db8::/32"),
    ipaddress.IPv6Network("2002::/16"),
    ipaddress.IPv6Network("2620:4f:8000::/48"),
    ipaddress.IPv6Network("3fff::/20"),
    ipaddress.IPv6Network("5f00::/16"),
    ipaddress.IPv6Network("fec0::/10"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("ff00::/8"),
)


class TargetError(ValueError):
    """Raised when a supplied scan target is not a supported HTTP URL."""


class AddressDenied(TargetError):
    """Raised when DNS resolution returns an address outside scanner policy."""


@dataclass(frozen=True, slots=True)
class NormalizedTarget:
    """A canonical HTTP target safe to pass to later scanner stages."""

    url: str
    scheme: str
    host: str
    port: int | None
    aws_account_number: str | None = None
    secman_subject_id: int | None = None
    secman_asset_id: int | None = None
    owner: str | None = None


@dataclass(frozen=True, slots=True)
class SkippedTarget:
    """An input line rejected while loading targets in non-strict mode."""

    value: str
    reason: str


@dataclass(frozen=True, slots=True)
class LoadedTargets:
    """Normalized targets plus any input lines skipped in non-strict mode."""

    targets: tuple[NormalizedTarget, ...]
    skipped: tuple[SkippedTarget, ...]


@dataclass(frozen=True, slots=True)
class AddressPolicy:
    """Permit public IP addresses and optionally RFC1918/ULA addresses."""

    allow_private: bool = False
    exclusions: Exclusions = field(default_factory=Exclusions)

    @classmethod
    def from_config(cls, config: ScannerConfig) -> AddressPolicy:
        """Create the address policy selected by scanner configuration."""
        return cls(allow_private=config.allow_private_targets, exclusions=config.exclusions)

    def allows(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        """Return whether an address is eligible for an outbound scanner connection."""
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
            return self.allows(address.ipv4_mapped)
        if isinstance(address, ipaddress.IPv4Address) and any(
            address in network for network in _RFC1918_NETWORKS
        ):
            return self.allow_private
        if isinstance(address, ipaddress.IPv6Address) and address in _ULA_NETWORK:
            return self.allow_private
        if isinstance(address, ipaddress.IPv4Address) and any(
            address in network for network in _IANA_IPV4_SPECIAL_PURPOSE_DENY_NETWORKS
        ):
            return False
        if isinstance(address, ipaddress.IPv6Address) and any(
            address in network for network in _IANA_IPV6_SPECIAL_PURPOSE_DENY_NETWORKS
        ):
            return False
        return address.is_global


def normalize_target(value: str) -> NormalizedTarget:
    """Validate and canonicalize one scanner target URL."""
    if not value or any(character.isspace() or ord(character) < 32 for character in value):
        raise TargetError("target must be a non-empty URL without whitespace")

    candidate = value if _EXPLICIT_SCHEME.match(value) else f"https://{value}"
    try:
        parsed = urlsplit(candidate)
        port = parsed.port
    except ValueError as error:
        raise TargetError("target has an invalid port") from error

    if parsed.scheme not in {"http", "https"}:
        raise TargetError("target scheme must be http or https")
    if not parsed.netloc or parsed.hostname is None:
        raise TargetError("target must include a host")
    if "@" in parsed.netloc:
        raise TargetError("target must not include user information")
    if parsed.fragment:
        raise TargetError("target must not include a fragment")

    scheme = parsed.scheme.lower()
    host = _normalize_host(parsed.hostname)
    if port in {80 if scheme == "http" else 443}:
        port = None

    path = parsed.path or "/"
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    url = urlunsplit(SplitResult(scheme, netloc, path, parsed.query, ""))
    return NormalizedTarget(url=url, scheme=scheme, host=host, port=port)


def load_targets(
    single: str | None,
    file: Path | None,
    csv_file: Path | None = None,
    *,
    strict: bool = False,
) -> LoadedTargets:
    """Load unique normalized targets from one supported input source.

    Strict mode raises on the first invalid input line. Otherwise invalid
    lines are skipped and recorded in ``LoadedTargets.skipped``.
    """
    skipped: list[SkippedTarget] = []
    values: list[tuple[str, str | None, str | None]] = []
    if single is not None:
        values.append((single, None, None))
    if file is not None:
        for line in file.read_text(encoding="utf-8-sig").splitlines():
            values.extend((value, None, None) for value in _split_targets(line))
    if csv_file is not None:
        values.extend(_load_csv_values(csv_file, strict=strict, skipped=skipped))

    targets: list[NormalizedTarget] = []
    seen: dict[str, tuple[str | None, str | None]] = {}
    for value, aws_account_number, owner in values:
        try:
            target = replace(
                normalize_target(value), aws_account_number=aws_account_number, owner=owner
            )
        except TargetError as error:
            if strict:
                raise
            skipped.append(SkippedTarget(value=value, reason=str(error)))
            continue
        previous = seen.get(target.url)
        if previous is not None and previous != (aws_account_number, owner):
            conflict = "AWS account" if previous[0] != aws_account_number else "owner"
            reason = f"target {target.url} is assigned to more than one {conflict}"
            if strict:
                raise TargetError(reason)
            skipped.append(SkippedTarget(value=value, reason=reason))
            continue
        if target.url not in seen:
            seen[target.url] = (aws_account_number, owner)
            targets.append(target)
    return LoadedTargets(targets=tuple(targets), skipped=tuple(skipped))


def _split_targets(line: str) -> list[str]:
    """Split one list entry into targets, dropping comments and URL fragments."""
    values: list[str] = []
    for token in _LIST_SEPARATOR.split(line):
        if token.startswith("#"):
            break
        if token:
            # A fragment is never sent to the server, so a pasted browser URL stays scannable.
            values.append(token.partition("#")[0])
    return values


def _load_csv_values(
    path: Path,
    *,
    strict: bool,
    skipped: list[SkippedTarget],
) -> list[tuple[str, str | None, str | None]]:
    """Read AWS account, target and optional owner rows from a header-based CSV file."""
    with path.open(encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)
        columns = ["awsAccountNumber", "target"]
        if reader.fieldnames not in (columns, [*columns, "owner"]):
            raise TargetError("target CSV header must be exactly awsAccountNumber,target[,owner]")

        values: list[tuple[str, str | None, str | None]] = []
        for line_number, row in enumerate(reader, start=2):
            account = (row.get("awsAccountNumber") or "").strip()
            target = (row.get("target") or "").strip()
            owner = (row.get("owner") or "").strip()
            reason: str | None = None
            if None in row:
                reason = f"target CSV row {line_number} has too many columns"
            elif len(owner) > 255 or any(unicodedata.category(c) == "Cc" for c in owner):
                reason = f"target CSV row {line_number} has an invalid owner"
            elif (account or not owner) and not re.fullmatch(r"[0-9]{9,12}", account):
                reason = f"target CSV row {line_number} has an invalid AWS account number"
            elif not target:
                reason = f"target CSV row {line_number} has an empty target"
            if reason is not None:
                if strict:
                    raise TargetError(reason)
                skipped.append(SkippedTarget(value=target, reason=reason))
                continue
            values.extend(
                (candidate, account or None, owner or None) for candidate in _split_targets(target)
            )
    return values


def resolve_allowed(
    target: NormalizedTarget,
    policy: AddressPolicy,
    resolver: Callable[..., object] = socket.getaddrinfo,
) -> tuple[str, ...]:
    """Resolve a target only when every DNS answer is allowed by policy."""
    if policy.exclusions.excludes(target.host):
        raise AddressDenied(f"target {target.host} is excluded")
    port = target.port if target.port is not None else (443 if target.scheme == "https" else 80)
    answers = cast(
        list[tuple[object, object, int, str, tuple[str, ...]]],
        resolver(target.host, port, socket.AF_UNSPEC, socket.SOCK_STREAM),
    )
    if not answers:
        raise AddressDenied(f"target {target.host} did not resolve to an address")

    addresses: list[str] = []
    for answer in answers:
        value = answer[4][0]
        try:
            address = ipaddress.ip_address(value)
        except ValueError as error:
            raise AddressDenied(f"target {target.host} resolved to an invalid address") from error
        if not policy.allows(address):
            raise AddressDenied(f"target {target.host} resolved to a denied address")
        normalized = str(address)
        if normalized not in addresses:
            addresses.append(normalized)
    return tuple(addresses)


def _normalize_host(host: str) -> str:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if any(character in host for character in "/\\@"):
        raise TargetError("target host is invalid")
    if "*" in host:
        raise TargetError("target host is a wildcard pattern, not a scannable host")
    try:
        normalized = host.encode("idna").decode("ascii").lower()
    except UnicodeError as error:
        raise TargetError("target host is invalid") from error
    if not normalized or any(
        character.isspace() or ord(character) < 32 for character in normalized
    ):
        raise TargetError("target host is invalid")
    return normalized
