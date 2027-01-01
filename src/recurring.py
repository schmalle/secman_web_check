"""Targets for recurring scans of every web asset SecMan knows."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .config import Exclusions
from .models import TargetResult, TargetStatus
from .targets import (
    AddressDenied,
    AddressPolicy,
    NormalizedTarget,
    TargetError,
    normalize_target,
    resolve_allowed,
)

# What Java's URI.getHost() accepts as a name: no underscore, the last label starts with a letter.
_SERVER_HOST = re.compile(
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)*[A-Za-z](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.?"
)


def _server_readable(url: str, host: str) -> bool:
    """Whether SecMan reads the same host; ``url`` is the inventory value, ``host`` normalized."""
    raw = urlsplit(url if "://" in url else f"https://{url}").hostname or ""
    if not raw.isascii():
        return False
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return _SERVER_HOST.fullmatch(host) is not None
    return True


def _host(value: str) -> str:
    target = normalize_target(value)
    if target.host != value.lower().encode("idna").decode("ascii"):
        raise TargetError("not a plain host name")
    return target.host


def load_exclusions(path: Path) -> Exclusions:
    """One exact host or ``*.suffix`` per line; ``#`` starts a comment.

    An unreadable line aborts: skipping it would scan a host the operator excluded.
    """
    hosts: set[str] = set()
    suffixes: list[str] = []
    for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), start=1):
        entry = line.partition("#")[0].strip().rstrip(".")
        if not entry:
            continue
        wildcard = entry.startswith("*.")
        try:
            host = _host(entry[2:] if wildcard else entry)
        except (TargetError, UnicodeError) as error:
            raise TargetError(f"exclude file line {number}: expected a host or *.suffix") from error
        if wildcard:
            suffixes.append(f".{host}")
        else:
            hosts.add(host)
    return Exclusions(frozenset(hosts), tuple(suffixes))


@dataclass(frozen=True, slots=True)
class AssetTargets:
    targets: tuple[NormalizedTarget, ...]
    excluded: int = 0
    invalid: tuple[int, ...] = ()  # asset IDs whose URL cannot be scanned
    unreadable_hosts: tuple[tuple[int, str], ...] = ()  # the ones SecMan would reject
    exclusions: Exclusions = field(default_factory=Exclusions)


def asset_targets(
    rows: Iterable[Mapping[str, Any]], exclusions: Exclusions, *, tls_only: bool = False
) -> AssetTargets:
    """Turn scan-target rows into targets that keep their asset ID.

    With ``tls_only``, a plain-HTTP asset on the default port is checked on HTTPS port 443.
    """
    targets: list[NormalizedTarget] = []
    invalid: list[int] = []
    unreadable: list[tuple[int, str]] = []
    excluded = 0
    for row in rows:
        asset_id = row.get("assetId")
        if not isinstance(asset_id, int) or asset_id < 1:
            raise TargetError("SecMan returned a scan target without an asset ID")
        try:
            target = normalize_target(str(row.get("url") or ""))
        except TargetError:
            invalid.append(asset_id)
            continue
        if exclusions.excludes(target.host.rstrip(".")):
            excluded += 1
            continue
        if not _server_readable(str(row["url"]), target.host):
            invalid.append(asset_id)
            unreadable.append((asset_id, target.host))
            continue
        if tls_only and target.scheme == "http" and target.port is None:
            # Same host and path on every run, so SecMan keeps one subject per asset.
            target = normalize_target("https" + target.url.removeprefix("http"))
        targets.append(replace(target, secman_asset_id=asset_id))
    return AssetTargets(tuple(targets), excluded, tuple(invalid), tuple(unreadable), exclusions)


def _skipped(target: NormalizedTarget, reason: str) -> TargetResult:
    return TargetResult(
        target,
        TargetStatus.SKIPPED,
        errors=(f"{target.host} was not contacted: {reason}",),
        complete=False,
    )


def split_skipped(
    targets: Iterable[NormalizedTarget], policy: AddressPolicy, *, tls_only: bool = False
) -> tuple[tuple[NormalizedTarget, ...], tuple[TargetResult, ...]]:
    """Separate targets that must not or cannot be checked, as SKIPPED results to upload."""
    allowed: list[NormalizedTarget] = []
    skipped: list[TargetResult] = []
    for target in targets:
        if tls_only and target.scheme != "https":
            skipped.append(_skipped(target, "no TLS endpoint"))
            continue
        try:
            resolve_allowed(target, policy)
        except AddressDenied:
            skipped.append(_skipped(target, "refused address"))
            continue
        except OSError:
            pass  # no DNS answer: the scan itself records the failure
        allowed.append(target)
    return tuple(allowed), tuple(skipped)
