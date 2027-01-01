"""Integration contract version 2 fields: building, size limits and removal for old servers."""

from __future__ import annotations

import base64
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .integration_outbox import canonical

CHUNK_SIZE = 50
MAX_RECORDS = 500
MAX_BODY_BYTES = 5 * 1024 * 1024
# The server allows 1 MiB for the image it re-encodes, so leave room for that to grow.
MAX_SCREENSHOT_BYTES = 700 * 1024
_MAX_DIAGNOSTICS = 32_000
_SEVERITY_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_VALIDATIONS = {"DETERMINISTIC", "CONFIRMED", "CANDIDATE", "UNCERTAIN", "NEEDS_REVIEW"}
FINDING_V2_FIELDS = ("ruleId", "cwe", "owasp", "validation", "suppressed", "detectedBy")
RUN_V2_FIELDS = ("diagnostics", "screenshots")
_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s'\"<>]+")
_QUERY = re.compile(r"\?[^\s'\"<>]*=[^\s'\"<>]*")
_BYTES_REPR = re.compile(r"""\bb(['"]).*?\1""")
# The server accepts exactly these two forms.
_HOST = re.compile(r"(\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9._-]{1,255})")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")
_CHECK_STATES = {
    "executed-positive": "checksExecuted",
    "executed-negative": "checksExecuted",
    "failed": "checksFailed",
    "exhausted": "checksFailed",
    "skipped": "checksSkipped",
    "unsupported": "checksSkipped",
}


def finding_fields(finding: dict[str, Any]) -> dict[str, Any]:
    """Typed fields of one report finding; unknown values are left out."""
    fields: dict[str, Any] = {}
    rule = _CONTROL.sub("", str(finding.get("ruleId") or ""))[:200]
    if rule:
        fields["ruleId"] = rule
    validation = str(finding.get("validationStatus") or "").upper().replace("-", "_")
    if validation in _VALIDATIONS:
        fields["validation"] = validation
    if finding.get("engine"):
        fields["detectedBy"] = [str(finding["engine"])[:100]]
    return fields


def _safe_text(value: str) -> str:
    """Host names stay; paths, query strings and raw bytes do not leave the machine."""

    def host_only(match: re.Match[str]) -> str:
        try:
            return urlsplit(match.group()).hostname or "[url]"
        except ValueError:
            return "[url]"

    text = _QUERY.sub("", _URL.sub(host_only, value))
    return _CONTROL.sub(" ", _BYTES_REPR.sub("[bytes]", text))[:500]


def _browser(target: dict[str, Any]) -> dict[str, Any] | None:
    http = target.get("browserHttp") or {}
    diagnostic = target.get("browserNavigationDiagnostic") or {}
    observed = target.get("browserNavigationObserved")
    hops = [h for h in target.get("browserNavigationHops") or [] if _HOST.fullmatch(str(h))]
    redirect = http.get("redirectHostname") or diagnostic.get("hostname")
    if not (http or diagnostic or hops or observed is not None):
        return None
    status = diagnostic.get("reason") or (
        "navigated" if observed else "no-navigation" if observed is False else "observed"
    )
    browser: dict[str, Any] = {"status": str(status)[:30], "hops": hops[:20]}
    if redirect and _HOST.fullmatch(str(redirect)):
        browser["redirectHost"] = str(redirect)
    return browser


def diagnostics(target: dict[str, Any]) -> dict[str, Any]:
    engines = [{"engine": "secman-web-check", "status": str(target["status"])[:30]}]
    for stage in target.get("analysisStages") or []:
        engines.append({"engine": str(stage["name"])[:100], "status": str(stage["state"])[:30]})
    coverage = target.get("coverage") or {}
    counts = {
        name: coverage.get(name) or 0
        for name in (
            "pagesScanned",
            "pagesDiscovered",
            "crawlRequests",
            "httpRequests",
            "agentActions",
        )
    }
    counts |= {"checksExecuted": 0, "checksFailed": 0, "checksSkipped": 0}
    for execution in coverage.get("executions") or []:
        name = _CHECK_STATES.get(execution.get("state"))
        if name:
            counts[name] += 1
    counts["javascriptAssets"] = len(target.get("javascriptAssets") or [])
    counts["apiOperations"] = len(target.get("apiOperations") or [])
    notes = list(target.get("errors") or []) + [
        execution["reason"]
        for execution in coverage.get("executions") or []
        if execution.get("check_id") == "redirect:excluded-host"
    ]
    result: dict[str, Any] = {
        "errors": [_safe_text(str(note)) for note in notes[:50]],
        "engines": engines[:20],
        "coverage": counts,
    }
    browser = _browser(target)
    if browser:
        result["browser"] = browser
    return result


def _note(body: dict[str, Any], message: str) -> None:
    errors = body["diagnostics"]["errors"]
    if len(errors) < 50:
        errors.append(message)


def _screenshot(path: Path) -> tuple[Path, str] | None:
    """The PNG, or its smaller JPEG copy when the PNG is over the screenshot limit."""
    for candidate, content_type in ((path, "image/png"), (path.with_suffix(".jpg"), "image/jpeg")):
        if candidate.is_file() and candidate.stat().st_size <= MAX_SCREENSHOT_BYTES:
            return candidate, content_type
    return None


def attach(body: dict[str, Any], target: dict[str, Any], screenshot: Path | None) -> None:
    """Add diagnostics and, when the caller passed one, the screenshot."""
    body["diagnostics"] = diagnostics(target)
    if screenshot is None:
        return
    found = _screenshot(screenshot)
    if found is None:
        _note(body, "Screenshot omitted: missing or larger than 700 KiB")
        return
    path, content_type = found
    body["screenshots"] = [
        {
            "fileName": path.name[-200:],
            "contentType": content_type,
            "base64": base64.b64encode(path.read_bytes()).decode("ascii"),
        }
    ]


def _size(value: Any) -> int:
    return len(canonical(value).encode())


def fit(body: dict[str, Any]) -> None:
    """Cut a snapshot to the server limits: screenshots first, then the lowest severities.

    A cut snapshot is PARTIAL and never complete, so the server resolves nothing from it.
    """
    # Highest severity first, so the tail is what gets dropped.
    findings = sorted(
        body["findings"],
        key=lambda f: (-_SEVERITY_RANK.get(f["severity"], 0), f["externalId"]),
    )
    inventory = body.get("inventory")
    components = list(inventory["components"]) if inventory else []
    dropped_findings = max(0, len(findings) - MAX_RECORDS)
    dropped_components = max(0, len(components) - MAX_RECORDS)
    del findings[MAX_RECORDS:], components[MAX_RECORDS:]

    def apply() -> None:
        body["findings"] = sorted(findings, key=lambda f: f["externalId"])
        if inventory:
            body["inventory"] = dict(inventory, components=components)

    apply()
    if _size(body) > MAX_BODY_BYTES and body.pop("screenshots", None):
        _note(body, "Screenshots omitted: over the run evidence budget")
    size = _size(body)
    while size > MAX_BODY_BYTES and (findings or components):
        if findings:
            size -= _size(findings.pop()) + 1
            dropped_findings += 1
        else:
            size -= _size(components.pop()) + 1
            dropped_components += 1
    apply()
    if _size(body) > MAX_BODY_BYTES:
        raise ValueError("Snapshot exceeds evidence budget; retain the local report")
    if dropped_findings or dropped_components:
        body["status"] = "PARTIAL" if body["status"] == "SUCCESS" else body["status"]
        body["completeCoverage"] = False
        if body.get("inventory"):
            body["inventory"]["completeCoverage"] = False
        counts = body["diagnostics"]
        if dropped_findings:
            counts["truncatedFindings"] = dropped_findings
        if dropped_components:
            counts["truncatedComponents"] = dropped_components
    errors = body["diagnostics"]["errors"]
    while errors and len(canonical(body["diagnostics"]).encode("unicode_escape")) > (
        _MAX_DIAGNOSTICS
    ):
        errors.pop()
    if len({f["externalId"] for f in findings}) != len(findings):
        raise ValueError("Duplicate finding identities")


def strip_to_v1(body: dict[str, Any]) -> dict[str, Any]:
    """The same snapshot without any contract 2 field."""
    result = {key: value for key, value in body.items() if key not in RUN_V2_FIELDS}
    result["findings"] = [
        {key: value for key, value in finding.items() if key not in FINDING_V2_FIELDS}
        for finding in body.get("findings", [])
    ]
    return result
