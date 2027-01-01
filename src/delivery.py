"""Persist web snapshots before discovery/upload; replay without rescanning targets."""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .integration_outbox import DeliveryError, Outbox, canonical
from .secman import (
    DIRECT_MODES,
    IntegrationClient,
    IntegrationSubject,
    LoginError,
    match_subject,
    pqc_endpoint,
    validate_base_url,
)
from .wire import CHUNK_SIZE, attach, finding_fields, fit, strip_to_v1


def _scanner_version() -> str:
    try:
        return importlib.metadata.version("secman-web-check")
    except importlib.metadata.PackageNotFoundError:
        return "unknown"


def queue_path() -> Path:
    return Path(
        os.environ.get("SECMAN_WEB_CHECK_OUTBOX", "~/.local/state/secman-web-check/delivery")
    ).expanduser()


def destination() -> str:
    return validate_base_url(os.environ.get("SECMAN_URL", ""))


def _document_hashes(document: dict[str, Any]) -> tuple[str, str]:
    approved_hash = os.environ.get("SECMAN_BASELINE_PROFILE_SHA256", "")
    manifest_hash = hashlib.sha256(
        json.dumps(
            document.get("coverageManifest", {}), sort_keys=True, separators=(",", ":")
        ).encode()
    ).hexdigest()
    return approved_hash, manifest_hash


def _check_document(document: dict[str, Any]) -> None:
    if document.get("schemaVersion") != "1.3":
        raise ValueError("Expected web report schema 1.3")
    if str(document.get("profile", "")).startswith("combined:"):
        raise ValueError(
            "Upload each mode's report separately; combined reports are for local review"
        )


def _target_body(
    document: dict[str, Any], target: dict[str, Any], mode: str, *, allow_resolution: bool
) -> dict[str, Any]:
    """Common snapshot fields shared by scanner-bound and direct uploads."""
    approved_hash, manifest_hash = _document_hashes(document)
    exposure = target.get("exposure")
    executions = target.get("coverage", {}).get("executions") or []
    eligible = (
        allow_resolution
        and mode == "security"
        and document["profile"] == "security:passive"
        and document.get("coverageManifest", {}).get("version") == 1
        and len(approved_hash) == 64
        and document.get("profileHash") == approved_hash == manifest_hash
        and not target.get("coverage", {}).get("queryInput")
        # Part of the site was left out on request, so absent findings prove nothing.
        and not any(e.get("check_id") == "redirect:excluded-host" for e in executions)
        and exposure is not None
        and exposure.get("httpStatus") == 200
        and exposure.get("redirectCount") == 0
        and exposure.get("effectiveUrl") == exposure.get("configuredUrl")
    )
    metadata = {
        "scannerVersion": _scanner_version(),
        "scanMode": mode,
        "profile": document["profile"],
        "profileHash": document.get("profileHash"),
        "reportSchema": "1.3",
        "coverageReason": "APPROVED_BASELINE" if eligible else "NON_RESOLVING_PROFILE",
        "authenticationRequired": bool(
            exposure and exposure.get("reachability") == "AUTHENTICATED"
        ),
        "discoveryCounts": {
            key: len(target.get(key, []))
            for key in (
                "javascriptAssets",
                "apiOperations",
                "evidenceRecords",
                "analysisStages",
            )
        },
    }
    fields = (
        "externalId",
        "severity",
        "title",
        "description",
        "recommendation",
        "evidence",
        "url",
        "confidence",
        "engine",
        "model",
    )
    findings = [{key: f.get(key) for key in fields} | finding_fields(f) for f in target["findings"]]
    if target["status"] in {"FAILED", "SKIPPED"}:
        findings = []
    body: dict[str, Any] = {
        "status": target["status"],
        "completeCoverage": bool(eligible and target["complete"] is True),
        "startedAt": target["startedAt"],
        "completedAt": target["completedAt"],
        "metadataJson": canonical(metadata),
        "findings": sorted(findings, key=lambda f: f["externalId"]),
    }
    if exposure is not None or target.get("components"):
        wire_exposure = (
            None
            if exposure is None
            else {
                key: exposure.get(key)
                for key in (
                    "configuredUrl",
                    "effectiveUrl",
                    "reachability",
                    "httpStatus",
                    "redirectCount",
                    "vantagePoint",
                )
            }
        )
        if wire_exposure and wire_exposure["reachability"] == "AUTHENTICATED":
            wire_exposure["reachability"] = "REACHABLE"
        body["inventory"] = {
            "completeCoverage": bool(eligible and target["inventoryComplete"] is True),
            "exposure": wire_exposure,
            "components": target.get("components", []),
        }
    return body


def _pqc_wire(target: dict[str, Any]) -> dict[str, Any] | None:
    pqc = target.get("postQuantumTls")
    if not pqc:
        return None
    return {"endpoint": pqc_endpoint(target["url"]), **pqc}


def templates(
    document: dict[str, Any],
    scanner: int,
    mode: str,
    *,
    allow_resolution: bool = False,
    screenshots: Sequence[Path | None] = (),
) -> list[dict[str, Any]]:
    if document.get("schemaVersion") != "1.3" or scanner <= 0:
        raise ValueError("Expected web report schema 1.3 and a positive scanner ID")
    _check_document(document)
    result = []
    for index, target in enumerate(document["targets"]):
        body = {
            "scannerId": scanner,
            **_target_body(document, target, mode, allow_resolution=allow_resolution),
        }
        pqc = _pqc_wire(target)
        if pqc is not None and mode != "visual":
            body["pqc"] = pqc
        attach(body, target, screenshots[index] if index < len(screenshots) else None)
        fit(body)
        result.append(
            {
                "scannerId": scanner,
                "body": body,
                "url": target["url"],
                "awsAccountNumber": target.get("awsAccountNumber"),
                "subjectId": target.get("secmanSubjectId"),
                "assetId": target.get("secmanAssetId"),
            }
        )
    return result


def direct_templates(
    document: dict[str, Any],
    mode: str,
    *,
    allow_resolution: bool = False,
    screenshots: Sequence[Path | None] = (),
) -> list[dict[str, Any]]:
    """Scanner-less records for ``POST /direct-runs``; the body is complete and immutable."""
    if mode not in DIRECT_MODES:
        raise ValueError(f"Unsupported direct mode: {mode}")
    _check_document(document)
    result = []
    for index, target in enumerate(document["targets"]):
        common = _target_body(
            document, target, mode, allow_resolution=allow_resolution and mode != "pqc"
        )
        if mode == "pqc":
            # The pqc system scanner owns only the two PQC rules; never forward other findings.
            common["findings"] = [
                f for f in common["findings"] if str(f["externalId"]).startswith("WEB-TLS-PQC-")
            ]
            # A PQC-only target is always marked incomplete; a successful probe still covers
            # everything the pqc system scanner owns.
            common["completeCoverage"] = bool(
                allow_resolution
                and document.get("profile") == "pqc-only"
                and target["status"] == "SUCCESS"
            )
        pqc = _pqc_wire(target)
        body: dict[str, Any] = {
            "mode": mode,
            "targetUrl": target["url"],
            "awsAccountNumber": target.get("awsAccountNumber"),
            **{k: v for k, v in common.items() if k != "inventory"},
            "inventory": common.get("inventory")
            if mode in {"security", "security-extended"}
            else None,
            "pqc": pqc if mode != "visual" else None,
        }
        if target.get("owner"):
            body["owner"] = target["owner"]
        # A scanner-bound target carries both IDs and keeps being resolved by host name.
        if target.get("secmanAssetId") and not target.get("secmanSubjectId"):
            body["assetId"] = target["secmanAssetId"]
        attach(body, target, screenshots[index] if index < len(screenshots) else None)
        fit(body)
        body["runKey"] = _direct_run_key(body)
        result.append({"kind": "direct", "mode": mode, "body": body, "url": target["url"]})
    return result


def _direct_run_key(body: dict[str, Any]) -> str:
    content = {key: value for key, value in body.items() if key != "runKey"}
    return "secman-web-check-direct-v1:" + hashlib.sha256(canonical(content).encode()).hexdigest()


def _negotiate(client: IntegrationClient, body: dict[str, Any]) -> dict[str, Any]:
    """Leave out contract 2 fields for a server that would silently drop them."""
    limits = client.capabilities()
    version = (limits or {}).get("contractVersion")
    if isinstance(version, int) and version >= 2:
        return body
    if "assetId" in body:
        # Dropping the ID could make an old server create a duplicate asset.
        raise DeliveryError("contract_version_2_required")
    return strip_to_v1(body)


def _check_capabilities(client: IntegrationClient, body: dict[str, Any]) -> None:
    """Refuse a body the server has advertised it would reject; silent on older servers."""
    limits = client.capabilities()
    if limits is None:
        return
    modes = limits.get("directModes")
    if "targetUrl" in body and isinstance(modes, list) and body.get("mode") not in modes:
        raise DeliveryError("unsupported_mode")
    max_findings = limits.get("maxFindingsPerRun")
    if isinstance(max_findings, int) and len(body.get("findings") or []) > max_findings:
        raise DeliveryError("exceeds_server_limit")
    max_components = limits.get("maxComponentsPerRun")
    components = (body.get("inventory") or {}).get("components") or []
    if isinstance(max_components, int) and len(components) > max_components:
        raise DeliveryError("exceeds_server_limit")


def prepare(client: IntegrationClient, item: dict[str, Any]) -> dict[str, Any]:
    if item.get("kind") == "direct":
        body = _negotiate(client, dict(item["body"]))
        if body != item["body"]:
            body["runKey"] = _direct_run_key(body)
        _check_capabilities(client, body)
        return body
    subjects = client.list_subjects(item["scannerId"], use_cache=True)
    subject: IntegrationSubject | None
    if item.get("assetId") is not None:
        # Another scan mode may have a different subject for the exact same asset.
        matches = [s for s in subjects if s.asset_id == item["assetId"]]
        if len(matches) != 1:
            raise DeliveryError("bound_asset_not_authorized")
        subject = matches[0]
        if (
            match_subject([subject], item["url"], aws_account_number=item.get("awsAccountNumber"))
            is None
        ):
            raise DeliveryError("bound_target_mismatch")
        if (
            item.get("subjectId")
            and any(s.id == item["subjectId"] for s in subjects)
            and subject.id != item["subjectId"]
        ):
            raise DeliveryError("subject_binding_changed")
    else:
        subject = match_subject(
            subjects, item["url"], aws_account_number=item.get("awsAccountNumber")
        )
        if subject is None:
            raise DeliveryError("subject_not_found")
    body = _negotiate(client, dict(item["body"], subjectId=subject.id))
    body["runKey"] = "secman-web-check-v1:" + hashlib.sha256(canonical(body).encode()).hexdigest()
    _check_capabilities(client, body)
    return body


def enqueue(
    document: dict[str, Any], scanner: int, mode: str, *, allow_resolution: bool = False
) -> list[str]:
    url = destination()
    queue = Outbox(queue_path())
    try:
        return [
            queue.enqueue(url, item)
            for item in templates(document, scanner, mode, allow_resolution=allow_resolution)
        ]
    finally:
        queue.close()


def enqueue_direct(
    document: dict[str, Any], mode: str, *, allow_resolution: bool = False
) -> list[str]:
    url = destination()
    queue = Outbox(queue_path())
    try:
        return [
            queue.enqueue(url, item)
            for item in direct_templates(document, mode, allow_resolution=allow_resolution)
        ]
    finally:
        queue.close()


@dataclass(slots=True)
class LoginState:
    """The first login failure; no further attempt is made while it is set."""

    error: DeliveryError | None = None


def deliver(
    records: list[dict[str, Any]],
    factory: Any,
    *,
    deferred: bool = False,
    supersede: bool = False,
    login: LoginState | None = None,
) -> list[str]:
    """Queue and send in chunks; return the states of the records not delivered.

    Delivered rows do not count against the queue limits, so sending between chunks
    keeps long target lists from filling the queue.
    """
    url = destination()
    queue = Outbox(queue_path())
    login = login or LoginState()
    try:
        keys: list[str] = []
        for start in range(0, len(records), CHUNK_SIZE):
            chunk: list[str] = []
            for item in records[start : start + CHUNK_SIZE]:
                chunk.append(queue.enqueue(url, item, supersede=supersede))
            keys.extend(chunk)
            if not deferred:
                synchronize(queue, factory, login=login)
        states = queue.states(keys)
        left = [states.get(key, "pending") for key in keys]
        return [] if deferred else [state for state in left if state != "delivered"]
    finally:
        queue.close()


def synchronize(
    queue: Outbox, factory: Any, *, resume: bool = False, login: LoginState | None = None
) -> list[dict[str, Any]]:
    from contextlib import ExitStack

    state = login or LoginState()
    with ExitStack() as stack:
        client: IntegrationClient | None = None

        def active() -> IntegrationClient:
            nonlocal client
            if state.error is not None:
                raise state.error
            if client is None:
                try:
                    client = stack.enter_context(factory())
                except DeliveryError as error:
                    state.error = error
                    raise
            return client

        def remembering(
            call: Callable[[dict[str, Any]], dict[str, Any]],
        ) -> Callable[[dict[str, Any]], dict[str, Any]]:
            def guarded(value: dict[str, Any]) -> dict[str, Any]:
                try:
                    return call(value)
                except LoginError as error:  # the one renewal of an expired session failed
                    state.error = error
                    raise

            return guarded

        def send(body: dict[str, Any]) -> dict[str, Any]:
            if "targetUrl" not in body:
                return active().submit_run(body)
            # A payload stored earlier: the server may have been rolled back since.
            if "assetId" in body and active().contract_version() < 2:
                raise DeliveryError(
                    "kept: assetId needs SecMan integration contract version 2", True
                )
            return active().submit_direct_run(body)

        return queue.retry(
            destination(),
            remembering(lambda item: prepare(active(), item)),
            remembering(send),
            resume=resume,
        )
