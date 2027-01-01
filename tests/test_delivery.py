from dataclasses import replace
from datetime import UTC, datetime

from secman_web_check.delivery import templates
from secman_web_check.models import (
    ExposureObservation,
    Reachability,
    ScanRun,
    TargetResult,
    TargetStatus,
)
from secman_web_check.reports.json_report import run_document
from secman_web_check.targets import normalize_target


def test_authenticated_response_is_reachable_but_never_resolution_evidence():
    now = datetime.now(UTC)
    target = TargetResult(
        normalize_target("https://example.com/"),
        TargetStatus.SUCCESS,
        started_at=now,
        completed_at=now,
        exposure=ExposureObservation(
            "https://example.com/",
            "https://example.com/",
            Reachability.AUTHENTICATED,
            403,
            0,
            body_length=42,
        ),
    )
    run = ScanRun(run_id="test-run", targets=(target,), started_at=now, completed_at=now)
    body = templates(run_document(run), 1, "security")[0]["body"]
    assert body["inventory"]["exposure"]["reachability"] == "REACHABLE"
    assert "bodyLength" not in body["inventory"]["exposure"]
    assert body["completeCoverage"] is False
    assert "authenticationRequired" in body["metadataJson"]


def test_report_retains_exact_subject_and_asset_for_later_upload():
    now = datetime.now(UTC)
    target = replace(
        normalize_target("https://example.com/"), secman_subject_id=2, secman_asset_id=3
    )
    run = ScanRun(
        run_id="test-run",
        targets=(TargetResult(target, TargetStatus.SUCCESS, started_at=now, completed_at=now),),
        started_at=now,
        completed_at=now,
    )
    item = templates(run_document(run), 1, "visual")[0]
    assert item["subjectId"] == 2 and item["assetId"] == 3
    assert item["body"]["completeCoverage"] is False


def test_resolution_requires_live_scan_and_explicit_matching_approval(monkeypatch):
    import hashlib
    import json

    document = {
        "schemaVersion": "1.3",
        "profile": "security:passive",
        "coverageManifest": {"version": 1},
        "targets": [
            {
                "url": "https://example.com/",
                "status": "SUCCESS",
                "complete": True,
                "inventoryComplete": True,
                "findings": [],
                "startedAt": "2026-10-21T00:00:00Z",
                "completedAt": "2026-10-21T00:01:00Z",
                "exposure": {
                    "httpStatus": 200,
                    "redirectCount": 0,
                    "configuredUrl": "https://example.com/",
                    "effectiveUrl": "https://example.com/",
                },
            }
        ],
    }
    monkeypatch.delenv("SECMAN_BASELINE_PROFILE_SHA256", raising=False)
    assert not templates(document, 1, "security", allow_resolution=True)[0]["body"][
        "completeCoverage"
    ]
    approved = hashlib.sha256(
        json.dumps({"version": 1}, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    monkeypatch.setenv("SECMAN_BASELINE_PROFILE_SHA256", approved)
    document["profileHash"] = approved
    assert templates(document, 1, "security", allow_resolution=True)[0]["body"]["completeCoverage"]
    assert not templates(document, 1, "security")[0]["body"]["completeCoverage"]
    document["coverageManifest"]["changed"] = True
    assert not templates(document, 1, "security", allow_resolution=True)[0]["body"][
        "completeCoverage"
    ]


def test_imported_asset_id_cannot_override_target_identity():
    from unittest.mock import Mock

    import pytest

    from secman_web_check.delivery import prepare
    from secman_web_check.integration_outbox import DeliveryError
    from secman_web_check.secman import IntegrationSubject

    client = Mock()
    client.list_subjects.return_value = [
        IntegrationSubject(2, 1, 3, "other.example.com", "https://other.example.com/")
    ]
    with pytest.raises(DeliveryError, match="bound_target_mismatch"):
        prepare(client, {"scannerId": 1, "assetId": 3, "url": "https://example.com/", "body": {}})


def _pqc_run(profile: str = "pqc-only", status: TargetStatus = TargetStatus.SUCCESS):
    from secman_web_check.models import Finding, PqcObservation, PqcStatus, Severity

    now = datetime.now(UTC)
    finding = Finding.create(
        "WEB-TLS-PQC-KEX-MISSING", "https://example.com/", Severity.MEDIUM, "t"
    )
    other = Finding.create("WEB-HSTS-001", "https://example.com/", Severity.HIGH, "h")
    target = TargetResult(
        normalize_target("https://example.com/"),
        status,
        findings=(finding, other),
        # scan_pqc_target always marks itself incomplete for the other modes.
        complete=False,
        started_at=now,
        completed_at=now,
        pqc=PqcObservation(PqcStatus.CLASSICAL_ONLY, "93.184.216.34", tls13=True),
    )
    return ScanRun(run_id="r", targets=(target,), started_at=now, completed_at=now, profile=profile)


def test_direct_templates_pqc_mode_keeps_only_pqc_findings_and_resolves_only_live():
    from secman_web_check.delivery import direct_templates

    document = run_document(_pqc_run())
    live = direct_templates(document, "pqc", allow_resolution=True)[0]["body"]
    saved = direct_templates(document, "pqc")[0]["body"]

    assert [f["externalId"].split(":")[0] for f in live["findings"]] == ["WEB-TLS-PQC-KEX-MISSING"]
    assert live["completeCoverage"] is True and saved["completeCoverage"] is False
    assert live["pqc"]["endpoint"] == "https://example.com:443/"
    assert live["inventory"] is None and live["mode"] == "pqc"
    assert live["runKey"].startswith("secman-web-check-direct-v1:")


def test_direct_templates_never_resolve_an_unsuccessful_pqc_probe():
    from secman_web_check.delivery import direct_templates

    for status in (TargetStatus.PARTIAL, TargetStatus.FAILED):
        document = run_document(_pqc_run(status=status))
        body = direct_templates(document, "pqc", allow_resolution=True)[0]["body"]
        assert body["completeCoverage"] is False


def test_direct_templates_never_resolve_a_full_scan_as_pqc():
    from secman_web_check.delivery import direct_templates

    body = direct_templates(
        run_document(_pqc_run("security:passive")), "pqc", allow_resolution=True
    )[0]["body"]
    assert body["completeCoverage"] is False


def test_direct_templates_visual_has_no_pqc_or_inventory_and_rejects_unknown_mode():
    import pytest

    from secman_web_check.delivery import direct_templates

    document = run_document(_pqc_run("security:passive"))
    body = direct_templates(document, "visual")[0]["body"]
    assert body["pqc"] is None and body["inventory"] is None
    with pytest.raises(ValueError):
        direct_templates(document, "active")
    with pytest.raises(ValueError):
        direct_templates({**document, "profile": "combined:x"}, "security")


def test_scanner_bound_templates_carry_the_pqc_block_except_for_visual():
    document = run_document(_pqc_run("security:passive"))
    assert templates(document, 1, "security")[0]["body"]["pqc"]["status"] == "CLASSICAL_ONLY"
    assert "pqc" not in templates(document, 1, "visual")[0]["body"]


def test_direct_records_retry_with_isolated_blocking_and_ack_validation(tmp_path):
    from secman_web_check.delivery import direct_templates
    from secman_web_check.integration_outbox import DeliveryError, Outbox

    queue = Outbox(tmp_path)
    document = run_document(_pqc_run())
    for mode in ("pqc", "security"):
        for item in direct_templates(document, mode):
            queue.enqueue("https://secman.example", item)
    calls = []

    def send(body):
        calls.append(body["mode"])
        if body["mode"] == "pqc":
            raise DeliveryError("http_503", True)
        return {"runId": 1}

    rows = queue.retry("https://secman.example", lambda item: item["body"], send)

    assert sorted(calls) == ["pqc", "security"]
    assert sorted(row["state"] for row in rows) == ["delivered", "pending"]
    bad = queue.retry(
        "https://secman.example", lambda item: item["body"], lambda _b: {"x": 1}, resume=True
    )
    assert all(row["state"] != "delivered" or row["error"] is None for row in bad)
    queue.close()


def test_prepare_lists_each_scanner_once_through_the_client_cache():
    from unittest.mock import Mock

    from secman_web_check.delivery import prepare
    from secman_web_check.secman import IntegrationSubject

    client = Mock()
    client.capabilities.return_value = None
    client.list_subjects.return_value = [
        IntegrationSubject(2, 1, 3, "example.com", "https://example.com/")
    ]
    item = {"scannerId": 1, "url": "https://example.com/", "body": {"findings": []}}
    prepare(client, item)
    assert client.list_subjects.call_args.kwargs == {"use_cache": True}


def test_prepare_refuses_bodies_the_server_advertises_it_would_reject():
    from unittest.mock import Mock

    import pytest

    from secman_web_check.delivery import prepare
    from secman_web_check.integration_outbox import DeliveryError

    client = Mock()
    client.capabilities.return_value = {
        "directModes": ["security"],
        "maxFindingsPerRun": 1,
        "maxComponentsPerRun": 1,
    }
    direct = {"kind": "direct", "body": {"targetUrl": "https://x/", "mode": "pqc", "findings": []}}
    with pytest.raises(DeliveryError, match="unsupported_mode"):
        prepare(client, direct)
    many = {
        "kind": "direct",
        "body": {"targetUrl": "https://x/", "mode": "security", "findings": [{}, {}]},
    }
    with pytest.raises(DeliveryError, match="exceeds_server_limit"):
        prepare(client, many)
    fine = {
        "kind": "direct",
        "body": {"targetUrl": "https://x/", "mode": "security", "findings": [{}]},
    }
    assert prepare(client, fine)["mode"] == "security"


def test_scanner_version_comes_from_package_metadata():
    import importlib.metadata
    import json

    body = templates(run_document(_pqc_run("security:passive")), 1, "security")[0]["body"]
    assert json.loads(body["metadataJson"])["scannerVersion"] == importlib.metadata.version(
        "secman-web-check"
    )


def test_direct_templates_send_the_owner_only_when_present():
    from dataclasses import replace

    from secman_web_check.delivery import direct_templates

    run = _pqc_run()
    target = run.targets[0]
    owned = replace(target, target=replace(target.target, owner="team@example.org"))
    plain = direct_templates(run_document(run), "pqc")[0]["body"]
    body = direct_templates(run_document(replace(run, targets=(owned,))), "pqc")[0]["body"]

    assert "owner" not in plain and body["owner"] == "team@example.org"
    assert body["runKey"] != plain["runKey"]
    scanner_bound = templates(run_document(replace(run, targets=(owned,))), 1, "security")
    assert "owner" not in scanner_bound[0]["body"]
