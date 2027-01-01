"""The bodies that production uploads build must match SecMan's shared v1 fixtures."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from secman_web_check.delivery import direct_templates, prepare, templates
from secman_web_check.models import (
    ExposureObservation,
    Finding,
    PqcObservation,
    PqcStatus,
    Reachability,
    ScanRun,
    Severity,
    TargetResult,
    TargetStatus,
)
from secman_web_check.reports.json_report import run_document
from secman_web_check.secman import DIRECT_MODES, IntegrationSubject
from secman_web_check.targets import normalize_target

FIXTURES = Path(__file__).parent / "fixtures"
RUN = json.loads((FIXTURES / "integration-run-v1.json").read_text())
DIRECT = json.loads((FIXTURES / "integration-direct-run-v1.json").read_text())
REQUIRED_FINDING_KEYS = {"externalId", "severity", "title"}
REQUIRED_RUN_KEYS = {
    "scannerId",
    "subjectId",
    "runKey",
    "status",
    "completeCoverage",
    "startedAt",
    "completedAt",
}


def _document(profile: str = "pqc-only") -> dict:
    started = datetime(2026, 12, 6, 10, 0, tzinfo=UTC)
    findings = (
        Finding.create(
            "WEB-TLS-PQC-KEX-MISSING",
            "https://www.example.com/",
            Severity.MEDIUM,
            "TLS key exchange is not post-quantum ready",
            description="d",
            recommendation="r",
            evidence="e",
            created_at=started,
        ),
    )
    target = TargetResult(
        normalize_target("https://www.example.com:443/"),
        TargetStatus.SUCCESS,
        findings=findings,
        started_at=started,
        completed_at=datetime(2026, 12, 6, 10, 0, 5, tzinfo=UTC),
        exposure=ExposureObservation(
            "https://www.example.com/", "https://www.example.com/", Reachability.REACHABLE, 200, 0
        ),
        inventory_complete=True,
        pqc=PqcObservation(
            PqcStatus.CLASSICAL_ONLY,
            "203.0.113.10",
            tls13=True,
            preferred_group="x25519",
            draft_kyber=False,
            reason="hybrid ML-KEM groups rejected",
            certificate_key="RSA-2048",
            certificate_signature="sha256WithRSAEncryption",
        ),
    )
    run = ScanRun(
        run_id="r",
        targets=(target,),
        started_at=started,
        completed_at=target.completed_at,
        profile=profile,
    )
    return run_document(run)


@pytest.mark.parametrize("mode", DIRECT_MODES)
def test_direct_body_has_exactly_the_fixture_fields(mode: str) -> None:
    body = direct_templates(_document(), mode)[0]["body"]

    # owner is optional: sent only for targets that have one.
    assert set(body) == set(DIRECT) - {"owner"}
    owned = _document()
    owned["targets"][0]["owner"] = DIRECT["owner"]
    assert set(direct_templates(owned, mode)[0]["body"]) == set(DIRECT)
    assert body["mode"] == mode
    assert body["runKey"].startswith("secman-web-check-direct-v1:")
    assert len(body["runKey"]) == len("secman-web-check-direct-v1:") + 64
    for finding in body["findings"]:
        assert REQUIRED_FINDING_KEYS <= set(finding) <= set(DIRECT["findings"][0])


def test_direct_pqc_block_matches_the_fixture() -> None:
    pqc = direct_templates(_document(), "pqc")[0]["body"]["pqc"]

    assert set(pqc) <= set(DIRECT["pqc"])
    assert pqc["endpoint"] == DIRECT["pqc"]["endpoint"]
    assert pqc["status"] == DIRECT["pqc"]["status"]


def test_scanner_bound_body_stays_within_the_run_fixture() -> None:
    document = _document("security:passive")
    item = templates(document, 1, "security")[0]
    subject = IntegrationSubject(2, 1, 3, "www.example.com", "https://www.example.com/")

    class Client:
        def list_subjects(self, scanner_id, **_options):
            return [subject]

        def capabilities(self):
            return None

    body = prepare(Client(), item)

    assert REQUIRED_RUN_KEYS <= set(body) <= set(RUN) | {"inventory", "pqc"}
    assert body["subjectId"] == 2
    assert body["runKey"].startswith("secman-web-check-v1:")
    for finding in body["findings"]:
        assert REQUIRED_FINDING_KEYS <= set(finding) <= set(RUN["findings"][0])
