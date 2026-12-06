import json
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from secman_web_check.models import (
    ExposureObservation,
    Finding,
    PqcObservation,
    PqcStatus,
    Reachability,
    Severity,
    TargetResult,
    TargetStatus,
)
from secman_web_check.secman import (
    DIRECT_MODES,
    IntegrationClient,
    IntegrationSubject,
    SecmanIntegrationError,
    build_direct_run_body,
    build_run_body,
)
from secman_web_check.targets import normalize_target

FIXTURE = Path(__file__).parent / "fixtures" / "integration-direct-run-v1.json"
_PQC = PqcObservation(
    PqcStatus.CLASSICAL_ONLY,
    "203.0.113.10",
    tls13=True,
    preferred_group="x25519",
    draft_kyber=False,
    reason="hybrid ML-KEM groups rejected (handshake_failure)",
    certificate_key="RSA-2048",
    certificate_signature="sha256WithRSAEncryption",
)


def _result(**changes) -> TargetResult:
    started = datetime(2026, 12, 6, 10, 0, tzinfo=UTC)
    finding = Finding.create(
        "WEB-TLS-PQC-KEX-MISSING",
        "https://www.example.com/",
        Severity.MEDIUM,
        "TLS key exchange is not post-quantum ready",
        created_at=started,
    )
    base = TargetResult(
        normalize_target("https://www.example.com:443/"),
        TargetStatus.SUCCESS,
        findings=(finding,),
        started_at=started,
        completed_at=datetime(2026, 12, 6, 10, 0, 5, tzinfo=UTC),
        exposure=ExposureObservation(
            "https://www.example.com/", "https://www.example.com/", Reachability.REACHABLE, 200, 0
        ),
        inventory_complete=True,
        pqc=_PQC,
    )
    return replace(base, **changes)


def test_direct_body_matches_the_contract_fixture_key_sets() -> None:
    fixture = json.loads(FIXTURE.read_text())
    body = build_direct_run_body("pqc", _result())

    assert set(body) == set(fixture)
    assert set(body["pqc"]) == set(fixture["pqc"])
    assert set(body["findings"][0]) == set(fixture["findings"][0])
    assert body["pqc"]["endpoint"] == "https://www.example.com:443/"
    assert body["pqc"] == fixture["pqc"] | {"endpoint": "https://www.example.com:443/"}
    assert body["targetUrl"] == fixture["targetUrl"]
    assert body["runKey"].startswith("secman-web-check-direct-v1:")
    assert len(body["runKey"]) == len("secman-web-check-direct-v1:") + 64


@pytest.mark.parametrize("mode", DIRECT_MODES)
def test_direct_body_by_mode(mode: str) -> None:
    body = build_direct_run_body(mode, _result(), aws_account_number="111122223333")

    assert body["mode"] == mode
    assert body["awsAccountNumber"] == "111122223333"
    assert (body["inventory"] is not None) == (mode in {"security", "security-extended"})
    assert (body["pqc"] is not None) == (mode != "visual")


def test_direct_pqc_mode_completeness_requires_success() -> None:
    assert build_direct_run_body("pqc", _result())["completeCoverage"] is True
    partial = _result(status=TargetStatus.PARTIAL)
    assert build_direct_run_body("pqc", partial)["completeCoverage"] is False
    assert build_direct_run_body("pqc", _result(complete=False))["completeCoverage"] is False


def test_failed_target_sends_no_findings_and_no_account_by_default() -> None:
    body = build_direct_run_body("security", _result(status=TargetStatus.FAILED))

    assert body["findings"] == []
    assert body["awsAccountNumber"] is None


def test_direct_run_key_is_deterministic_and_content_bound() -> None:
    first = build_direct_run_body("pqc", _result(), metadata={"a": 1, "b": 2})
    again = build_direct_run_body("pqc", _result(), metadata={"b": 2, "a": 1})
    other = build_direct_run_body("security", _result())

    assert first["runKey"] == again["runKey"]
    assert first["runKey"] != other["runKey"]


def test_direct_body_rejects_unknown_mode() -> None:
    with pytest.raises(SecmanIntegrationError):
        build_direct_run_body("active", _result())


def test_scanner_bound_body_gains_additive_pqc_block() -> None:
    subject = IntegrationSubject(2, 1, 3, "www.example.com", "https://www.example.com/")
    body = build_run_body(1, subject, _result())
    assert body["pqc"]["status"] == "CLASSICAL_ONLY"
    assert "pqc" not in build_run_body(1, subject, _result(pqc=None))


def _client(handler) -> IntegrationClient:
    client = IntegrationClient("https://secman.example", "token")
    client._client = httpx.Client(  # type: ignore[reportPrivateUsage]
        base_url="https://secman.example",
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
    )
    return client


def test_submit_direct_run_posts_to_direct_endpoint_and_parses_ack() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"runId": 1, "assetId": 34, "assetCreated": True})

    with _client(handler) as client:
        ack = client.submit_direct_run({"mode": "pqc"})

    assert ack["assetCreated"] is True
    assert (seen[0].method, seen[0].url.path) == ("POST", "/api/integrations/v1/direct-runs")


@pytest.mark.parametrize(
    ("status", "retryable"), [(400, False), (403, False), (404, False), (409, False), (503, True)]
)
def test_submit_direct_run_classifies_errors(status: int, retryable: bool) -> None:
    client = _client(lambda _r: httpx.Response(status, text="secret detail"))
    with client, pytest.raises(SecmanIntegrationError) as error:
        client.submit_direct_run({})
    assert error.value.retryable is retryable
    assert "secret" not in str(error.value)


def test_submit_direct_run_rejects_ack_without_run_id() -> None:
    client = _client(lambda _r: httpx.Response(200, json={"ok": True}))
    with client, pytest.raises(SecmanIntegrationError):
        client.submit_direct_run({})
