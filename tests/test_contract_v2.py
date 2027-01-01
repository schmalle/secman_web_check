"""Contract version 2: limits, old servers, diagnostics, queue upkeep and certificates."""

import hashlib
import json
import socket
import sqlite3
import ssl
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from secman_web_check.delivery import deliver, direct_templates, prepare
from secman_web_check.integration_outbox import DeliveryError, Outbox, canonical
from secman_web_check.models import PqcObservation, PqcStatus
from secman_web_check.secman import IntegrationClient, SecmanIntegrationError
from secman_web_check.targets import normalize_target
from secman_web_check.tls import TlsScanner
from secman_web_check.wire import MAX_BODY_BYTES, diagnostics, fit

URL = "https://secman.example.test"


def _target(url: str = "https://www.example.com/", findings: int = 1, **extra) -> dict:
    return {
        "url": url,
        "status": "SUCCESS",
        "complete": True,
        "inventoryComplete": True,
        "startedAt": "2027-01-01T10:00:00Z",
        "completedAt": "2027-01-01T10:00:05Z",
        "findings": [
            {
                "ruleId": "WEB-RULE",
                "externalId": f"WEB-RULE:{index:04d}",
                "severity": "HIGH" if index == findings - 1 else "LOW",
                "title": "t",
                "validationStatus": "deterministic",
                "engine": "secman-web-check",
            }
            for index in range(findings)
        ],
        **extra,
    }


def _document(*targets: dict) -> dict:
    return {"schemaVersion": "1.3", "profile": "security:passive", "targets": list(targets)}


class _Server:
    def __init__(self, version: int | None) -> None:
        self.version = version

    def capabilities(self):
        return None if self.version is None else {"contractVersion": self.version}


@pytest.mark.parametrize("version", [None, 1])
def test_old_server_gets_the_old_body_and_run_key(version: int | None) -> None:
    item = direct_templates(_document(_target()), "security")[0]

    body = prepare(_Server(version), item)

    assert not {"diagnostics", "screenshots", "assetId"} & set(body)
    assert "ruleId" not in body["findings"][0] and "detectedBy" not in body["findings"][0]
    content = {key: value for key, value in body.items() if key != "runKey"}
    digest = hashlib.sha256(canonical(content).encode()).hexdigest()
    assert body["runKey"] == "secman-web-check-direct-v1:" + digest
    assert prepare(_Server(2), item) == item["body"]


def test_asset_id_is_never_dropped_for_an_old_server() -> None:
    item = direct_templates(_document(_target(secmanAssetId=7)), "pqc")[0]

    with pytest.raises(DeliveryError, match="contract_version_2_required"):
        prepare(_Server(1), item)


def test_over_the_record_limit_lowest_severities_are_cut() -> None:
    body = direct_templates(_document(_target(findings=502)), "security")[0]["body"]

    assert len(body["findings"]) == 500
    assert body["status"] == "PARTIAL" and body["completeCoverage"] is False
    assert body["diagnostics"]["truncatedFindings"] == 2
    assert any(f["severity"] == "HIGH" for f in body["findings"])


def test_over_the_budget_screenshots_go_first() -> None:
    body = {
        "status": "SUCCESS",
        "completeCoverage": True,
        "screenshots": [{"base64": "A" * MAX_BODY_BYTES}],
        "findings": [{"externalId": "a", "severity": "LOW"}],
        "diagnostics": {"errors": []},
    }

    fit(body)

    assert "screenshots" not in body and len(body["findings"]) == 1
    assert body["status"] == "SUCCESS"


def test_diagnostics_keep_host_names_and_counts_only() -> None:
    result = diagnostics(
        _target(
            errors=[
                "failed https://user@host.example.com/a/b?token=secret#x and /p?key=secret",
                "Illegal header value b'Bearer secret'",
            ],
            browserNavigationHops=["a.example.com", "https://b.example.com/?q=secret"],
            browserHttp={"statusCode": 302, "redirectHostname": "c.example.com"},
        )
    )

    assert "secret" not in json.dumps(result)
    assert "host.example.com" in result["errors"][0]
    assert result["browser"]["hops"] == ["a.example.com"]
    assert result["browser"]["redirectHost"] == "c.example.com"


def _accept(item):
    return item["body"]


def test_delivery_clears_payloads_and_counts_only_undelivered_rows(tmp_path: Path) -> None:
    queue = Outbox(tmp_path / "queue")
    for number in range(1100):
        queue.enqueue(URL, {"scannerId": 1, "n": number, "body": {"scannerId": 1}})
        queue.retry(
            URL,
            lambda item: dict(item["body"], subjectId=2),
            lambda body: {"id": 1, "scannerId": 1, "subjectId": 2},
        )

    stored = queue.db.execute("SELECT DISTINCT state,template,payload FROM delivery").fetchall()
    assert [tuple(row) for row in stored] == [("delivered", "", None)]
    queue.close()


def test_existing_queue_is_upgraded_and_old_deliveries_are_dropped(tmp_path: Path) -> None:
    directory = tmp_path / "queue"
    directory.mkdir(mode=0o700)
    database = sqlite3.connect(directory / "delivery.sqlite")
    database.execute(
        "CREATE TABLE delivery (id TEXT PRIMARY KEY, destination TEXT NOT NULL, "
        "template TEXT NOT NULL, payload TEXT, state TEXT NOT NULL DEFAULT 'pending', "
        "attempts INTEGER NOT NULL DEFAULT 0, next_attempt REAL NOT NULL DEFAULT 0, error TEXT, "
        "acknowledgement TEXT, created REAL NOT NULL)"
    )
    old = time.time() - 31 * 86400
    for row in (
        ("old", "delivered", old),
        ("new", "delivered", time.time()),
        ("p", "pending", old),
    ):
        database.execute(
            "INSERT INTO delivery(id,destination,template,state,created) VALUES(?,?,'{}',?,?)",
            (row[0], URL, row[1], row[2]),
        )
    database.commit()
    database.close()

    queue = Outbox(directory)

    rows = dict(queue.db.execute("SELECT id,template FROM delivery").fetchall())
    assert rows == {"new": "", "p": "{}"}
    queue.close()


def test_unacknowledged_request_is_replayed_and_blocked_ones_are_superseded(tmp_path: Path) -> None:
    queue = Outbox(tmp_path / "queue")
    item = {"kind": "direct", "mode": "pqc", "url": "https://a.example.com/"}
    first = queue.enqueue(URL, item | {"body": {"targetUrl": item["url"], "n": 1}})

    def unreachable(body):
        raise DeliveryError("timeout", True)

    queue.retry(URL, _accept, unreachable)
    second = queue.enqueue(URL, item | {"body": {"targetUrl": item["url"], "n": 2}}, supersede=True)
    assert set(queue.states([first, second])) == {first, second}

    def rejected(body):
        raise DeliveryError("http_404")

    queue.retry(URL, _accept, rejected, resume=True)
    third = queue.enqueue(URL, item | {"body": {"targetUrl": item["url"], "n": 3}}, supersede=True)
    assert set(queue.states([first, second, third])) == {third}
    queue.close()


def test_purge_removes_quarantined_rows_only(tmp_path: Path) -> None:
    queue = Outbox(tmp_path / "queue")
    key = queue.enqueue(URL, {"scannerId": 1})
    queue.enqueue(URL, {"scannerId": 2})
    queue.db.execute("UPDATE delivery SET state='quarantined' WHERE id=?", (key,))

    assert queue.purge() == 1
    assert len(queue.status()) == 1
    with pytest.raises(ValueError):
        queue.purge(key)
    queue.close()


def test_long_target_lists_are_delivered_in_chunks(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SECMAN_URL", URL)
    monkeypatch.setenv("SECMAN_WEB_CHECK_OUTBOX", str(tmp_path / "queue"))
    sent: list[int] = []

    class Client(_Server):
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def submit_direct_run(self, body):
            sent.append(1)
            return {"runId": 1, "assetId": 1}

    document = _document(*(_target(f"https://h{i}.example.com/") for i in range(1200)))

    assert deliver(direct_templates(document, "security"), lambda: Client(2)) == []
    assert len(sent) == 1200


def _client(handler) -> IntegrationClient:
    client = IntegrationClient(URL, "token")
    client._client = httpx.Client(base_url=URL, transport=httpx.MockTransport(handler))
    return client


def test_scan_targets_are_paged() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        page = int(request.url.params["page"])
        assert request.url.params["mode"] == "pqc"
        return httpx.Response(200, json={"content": [{"assetId": page + 1}], "totalPages": 2})

    assert _client(handler).list_scan_targets("pqc") == [{"assetId": 1}, {"assetId": 2}]


def test_a_failing_capabilities_request_is_not_an_old_server() -> None:
    client = _client(lambda _request: httpx.Response(503))

    with pytest.raises(SecmanIntegrationError) as failure:
        client.contract_version()

    assert failure.value.retryable


def _certificate(directory: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fixture.invalid")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def test_pqc_only_records_certificate_key_and_signature(tmp_path: Path) -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*_certificate(tmp_path))
    listener = socket.create_server(("127.0.0.1", 0))

    def serve() -> None:
        connection, _ = listener.accept()
        try:
            with context.wrap_socket(connection, server_side=True) as tls:
                tls.recv(1)
        except OSError:
            pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    observed = PqcObservation(PqcStatus.CLASSICAL_ONLY, "127.0.0.1")

    def connector(_host, ip, _port, timeout):
        return socket.create_connection((ip, listener.getsockname()[1]), timeout)

    result = TlsScanner()._with_certificate(
        normalize_target("https://fixture.invalid/"), observed, connector
    )

    thread.join(5)
    listener.close()
    assert result.certificate_key == "RSA-2048"
    assert result.certificate_signature == "sha256WithRSAEncryption"
    assert result.status is PqcStatus.CLASSICAL_ONLY


def test_audit_import_adds_typed_fields_only_for_contract_2() -> None:
    from secman_web_check.code_audit import AuditFinding, build_audit_run_body
    from secman_web_check.models import Severity
    from secman_web_check.secman import IntegrationSubject

    finding = AuditFinding(
        "fp", "confirmed", Severity.LOW, 0.9, "t", "d", "r", "m", "src/a.py", None, (), ()
    )
    subject = IntegrationSubject(2, 1, 3, "www.example.com", None)

    def body(typed: bool):
        return build_audit_run_body(
            1, subject, [finding], target_url="https://www.example.com/", typed_fields=typed
        )["findings"][0]

    assert body(True)["validation"] == "CONFIRMED"
    assert "validation" not in body(False)


@pytest.mark.parametrize(
    ("selection", "extra"),
    [
        (None, {}),
        ({}, {}),
        (
            {"awsIps": "only", "includeUnscannable": "true"},
            {"awsIps": "only", "includeUnscannable": "true"},
        ),
    ],
)
def test_scan_target_filters_are_sent_only_when_chosen(selection, extra) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert dict(request.url.params) == {"mode": "pqc", "page": "0", "size": "100", **extra}
        return httpx.Response(200, json={"content": [], "totalPages": 0})

    assert _client(handler).list_scan_targets("pqc", selection=selection) == []


# SecMan leaves an empty list out of the JSON altogether.
@pytest.mark.parametrize(
    "empty",
    [
        {"totalElements": 0, "totalPages": 0},
        {"totalPages": 0},
        {"totalElements": 0, "totalPages": 1},
    ],
)
@pytest.mark.parametrize("listing", ["scan_targets", "subjects"])
def test_a_page_without_content_is_empty_when_it_reports_no_elements(listing, empty) -> None:
    client = _client(lambda _request: httpx.Response(200, json=empty))

    rows = client.list_scan_targets("pqc") if listing == "scan_targets" else client.list_subjects(1)

    assert rows == []


@pytest.mark.parametrize(
    "broken",
    [{"totalElements": 2, "totalPages": 1}, {"totalPages": 1}, {}, {"totalElements": 0}],
)
@pytest.mark.parametrize("listing", ["scan_targets", "subjects"])
def test_missing_content_is_an_error_when_elements_are_reported(listing, broken) -> None:
    client = _client(lambda _request: httpx.Response(200, json=broken))

    with pytest.raises(SecmanIntegrationError, match="invalid response"):
        client.list_scan_targets("pqc") if listing == "scan_targets" else client.list_subjects(1)
