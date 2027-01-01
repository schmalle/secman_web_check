"""Login failures, queue capacity, screenshot size, unreadable hosts and host exclusion."""

import asyncio
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from test_contract_v2 import URL, _document, _Server, _target
from test_http import FakeBackend, make_collector, response
from test_recurring import _rows, _run, _SecMan

from secman_web_check import integration_outbox
from secman_web_check.config import ScannerConfig
from secman_web_check.delivery import _target_body, deliver, direct_templates, synchronize
from secman_web_check.integration_outbox import DeliveryError, Outbox
from secman_web_check.models import ScanRun
from secman_web_check.orchestrator import scan_target
from secman_web_check.reports.json_report import run_document
from secman_web_check.secman import IntegrationClient, LoginError
from secman_web_check.targets import normalize_target
from secman_web_check.tls import TlsEvidence
from secman_web_check.visual import _jpeg_copy
from secman_web_check.wire import MAX_SCREENSHOT_BYTES, attach


def _mock_login(monkeypatch, handler) -> None:
    monkeypatch.setattr(
        IntegrationClient,
        "_open",
        staticmethod(
            lambda base_url, headers=None: httpx.Client(
                base_url=base_url, transport=httpx.MockTransport(handler)
            )
        ),
    )


@pytest.mark.parametrize(
    ("status", "retryable"), [(408, True), (429, True), (503, True), (401, False)]
)
def test_login_status_decides_whether_a_retry_makes_sense(monkeypatch, status, retryable):
    _mock_login(monkeypatch, lambda _: httpx.Response(status, headers={"Retry-After": "120"}))

    with pytest.raises(LoginError) as raised:
        IntegrationClient.login(URL, "user", "password")

    assert raised.value.retryable is retryable
    assert raised.value.retry_after == 120


def _queue_env(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SECMAN_URL", URL)
    monkeypatch.setenv("SECMAN_WEB_CHECK_OUTBOX", str(tmp_path / "queue"))


def _records(count: int) -> list[dict]:
    targets = (_target(f"https://h{i}.example.com/") for i in range(count))
    return direct_templates(_document(*targets), "security")


@pytest.mark.parametrize(("retryable", "state"), [(True, "pending"), (False, "blocked")])
def test_a_failed_login_is_not_repeated_for_other_records(monkeypatch, tmp_path, retryable, state):
    _queue_env(monkeypatch, tmp_path)
    logins: list[int] = []

    def factory():
        logins.append(1)
        raise LoginError("SecMan login failed", retryable)

    assert deliver(_records(120), factory) == [state] * 120
    assert len(logins) == 1


def test_a_failed_session_renewal_is_not_repeated_for_other_records(monkeypatch, tmp_path):
    _queue_env(monkeypatch, tmp_path)
    submitted: list[int] = []

    class Client(_Server):
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def submit_direct_run(self, body):
            submitted.append(1)
            raise LoginError("SecMan login failed with HTTP 401")

    assert deliver(_records(3), lambda: Client(2)) == ["blocked"] * 3
    assert len(submitted) == 1


class _LoginFailsAfterListing(_SecMan):
    logins = 0

    def __call__(self):
        self.logins += 1
        if self.logins > 1:  # the first login lists the targets
            raise LoginError("SecMan login failed with HTTP 401")
        return self


def test_login_failure_ends_a_recurring_run_early(monkeypatch, tmp_path):
    secman = _LoginFailsAfterListing(_rows(120))

    result, batches = _run(monkeypatch, tmp_path, secman)

    assert result.exit_code == 2, result.output
    assert batches == [50]
    assert secman.logins == 2
    assert "SecMan is unreachable" in result.output
    assert "HTTP 401" in result.output


def _direct(number: int) -> dict:
    url = "https://a.example.com/"
    return {"kind": "direct", "mode": "pqc", "url": url, "body": {"targetUrl": url, "n": number}}


def _reject(body):
    raise DeliveryError("http_400")


def _lost_answer(body):
    raise DeliveryError("timeout", True)


def test_a_queue_full_of_blocked_records_recovers(monkeypatch, tmp_path):
    monkeypatch.setattr(integration_outbox, "_MAX_UNDELIVERED", 1)
    queue = Outbox(tmp_path / "queue")
    old = queue.enqueue(URL, _direct(1))
    queue.retry(URL, lambda item: item["body"], _reject)

    new = queue.enqueue(URL, _direct(2), supersede=True)

    assert queue.states([old, new]) == {new: "pending"}
    queue.close()


def test_a_full_queue_keeps_every_deliverable_record(monkeypatch, tmp_path):
    monkeypatch.setattr(integration_outbox, "_MAX_UNDELIVERED", 1)
    queue = Outbox(tmp_path / "queue")
    sent = queue.enqueue(URL, _direct(1))
    queue.retry(URL, lambda item: item["body"], _lost_answer)

    with pytest.raises(ValueError, match="capacity"):
        queue.enqueue(URL, _direct(2), supersede=True)

    assert queue.states([sent]) == {sent: "pending"}
    queue.close()


def test_stored_asset_id_payload_waits_for_a_contract_2_server(monkeypatch, tmp_path):
    _queue_env(monkeypatch, tmp_path)
    sent: list[dict] = []

    class Client(_Server):
        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def contract_version(self):
            return self.version

        def submit_direct_run(self, body):
            sent.append(body)
            raise DeliveryError("timeout", True)

    record = _records(1)[0]
    record["body"]["assetId"] = 7
    deliver([record], lambda: Client(2))  # stores the payload, answer lost

    queue = Outbox(tmp_path / "queue")
    rows = synchronize(queue, lambda: Client(1), resume=True)
    queue.close()

    assert len(sent) == 1
    assert rows[0]["state"] == "pending"
    assert "contract version 2" in rows[0]["error"]


class _Page:
    def __init__(self, sizes: dict[int, int]) -> None:
        self.sizes, self.qualities = sizes, []

    async def screenshot(self, *, path: str, type: str, quality: int, **_area) -> None:
        self.qualities.append(quality)
        Path(path).write_bytes(b"x" * self.sizes[quality])


def test_jpeg_quality_drops_until_the_screenshot_fits(tmp_path):
    big = MAX_SCREENSHOT_BYTES + 1
    page = _Page({60: big, 45: big, 30: 10, 15: 5})

    asyncio.run(_jpeg_copy(page, tmp_path / "shot.jpg", {}))

    assert page.qualities == [60, 45, 30]
    assert MAX_SCREENSHOT_BYTES == 700 * 1024


def test_a_screenshot_that_never_fits_is_left_out_and_noted(tmp_path):
    shot = tmp_path / "shot.png"
    shot.write_bytes(b"x" * (800 * 1024))
    shot.with_suffix(".jpg").write_bytes(b"x" * (800 * 1024))
    target = _target()
    body = _target_body(_document(target), target, "visual", allow_resolution=False)

    attach(body, target, shot)

    assert "screenshots" not in body
    assert len(body["findings"]) == 1
    assert body["diagnostics"]["errors"] == ["Screenshot omitted: missing or larger than 700 KiB"]


def test_hosts_the_server_cannot_read_are_named_and_not_scanned(monkeypatch, tmp_path):
    rows = [
        *_rows(1),
        {"assetId": 7, "url": "https://a_b.example.com/"},
        {"assetId": 8, "url": "https://b\u00fcro.example.com/"},
    ]
    secman = _SecMan(rows)

    result, batches = _run(monkeypatch, tmp_path, secman)

    assert result.exit_code == 0, result.output
    assert batches == [1]
    assert [body["assetId"] for body in secman.uploads] == [1]
    assert "a_b.example.com" in result.output
    assert "xn--bro-hoa.example.com" in result.output
    assert "Skipped targets: 2" in result.output


class Tls:
    def scan(self, target):
        return TlsEvidence(True), ()


def _excluding(*hosts: str) -> ScannerConfig:
    from secman_web_check.config import Exclusions

    return ScannerConfig(exclusions=Exclusions(frozenset(hosts)))


@pytest.mark.parametrize("path", ["root", "security.txt"])
def test_an_excluded_redirect_destination_is_never_contacted(path):
    moved = response(302, [("Location", "https://other.example.com/")])
    payloads = (moved, response(404)) if path == "root" else (response(404), moved)
    backend = FakeBackend(*payloads)
    config = _excluding("other.example.com")
    collector, resolved = make_collector(backend, exclusions=config.exclusions)

    result = scan_target(
        normalize_target("https://example.com"), config, collector=collector, tls_scanner=Tls()
    )

    assert "other.example.com" not in resolved
    assert not backend.payloads
    assert not any("collection failed" in error for error in result.errors)
    skips = [e for e in result.coverage.executions if e.check_id == "redirect:excluded-host"]
    assert [(e.state, "other.example.com" in e.reason) for e in skips] == [("skipped", True)]
    assert not any("SECURITY-TXT" in f.rule_id for f in result.findings) or path == "root"

    # The same result as it is uploaded: visible, and not counted as an error of the target.
    now = datetime.now(UTC)
    run = ScanRun(run_id="r", targets=(result,), started_at=now, completed_at=now)
    body = direct_templates(run_document(run), "security")[0]["body"]
    assert body["diagnostics"]["coverage"]["checksSkipped"] >= 1
    assert any("other.example.com" in note for note in body["diagnostics"]["errors"])


def test_a_target_with_a_skipped_redirect_resolves_nothing(monkeypatch):
    target = _target(
        coverage={"executions": [{"check_id": "redirect:excluded-host", "state": "skipped"}]},
        exposure={
            "configuredUrl": "https://www.example.com/",
            "effectiveUrl": "https://www.example.com/",
            "reachability": "REACHABLE",
            "httpStatus": 200,
            "redirectCount": 0,
        },
    )
    monkeypatch.setenv("SECMAN_BASELINE_PROFILE_SHA256", "a" * 64)
    monkeypatch.setattr("secman_web_check.delivery._document_hashes", lambda _: ("a" * 64,) * 2)
    document = _document(target) | {"profileHash": "a" * 64, "coverageManifest": {"version": 1}}

    body = _target_body(document, target, "security", allow_resolution=True)

    assert body["completeCoverage"] is False


def test_excluded_hosts_are_handed_to_the_scan(monkeypatch, tmp_path):
    exclude = tmp_path / "exclude.txt"
    exclude.write_text("keep-out.example.com\n")
    seen: list[ScannerConfig] = []

    result, _ = _run(
        monkeypatch,
        tmp_path,
        _SecMan(_rows(1)),
        "--exclude-hosts-file",
        str(exclude),
        configs=seen,
    )

    assert result.exit_code == 0, result.output
    assert seen[0].exclusions.excludes("keep-out.example.com")


def test_a_locked_queue_is_reported_as_a_value_error(tmp_path, monkeypatch):
    import sqlite3

    from secman_web_check.integration_outbox import Outbox

    Outbox(tmp_path / "queue").close()
    connect = sqlite3.connect
    holder = connect(tmp_path / "queue" / "delivery.sqlite", isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    monkeypatch.setattr(sqlite3, "connect", lambda path, timeout: connect(path, timeout=0.05))
    with pytest.raises(ValueError, match="busy"):
        Outbox(tmp_path / "queue")
    holder.close()
