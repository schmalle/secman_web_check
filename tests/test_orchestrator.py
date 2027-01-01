import socket
from datetime import UTC, datetime

import pytest

from secman_web_check.agent import AgentOptions
from secman_web_check.config import ScannerConfig
from secman_web_check.crawler import CrawlOptions
from secman_web_check.http import CollectionError, HttpRequest, HttpResponseEvidence
from secman_web_check.models import (
    PqcObservation,
    PqcStatus,
    Reachability,
    TargetResult,
    TargetStatus,
)
from secman_web_check.orchestrator import scan_all, scan_target
from secman_web_check.targets import normalize_target
from secman_web_check.tls import TlsEvidence


def test_batch_preserves_input_order_and_isolates_failure(monkeypatch):
    targets = (normalize_target("https://bad.example"), normalize_target("https://good.example"))

    def fake_scan(target, _config, **_options):
        if target.host == "bad.example":
            raise RuntimeError("secret upstream detail")
        now = datetime.now(UTC)
        return TargetResult(target, TargetStatus.SUCCESS, started_at=now, completed_at=now)

    monkeypatch.setattr("secman_web_check.orchestrator._bounded_scan_target", fake_scan)
    run = scan_all(targets, ScannerConfig(concurrency=2))
    assert [result.target.host for result in run.targets] == ["bad.example", "good.example"]
    assert [result.status for result in run.targets] == [TargetStatus.FAILED, TargetStatus.SUCCESS]
    assert "secret" not in repr(run)


def test_progress_callback_reports_every_target_once_including_failures(monkeypatch):
    targets = (
        normalize_target("https://bad.example"),
        normalize_target("https://good.example"),
        normalize_target("https://also-good.example"),
    )

    def fake_scan(target, _config, **_options):
        if target.host == "bad.example":
            raise RuntimeError("boom")
        now = datetime.now(UTC)
        return TargetResult(target, TargetStatus.SUCCESS, started_at=now, completed_at=now)

    monkeypatch.setattr("secman_web_check.orchestrator._bounded_scan_target", fake_scan)
    events = []
    run = scan_all(
        targets,
        ScannerConfig(concurrency=2),
        progress=lambda completed, total, result: events.append((completed, total, result)),
    )
    assert [completed for completed, _total, _result in events] == [1, 2, 3]
    assert {total for _completed, total, _result in events} == {3}
    assert {result.target.host for _completed, _total, result in events} == {
        "bad.example",
        "good.example",
        "also-good.example",
    }
    assert {result.status for _completed, _total, result in events} == {
        TargetStatus.FAILED,
        TargetStatus.SUCCESS,
    }
    assert len(run.targets) == 3


class FakeCollector:
    def __init__(self, body, status=200):
        self.body = body
        self.status = status

    def with_max_body_bytes(self, _max_body_bytes):
        return self

    def collect(self, target, method="GET", headers=None):
        return (
            HttpResponseEvidence(
                request=HttpRequest("GET", target.url),
                status_code=self.status,
                headers=(),
                body=self.body,
                truncated=False,
                elapsed_seconds=0.0,
            ),
        )


class FakeTlsScanner:
    def scan(self, _target):
        return TlsEvidence(True), ()


def run_scan(body, status=200):
    return scan_target(
        normalize_target("https://api.example.com/prod"),
        ScannerConfig(),
        collector=FakeCollector(body, status),
        tls_scanner=FakeTlsScanner(),
    )


def test_api_gateway_marker_url_is_noted_as_authenticated():
    body = b'{"message":"Missing Authentication Token"}'
    result = run_scan(body, status=403)
    assert result.exposure.reachability is Reachability.AUTHENTICATED
    assert result.exposure.http_status == 403
    assert result.exposure.body_length == len(body)


@pytest.mark.parametrize(
    "body",
    [
        b'{"message":"Missing Authentication Token"}\n',
        b'  {"message":"Missing Authentication Token"}  ',
    ],
)
def test_marker_match_ignores_surrounding_whitespace(body):
    assert run_scan(body, status=403).exposure.reachability is Reachability.AUTHENTICATED


@pytest.mark.parametrize(
    "body",
    [
        b'{"message":"Missing Authentication Token","extra":1}',
        b'{"Message":"Missing Authentication Token"}',
        b'{ "message": "Missing Authentication Token" }',
        b"ok",
    ],
)
def test_non_exact_bodies_stay_reachable_and_record_body_length(body):
    result = run_scan(body)
    assert result.exposure.reachability is Reachability.REACHABLE
    assert result.exposure.body_length == len(body)


def test_failed_collection_has_unknown_reachability_and_no_body_length():
    class FailingCollector:
        def collect(self, target, method="GET", headers=None):
            raise CollectionError("HTTP collection failed")

    result = scan_target(
        normalize_target("https://down.example"),
        ScannerConfig(),
        collector=FailingCollector(),
        tls_scanner=FakeTlsScanner(),
    )
    assert result.status is TargetStatus.FAILED
    assert result.exposure.reachability is Reachability.UNKNOWN
    assert result.exposure.body_length is None


def test_crawl_budget_marks_target_partial_and_inventory_incomplete():
    class CrawlCollector:
        def with_allowed_origins(self, _origins):
            return self

        def with_max_body_bytes(self, _limit):
            return self

        def with_max_redirects(self, _limit):
            return self

        def collect(self, target, method="GET", headers=None):
            body = b'<a href="/one">one</a><a href="/two">two</a>'
            if target.url.endswith("security.txt"):
                return (
                    HttpResponseEvidence(HttpRequest("GET", target.url), 404, (), b"", False, 0.01),
                )
            return (
                HttpResponseEvidence(
                    HttpRequest("GET", target.url),
                    200,
                    (("content-type", "text/html"),),
                    body if target.url.endswith("/") else b"",
                    False,
                    0.01,
                ),
            )

    result = scan_target(
        normalize_target("https://example.com/"),
        ScannerConfig(),
        collector=CrawlCollector(),
        tls_scanner=FakeTlsScanner(),
        crawl_options=CrawlOptions(max_pages=2),
    )

    assert result.status is TargetStatus.PARTIAL
    assert not result.complete
    assert not result.inventory_complete
    assert result.coverage.pages_scanned == 2
    assert result.coverage.pages == ("https://example.com/", "https://example.com/one")


def test_cross_origin_redirect_skips_optional_probes(monkeypatch):
    class RedirectCollector:
        def with_max_body_bytes(self, _limit):
            return self

        def collect(self, target, method="GET", headers=None):
            url = (
                target.url
                if target.url.endswith("security.txt")
                else "https://destination.example/"
            )
            return (HttpResponseEvidence(HttpRequest("GET", url), 200, (), b"", False, 0.01),)

    def unexpected(*_args, **_kwargs):
        raise AssertionError("optional probe crossed redirect boundary")

    monkeypatch.setattr("secman_web_check.orchestrator.discover_paths", unexpected)
    monkeypatch.setattr("secman_web_check.orchestrator.scan_with_external", unexpected)
    monkeypatch.setattr("secman_web_check.orchestrator.run_agent", unexpected)
    result = scan_target(
        normalize_target("https://source.example/"),
        ScannerConfig(active=True),
        collector=RedirectCollector(),
        tls_scanner=FakeTlsScanner(),
        dirbuster=True,
        external_scanners=("nuclei",),
        agent_options=AgentOptions("test-key", "test-model"),
    )

    assert result.status is TargetStatus.PARTIAL
    assert "Optional probes skipped after cross-origin redirect" in result.errors
    assert not result.coverage.agent_complete


def test_outer_target_deadline_terminates_worker_before_scan_can_stall():
    from time import monotonic

    from secman_web_check.orchestrator import _bounded_scan_target

    started = monotonic()
    result = _bounded_scan_target(
        normalize_target("https://example.com"), ScannerConfig(target_timeout_seconds=0.001)
    )
    assert monotonic() - started < 3
    assert result.status == TargetStatus.FAILED
    assert not result.complete
    assert result.errors == ("Target deadline exceeded",)


def test_outer_target_worker_preserves_sanitized_denied_target_result():
    from secman_web_check.orchestrator import _bounded_scan_target

    result = _bounded_scan_target(normalize_target("http://127.0.0.1"), ScannerConfig())
    assert result.status == TargetStatus.FAILED
    assert not result.complete
    assert "address was denied" in result.errors[0]


class RedirectedCollector(FakeCollector):
    def __init__(self, final_url):
        super().__init__(b"<html></html>")
        self.final_url = final_url

    def collect(self, target, method="GET", headers=None):
        (evidence,) = super().collect(target, method, headers)
        return (
            HttpResponseEvidence(
                request=HttpRequest("GET", self.final_url),
                status_code=200,
                headers=(),
                body=evidence.body,
                truncated=False,
                elapsed_seconds=0.0,
            ),
        )


class RecordingTlsScanner:
    def __init__(self):
        self.hosts = []

    def scan(self, target):
        self.hosts.append((target.scheme, target.host))
        return TlsEvidence(True), ()


@pytest.mark.parametrize(
    ("configured", "final", "expected"),
    [
        (
            "https://app.example.com/",
            "https://login.idp.example.net/authorize",
            ("https", "app.example.com"),
        ),
        ("http://app.example.com/", "https://app.example.com/home", ("https", "app.example.com")),
    ],
)
def test_tls_inventory_never_leaves_the_configured_host(configured, final, expected):
    tls = RecordingTlsScanner()
    scan_target(
        normalize_target(configured),
        ScannerConfig(),
        collector=RedirectedCollector(final),
        tls_scanner=tls,
    )
    assert tls.hosts == [expected]


def _redirected(target, final_url):
    from secman_web_check.models import ExposureObservation

    now = datetime.now(UTC)
    return TargetResult(
        target,
        TargetStatus.SUCCESS,
        exposure=ExposureObservation(
            configured_url=target.url,
            effective_url=final_url,
            reachability=Reachability.REACHABLE,
            http_status=200,
            redirect_count=1,
        ),
        started_at=now,
        completed_at=now,
    )


def test_external_redirect_destinations_are_scanned_once_per_run(monkeypatch):
    targets = (
        normalize_target("https://www.a.example"),
        normalize_target("https://shop.a.example"),
        normalize_target("https://own.a.example"),
        normalize_target("https://listed.c.example"),
    )
    finals = {
        "www.a.example": "https://login.b.example/authorize?state=1",
        "shop.a.example": "https://login.b.example/other",
        "own.a.example": "https://own.a.example/home",
        "listed.c.example": "https://www.a.example/",
        "login.b.example": "https://login.b.example/",
    }
    scanned = []

    def fake_scan(target, _config, **_options):
        scanned.append(target.url)
        return _redirected(target, finals[target.host])

    monkeypatch.setattr("secman_web_check.orchestrator._bounded_scan_target", fake_scan)
    events = []
    run = scan_all(
        targets,
        ScannerConfig(concurrency=2),
        progress=lambda done, total, _result: events.append((done, total)),
        follow_external_redirects=True,
    )
    assert scanned.count("https://login.b.example/") == 1
    assert len(scanned) == 5
    assert [result.target.host for result in run.targets][-1] == "login.b.example"
    assert events[-1] == (5, 5)


def test_external_redirects_are_not_followed_unless_requested(monkeypatch):
    target = normalize_target("https://www.a.example")
    monkeypatch.setattr(
        "secman_web_check.orchestrator._bounded_scan_target",
        lambda t, _c, **_o: _redirected(t, "https://login.b.example/"),
    )
    run = scan_all((target,), ScannerConfig(concurrency=1))
    assert [result.target.host for result in run.targets] == ["www.a.example"]


def test_worker_drops_a_result_the_parent_no_longer_waits_for(monkeypatch):
    from secman_web_check.orchestrator import _target_worker

    class ClosedPipe:
        closed = False

        def send(self, _value):
            raise BrokenPipeError(32, "Broken pipe")

        def close(self):
            self.closed = True

    monkeypatch.setattr(
        "secman_web_check.orchestrator.scan_target",
        lambda target, _config, **_options: _redirected(target, target.url),
    )
    monkeypatch.setattr("secman_web_check.orchestrator.os.setsid", lambda: None)
    pipe = ClosedPipe()
    _target_worker(pipe, normalize_target("https://www.a.example"), ScannerConfig(), {})
    assert pipe.closed


@pytest.mark.parametrize(
    ("content_type", "reported"),
    [("text/html", False), ("text/plain; charset=utf-8", True)],
)
def test_only_an_oversized_plain_text_security_txt_is_a_target_error(content_type, reported):
    class SecurityTxtCollector:
        def with_max_body_bytes(self, _limit):
            return self

        def collect(self, target, method="GET", headers=None):
            oversized = target.url.endswith("security.txt")
            return (
                HttpResponseEvidence(
                    HttpRequest("GET", target.url),
                    200,
                    (("content-type", content_type if oversized else "text/html"),),
                    b"<html></html>",
                    oversized,
                    0.01,
                ),
            )

    result = scan_target(
        normalize_target("https://example.com/"),
        ScannerConfig(),
        collector=SecurityTxtCollector(),
        tls_scanner=FakeTlsScanner(),
    )
    assert ("security.txt exceeded the configured limit" in result.errors) is reported


def test_an_unresolvable_hostname_is_reported_as_a_dns_failure():
    import socket

    from secman_web_check.http import HttpCollector

    def nxdomain(*_args, **_kwargs):
        raise socket.gaierror(socket.EAI_NONAME, "nodename nor servname provided")

    result = scan_target(
        normalize_target("https://stale.example"),
        ScannerConfig(),
        collector=HttpCollector(ScannerConfig(), resolver=nxdomain),
        tls_scanner=FakeTlsScanner(),
    )
    assert result.status is TargetStatus.FAILED
    assert result.errors == ("Target hostname did not resolve in DNS",)


class PqcTlsScanner:
    def __init__(self, observation):
        self.observation = observation

    def scan(self, target):
        from secman_web_check.tls import pqc_findings

        return TlsEvidence(True, pqc=self.observation), pqc_findings(target, self.observation)


@pytest.mark.parametrize(
    ("status", "complete"),
    [(PqcStatus.CLASSICAL_ONLY, True), (PqcStatus.INCONCLUSIVE, False)],
)
def test_inconclusive_pqc_probe_blocks_resolution_by_absence(status, complete):
    observation = PqcObservation(status, "192.0.2.1", reason="timeout")
    result = scan_target(
        normalize_target("https://api.example.com/"),
        ScannerConfig(),
        collector=FakeCollector(b"<html></html>"),
        tls_scanner=PqcTlsScanner(observation),
    )
    assert result.pqc == observation
    # SecMan delivery resolves absent findings only for complete targets.
    assert result.complete is complete
    assert ("Post-quantum TLS probe inconclusive: timeout" in result.errors) is not complete
    states = {item.check_id: item.state for item in result.coverage.executions}
    expected = "executed-positive" if complete else "failed"
    assert states["WEB-TLS-PQC-KEX-MISSING"] == expected


class ReadinessOnlyTlsScanner:
    def __init__(self, observation):
        self.observation = observation

    def probe_readiness(self, _target):
        return self.observation

    def scan(self, _target):  # pragma: no cover - the PQC-only path must never run SSLyze
        raise AssertionError("full TLS scan must not run in PQC-only mode")


@pytest.mark.parametrize(
    ("status", "rule", "target_status"),
    [
        (PqcStatus.PQ_PREFERRED, None, TargetStatus.SUCCESS),
        (PqcStatus.CLASSICAL_ONLY, "WEB-TLS-PQC-KEX-MISSING", TargetStatus.SUCCESS),
        (PqcStatus.INCONCLUSIVE, None, TargetStatus.PARTIAL),
    ],
)
def test_pqc_only_scan_runs_only_the_readiness_probe(status, rule, target_status):
    from secman_web_check.orchestrator import scan_pqc_target

    observation = PqcObservation(
        status,
        "192.0.2.1",
        pq_group="X25519MLKEM768",
        preferred_group="X25519MLKEM768",
        reason="timeout",
    )
    result = scan_pqc_target(
        normalize_target("https://api.example.com/"),
        ScannerConfig(),
        tls_scanner=ReadinessOnlyTlsScanner(observation),
    )
    assert result.pqc == observation
    assert result.status is target_status
    assert [item.rule_id for item in result.findings] == ([rule] if rule else [])
    # Only two rules ran, so the result must never resolve other findings by absence.
    assert result.complete is False
    assert {item.check_id for item in result.coverage.executions} == {
        "WEB-TLS-PQC-KEX-MISSING",
        "WEB-TLS-PQC-KEX-NOT-PREFERRED",
    }


def test_pqc_only_scan_rejects_plain_http_and_denied_addresses():
    from secman_web_check.orchestrator import scan_pqc_target
    from secman_web_check.targets import AddressDenied

    http = scan_pqc_target(normalize_target("http://example.com/"), ScannerConfig())
    assert http.status is TargetStatus.FAILED
    assert http.errors == ("Post-quantum TLS readiness requires an HTTPS target",)

    class Denied:
        def probe_readiness(self, _target):
            raise AddressDenied("target example.com resolved to a denied address")

    denied = scan_pqc_target(
        normalize_target("https://example.com/"), ScannerConfig(), tls_scanner=Denied()
    )
    assert denied.status is TargetStatus.FAILED
    assert denied.errors == ("Post-quantum TLS probe failed or target address was denied",)

    class Unresolved:
        def probe_readiness(self, _target):
            raise socket.gaierror("no such host")

    unresolved = scan_pqc_target(
        normalize_target("https://example.com/"), ScannerConfig(), tls_scanner=Unresolved()
    )
    assert unresolved.errors == ("Target hostname did not resolve in DNS",)


def test_pqc_only_batch_uses_the_pqc_worker_and_profile(monkeypatch):
    seen = []

    def fake_bounded(target, _config, **options):
        seen.append(options.get("_operation"))
        return TargetResult(target, TargetStatus.SUCCESS)

    monkeypatch.setattr("secman_web_check.orchestrator._bounded_scan_target", fake_bounded)
    run = scan_all((normalize_target("https://example.com"),), ScannerConfig(), pqc_only=True)
    assert seen == ["pqc"]
    assert run.profile == "pqc-only"
