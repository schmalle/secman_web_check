"""--targets-from-secman-assets: selection, refusals, uploads and exit codes."""

from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from secman_web_check.cli import app
from secman_web_check.integration_outbox import DeliveryError
from secman_web_check.models import ScanRun, TargetResult, TargetStatus
from secman_web_check.recurring import load_exclusions
from secman_web_check.secman import IntegrationClient
from secman_web_check.targets import TargetError


class _SecMan:
    def __init__(self, rows, *, version: int = 2, failure: DeliveryError | None = None) -> None:
        self.rows, self.version, self.failure = rows, version, failure
        self.uploads: list[dict] = []
        self.modes: list[str] = []
        self.selections: list[dict] = []

    def __call__(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return None

    def capabilities(self):
        return {"contractVersion": self.version}

    def contract_version(self):
        return self.version

    def list_scan_targets(self, mode, *, selection=None):
        self.modes.append(mode)
        self.selections.append(selection)
        return self.rows

    def submit_direct_run(self, body):
        if self.failure:
            raise self.failure
        self.uploads.append(body)
        return {"runId": 1, "assetId": body["assetId"]}


def _run(
    monkeypatch,
    tmp_path: Path,
    secman: _SecMan,
    *extra: str,
    status: TargetStatus = TargetStatus.SUCCESS,
    configs: list | None = None,
):
    batches: list[int] = []

    def scan_all(targets, config, **_options):
        batches.append(len(targets))
        if configs is not None:
            configs.append(config)
        now = datetime.now(UTC)
        results = tuple(
            TargetResult(item, status, started_at=now, completed_at=now) for item in targets
        )
        return ScanRun(
            run_id=f"run-{len(batches)}",
            targets=results,
            started_at=now,
            completed_at=now,
            profile="pqc-only",
        )

    monkeypatch.setenv("SECMAN_URL", "https://secman.example.test")
    monkeypatch.setenv("SECMAN_WEB_CHECK_OUTBOX", str(tmp_path / "queue"))
    monkeypatch.setattr("secman_web_check.cli.scan_all", scan_all)
    monkeypatch.setattr("secman_web_check.cli._integration_client", secman)
    # Only literal addresses are "resolved" here: no test may touch DNS.
    real = __import__("secman_web_check.recurring").recurring.resolve_allowed

    def resolve(target, policy):
        if target.host.endswith(".example.com"):
            return ("203.0.113.1",)
        return real(target, policy)

    monkeypatch.setattr("secman_web_check.recurring.resolve_allowed", resolve)
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--targets-from-secman-assets",
            "--pqc-only",
            "--push-to-secman",
            "--secman-direct",
            "--output-dir",
            str(tmp_path / "out"),
            "--format",
            "json",
            "--fail-on",
            "none",
            *extra,
        ],
    )
    return result, batches


def _rows(count: int) -> list[dict]:
    return [{"assetId": n, "url": f"https://h{n}.example.com/"} for n in range(1, count + 1)]


def test_assets_are_scanned_in_chunks_and_uploaded_by_id(monkeypatch, tmp_path):
    secman = _SecMan(_rows(120))

    result, batches = _run(monkeypatch, tmp_path, secman)

    assert result.exit_code == 0, result.output
    assert batches == [50, 50, 20]
    assert secman.modes == ["pqc"]
    assert sorted(body["assetId"] for body in secman.uploads) == list(range(1, 121))


def test_refused_target_is_uploaded_as_skipped_and_does_not_change_the_exit_code(
    monkeypatch, tmp_path
):
    secman = _SecMan([*_rows(1), {"assetId": 9, "url": "https://10.0.0.5/"}])

    result, batches = _run(monkeypatch, tmp_path, secman)

    assert result.exit_code == 0, result.output
    assert "Skipped targets: 1" in result.output
    assert batches == [1]
    skipped = next(body for body in secman.uploads if body["assetId"] == 9)
    assert skipped["status"] == "SKIPPED" and skipped["completeCoverage"] is False
    assert skipped["pqc"] is None
    assert "refused address" in skipped["diagnostics"]["errors"][0]


def test_excluded_hosts_are_not_scanned(monkeypatch, tmp_path):
    exclude = tmp_path / "exclude.txt"
    exclude.write_text("# keep out\nh1.example.com\n*.internal.example.com\n")
    rows = [*_rows(2), {"assetId": 3, "url": "https://a.internal.example.com/"}]
    secman = _SecMan(rows)

    result, _ = _run(monkeypatch, tmp_path, secman, "--exclude-hosts-file", str(exclude))

    assert result.exit_code == 0, result.output
    assert [body["assetId"] for body in secman.uploads] == [2]


def test_unreadable_exclude_line_aborts(tmp_path):
    exclude = tmp_path / "exclude.txt"
    exclude.write_text("https://h1.example.com/path\n")

    with pytest.raises(TargetError):
        load_exclusions(exclude)


def test_old_server_is_refused_before_scanning(monkeypatch, tmp_path):
    result, batches = _run(monkeypatch, tmp_path, _SecMan(_rows(1), version=1))

    assert result.exit_code == 2
    assert "contract version 2" in result.output
    assert batches == []


def test_delivery_failure_is_exit_2_and_stops_after_the_first_chunk(monkeypatch, tmp_path):
    secman = _SecMan(_rows(120), failure=DeliveryError("http_503", True))

    result, batches = _run(monkeypatch, tmp_path, secman)

    assert result.exit_code == 2, result.output
    assert batches == [50]


def test_unusable_asset_url_counts_as_skipped(monkeypatch, tmp_path):
    result, _ = _run(monkeypatch, tmp_path, _SecMan([{"assetId": 4, "url": "ftp://x"}]))

    assert result.exit_code == 0, result.output
    assert "Skipped targets: 1" in result.output


@pytest.mark.parametrize(
    ("asset_url", "uploaded_url"),
    [
        ("http://h1.example.com/app", "https://h1.example.com/app"),
        ("http://h1.example.com:80/", "https://h1.example.com/"),
        ("https://h1.example.com/", "https://h1.example.com/"),
        ("https://h1.example.com:8443/", "https://h1.example.com:8443/"),
    ],
)
def test_pqc_mode_checks_the_tls_endpoint_of_an_asset(
    monkeypatch, tmp_path, asset_url, uploaded_url
):
    secman = _SecMan([{"assetId": 5, "url": asset_url}])

    for _ in range(2):  # the server derives the subject from this URL: it must not move
        result, batches = _run(monkeypatch, tmp_path, secman)
        assert result.exit_code == 0, result.output
        assert batches == [1]

    assert [(b["assetId"], b["targetUrl"]) for b in secman.uploads] == [(5, uploaded_url)] * 2


@pytest.mark.parametrize("port", [8080, 443])
def test_http_asset_on_another_port_is_skipped_without_contact(monkeypatch, tmp_path, port):
    secman = _SecMan([{"assetId": 6, "url": f"http://h1.example.com:{port}/"}])

    result, batches = _run(monkeypatch, tmp_path, secman)

    assert result.exit_code == 0, result.output
    assert batches == [0]
    assert "Skipped targets: 1" in result.output
    body = secman.uploads[0]
    assert (body["status"], body["assetId"]) == ("SKIPPED", 6)
    assert body["targetUrl"] == f"http://h1.example.com:{port}/"
    assert "no TLS endpoint" in body["diagnostics"]["errors"][0]


def test_upgraded_http_asset_is_checked_against_the_address_policy(monkeypatch, tmp_path):
    secman = _SecMan([{"assetId": 7, "url": "http://10.0.0.5/"}])

    result, batches = _run(monkeypatch, tmp_path, secman)

    assert result.exit_code == 0, result.output
    assert batches == [0]
    assert secman.uploads[0]["targetUrl"] == "https://10.0.0.5/"
    assert secman.uploads[0]["status"] == "SKIPPED"


def test_skipped_and_failed_targets_exit_3(monkeypatch, tmp_path):
    rows = [*_rows(1), {"assetId": 9, "url": "https://10.0.0.5/"}]
    secman = _SecMan(rows)

    result, _ = _run(monkeypatch, tmp_path, secman, status=TargetStatus.FAILED)

    assert result.exit_code == 3, result.output
    assert "Skipped targets: 1" in result.output
    assert sorted(body["status"] for body in secman.uploads) == ["FAILED", "SKIPPED"]


def test_merged_skipped_results_stay_skipped():
    from secman_web_check.targets import normalize_target
    from secman_web_check.visual import merge_runs

    result = TargetResult(normalize_target("https://h1.example.com/"), TargetStatus.SKIPPED)
    run = ScanRun(run_id="r", targets=(result,))

    assert merge_runs(run, run).targets[0].status is TargetStatus.SKIPPED


def test_new_mode_needs_direct_upload():
    result = CliRunner().invoke(app, ["scan", "--targets-from-secman-assets"])

    assert result.exit_code == 2


@pytest.mark.parametrize("enabled", [True, False])
def test_screenshots_are_uploaded_only_on_request(monkeypatch, tmp_path, enabled):
    from secman_web_check.cli import _push_direct_to_secman
    from secman_web_check.targets import normalize_target

    shot = tmp_path / "0001-h1.example.com.png"
    shot.write_bytes(b"\x89PNG\r\n\x1a\n")
    now = datetime.now(UTC)
    result = TargetResult(
        normalize_target("https://h1.example.com/"),
        TargetStatus.SUCCESS,
        started_at=now,
        completed_at=now,
        screenshot_path=shot,
    )
    run = ScanRun(
        run_id="r", targets=(result,), started_at=now, completed_at=now, profile="visual-capture"
    )
    secman = _SecMan([])
    secman.submit_direct_run = lambda body: secman.uploads.append(body) or {"runId": 1}
    monkeypatch.setenv("SECMAN_URL", "https://secman.example.test")
    monkeypatch.setenv("SECMAN_WEB_CHECK_OUTBOX", str(tmp_path / "queue"))
    monkeypatch.setattr("secman_web_check.cli._integration_client", secman)

    _push_direct_to_secman(run, "visual", allow_resolution=False, screenshots=enabled)

    assert ("screenshots" in secman.uploads[0]) is enabled


def _aws_rows() -> list[dict]:
    """Made-up addresses; nothing is contacted because the scan is replaced."""
    return [
        {"assetId": 1, "url": "https://5.6.7.8/", "kind": "AWS_IP"},
        {"assetId": 2, "url": "https://[2a00:5678::1]/", "kind": "AWS_IP"},
    ]


def test_aws_address_targets_keep_their_literal_urls(monkeypatch, tmp_path):
    secman = _SecMan(_aws_rows())

    result, batches = _run(monkeypatch, tmp_path, secman, "--aws-ips-only")

    assert result.exit_code == 0, result.output
    assert batches == [2]
    assert {body["assetId"]: body["targetUrl"] for body in secman.uploads} == {
        1: "https://5.6.7.8/",
        2: "https://[2a00:5678::1]/",
    }


@pytest.mark.parametrize(
    ("options", "selection"),
    [
        ((), {}),
        (("--aws-ips-only",), {"awsIps": "only"}),
        (("--include-aws-ips",), {"awsIps": "include"}),
        (("--include-nat",), {"includeUnscannable": "true"}),
        (("--aws-ips-only", "--include-nat"), {"awsIps": "only", "includeUnscannable": "true"}),
    ],
)
def test_aws_options_become_scan_target_filters(monkeypatch, tmp_path, options, selection):
    secman = _SecMan(_aws_rows())

    result, _batches = _run(monkeypatch, tmp_path, secman, *options)

    assert result.exit_code == 0, result.output
    assert secman.selections == [selection]


@pytest.mark.parametrize("kind", [None, "WEB"])
def test_aws_only_refuses_other_targets_before_any_contact(monkeypatch, tmp_path, kind):
    other = {"assetId": 3, "url": "https://h3.example.com/"}
    if kind:
        other["kind"] = kind
    secman = _SecMan([*_aws_rows(), other])
    resolved: list[str] = []
    monkeypatch.setattr(
        "secman_web_check.cli.split_skipped",
        lambda *args, **kwargs: resolved.append("resolved"),
    )

    result, batches = _run(monkeypatch, tmp_path, secman, "--aws-ips-only")

    assert result.exit_code == 2, result.output
    assert "Upgrade the SecMan backend" in " ".join(result.output.split())
    assert batches == [] and resolved == [] and secman.uploads == []


def test_old_server_rows_without_kind_are_fine_without_aws_only(monkeypatch, tmp_path):
    result, batches = _run(monkeypatch, tmp_path, _SecMan(_rows(2)), "--include-aws-ips")

    assert result.exit_code == 0, result.output
    assert batches == [2]


@pytest.mark.parametrize(
    "arguments",
    [
        ["--aws-ips-only"],
        ["--include-aws-ips"],
        ["--include-nat"],
        ["--targets-from-secman-assets", "--push-to-secman", "--secman-direct",
         "--aws-ips-only", "--include-aws-ips"],
    ],
)  # fmt: skip
def test_contradictory_aws_options_are_refused(arguments):
    target = [] if "--targets-from-secman-assets" in arguments else ["https://h1.example.com/"]

    result = CliRunner().invoke(app, ["scan", *target, *arguments])

    assert result.exit_code == 2
    assert "--aws-ips-only" in result.output


def test_an_empty_aws_target_list_is_nothing_to_scan(monkeypatch, tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/capabilities"):
            return httpx.Response(200, json={"contractVersion": 2})
        assert request.url.params["awsIps"] == "only"
        return httpx.Response(200, json={"page": 0, "totalElements": 0, "totalPages": 0})

    def client() -> IntegrationClient:
        secman = IntegrationClient("https://secman.example.test", "token")
        secman._client = httpx.Client(
            base_url="https://secman.example.test", transport=httpx.MockTransport(handler)
        )
        return secman

    result, batches = _run(monkeypatch, tmp_path, client, "--aws-ips-only")

    assert result.exit_code == 0, result.output
    assert "Nothing to scan" in result.output
    assert batches == []
