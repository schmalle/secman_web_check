from dataclasses import replace
from datetime import UTC, datetime

import pytest
from typer.testing import CliRunner

from secman_web_check.cli import _push_to_secman, app
from secman_web_check.models import ScanRun, TargetResult, TargetStatus
from secman_web_check.secman import IntegrationSubject
from secman_web_check.targets import normalize_target

runner = CliRunner()


def clean_run(targets, _config, progress=None, **_options):
    now = datetime.now(UTC)
    results = tuple(
        TargetResult(target, TargetStatus.SUCCESS, started_at=now, completed_at=now)
        for target in targets
    )
    if progress is not None:
        for completed, result in enumerate(results, 1):
            progress(completed, len(results), result)
    return ScanRun(
        "00000000-0000-4000-8000-000000000002",
        results,
        now,
        now,
    )


def test_help_documents_safety_and_integration_opt_ins():
    result = runner.invoke(app, ["scan", "--help"])
    assert result.exit_code == 0
    for option in (
        "--active",
        "--allow-private-targets",
        "--store-db",
        "--push-to-secman",
        "--strict",
        "--targets-csv",
        "--targets-from-secman",
        "--dirbuster",
        "--external-scanner",
        "--crawl",
        "--api-spec",
        "--allowed-origin",
        "--ai-agent",
        "--visual-redacted-crops",
        "--javascript-inventory",
        "--llm-review",
        "--llm-prompt",
    ):
        assert option in result.output


def test_scan_help_has_secman_examples_for_each_credential_source():
    result = runner.invoke(app, ["scan", "--help"])
    assert result.exit_code == 0
    for text in (
        "--defer-secman",
        "--env-file",
        "--secret-id",
        "--secman-password-file",
        "SECMAN_URL",
    ):
        assert text in result.output


def test_external_scanner_is_explicit_and_validated():
    result = runner.invoke(app, ["scan", "example.com", "--external-scanner", "unknown"])

    assert result.exit_code == 2
    assert "must be nuclei or nikto" in result.output


def test_ai_agent_requires_active_and_environment_key(monkeypatch):
    without_active = runner.invoke(app, ["scan", "https://example.com", "--ai-agent"])
    assert without_active.exit_code == 2
    assert "--ai-agent requires --active" in without_active.output

    monkeypatch.delenv("SECMAN_AI_API_KEY", raising=False)
    without_key = runner.invoke(app, ["scan", "https://example.com", "--ai-agent", "--active"])
    assert without_key.exit_code == 2
    assert "AI agent requires" in without_key.output


def test_javascript_inventory_is_forwarded_as_explicit_opt_in(monkeypatch, tmp_path):
    calls = []

    def scan_with_options(targets, config, **kwargs):
        calls.append(kwargs)
        return clean_run(targets, config, progress=kwargs.get("progress"))

    monkeypatch.setattr("secman_web_check.cli.scan_all", scan_with_options)
    result = runner.invoke(
        app,
        [
            "scan",
            "example.com",
            "--javascript-inventory",
            "--output-dir",
            str(tmp_path),
            "--fail-on",
            "none",
        ],
    )

    assert result.exit_code == 0, result.output
    assert calls[0]["javascript"] is True


def test_llm_review_requires_key_before_scanning(monkeypatch, tmp_path):
    prompt = tmp_path / "prompt.txt"
    prompt.write_text("custom review prompt", encoding="utf-8")
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.setattr(
        "secman_web_check.cli.scan_all",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("scan ran")),
    )

    result = runner.invoke(
        app,
        ["scan", "example.com", "--llm-review", "--llm-prompt", str(prompt)],
    )

    assert result.exit_code == 2
    assert "OPENROUTER_API_KEY" in result.output


def test_scan_rejects_missing_or_conflicting_target_sources(tmp_path):
    targets = tmp_path / "targets.txt"
    targets.write_text("example.com\n")
    targets_csv = tmp_path / "targets.csv"
    targets_csv.write_text("awsAccountNumber,target\n111122223333,example.com\n")
    assert runner.invoke(app, ["scan"]).exit_code == 2
    assert (
        runner.invoke(app, ["scan", "example.com", "--targets-file", str(targets)]).exit_code == 2
    )
    assert (
        runner.invoke(
            app,
            ["scan", "--targets-file", str(targets), "--targets-csv", str(targets_csv)],
        ).exit_code
        == 2
    )
    assert runner.invoke(app, ["scan", "example.com", "--targets-from-secman"]).exit_code == 2


def test_scan_skips_invalid_target_file_lines_without_strict(monkeypatch, tmp_path):
    targets_file = tmp_path / "targets.txt"
    targets_file.write_text("example.com\nftp://unsupported.example\n")
    scanned = []
    monkeypatch.setattr(
        "secman_web_check.cli.scan_all",
        lambda targets, config, **kwargs: (
            scanned.append(targets) or clean_run(targets, config, **kwargs)
        ),
    )

    result = runner.invoke(
        app,
        [
            "scan",
            "--targets-file",
            str(targets_file),
            "--output-dir",
            str(tmp_path),
            "--fail-on",
            "none",
        ],
    )

    assert result.exit_code == 0, result.output
    assert [target.host for target in scanned[0]] == ["example.com"]
    assert "Skipped invalid target" in result.output
    assert "Security scan: 1 target" in result.output
    assert "[1/1] https://example.com/" in result.output


def test_scan_strict_aborts_on_the_first_invalid_target_file_line(monkeypatch, tmp_path):
    targets_file = tmp_path / "targets.txt"
    targets_file.write_text("example.com\nftp://unsupported.example\n")
    monkeypatch.setattr(
        "secman_web_check.cli.scan_all",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("scan ran")),
    )

    result = runner.invoke(app, ["scan", "--targets-file", str(targets_file), "--strict"])

    assert result.exit_code == 2


def test_scan_can_load_targets_from_secman(monkeypatch, tmp_path):
    loaded = []
    normalized = normalize_target("https://example.com")
    monkeypatch.setenv("SECMAN_SCANNER_ID", "42")
    monkeypatch.setattr(
        "secman_web_check.cli._targets_from_secman",
        lambda scanner_id: loaded.append(scanner_id) or (normalized,),
    )
    monkeypatch.setattr("secman_web_check.cli.scan_all", clean_run)

    result = runner.invoke(
        app,
        [
            "scan",
            "--targets-from-secman",
            "--output-dir",
            str(tmp_path),
            "--fail-on",
            "none",
        ],
    )

    assert result.exit_code == 0, result.output
    assert loaded == [42]


def test_single_target_writes_all_reports_without_network(monkeypatch, tmp_path):
    monkeypatch.setattr("secman_web_check.cli.scan_all", clean_run)
    result = runner.invoke(
        app,
        [
            "scan",
            "example.com",
            "--format",
            "all",
            "--output-dir",
            str(tmp_path),
            "--fail-on",
            "none",
        ],
    )
    assert result.exit_code == 0, result.output
    assert len(list(tmp_path.glob("*.json"))) == 2
    assert len(list(tmp_path.glob("*.html"))) == 1


def test_csv_scan_can_submit_results_directly_to_secman(monkeypatch, tmp_path):
    targets_csv = tmp_path / "targets.csv"
    targets_csv.write_text("awsAccountNumber,target\n111122223333,example.com\n")
    uploads = []
    monkeypatch.setattr("secman_web_check.cli.scan_all", clean_run)
    monkeypatch.setattr(
        "secman_web_check.cli._push_to_secman",
        lambda run, *, active, scanner_id, mode, **kwargs: uploads.append(
            (run, active, scanner_id, mode)
        ),
    )
    monkeypatch.setenv("SECMAN_SCANNER_ID", "42")

    result = runner.invoke(
        app,
        [
            "scan",
            "--targets-csv",
            str(targets_csv),
            "--push-to-secman",
            "--fail-on",
            "none",
        ],
    )

    assert result.exit_code == 0, result.output
    assert uploads[0][0].targets[0].target.aws_account_number == "111122223333"
    assert uploads[0][1] is False
    assert uploads[0][2:] == (42, "security")


def test_extended_upload_requires_separate_scanner_before_scanning(monkeypatch):
    monkeypatch.delenv("SECMAN_EXTENDED_SCANNER_ID", raising=False)
    monkeypatch.setattr(
        "secman_web_check.cli.scan_all",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("scan started")),
    )

    result = runner.invoke(app, ["scan", "https://example.com", "--active", "--push-to-secman"])

    assert result.exit_code == 2
    assert "SECMAN_EXTENDED_SCANNER_ID" in result.output


def test_extended_upload_never_sets_terminal_coverage(monkeypatch, tmp_path):
    uploads = []
    monkeypatch.setenv("SECMAN_EXTENDED_SCANNER_ID", "43")
    monkeypatch.setattr("secman_web_check.cli.scan_all", clean_run)
    monkeypatch.setattr(
        "secman_web_check.cli._push_to_secman",
        lambda run, **kwargs: uploads.append(kwargs),
    )

    result = runner.invoke(
        app,
        [
            "scan",
            "https://example.com",
            "--active",
            "--push-to-secman",
            "--output-dir",
            str(tmp_path),
            "--fail-on",
            "none",
        ],
    )

    assert result.exit_code == 0, result.output
    assert uploads[0]["scanner_id"] == 43
    assert uploads[0]["terminal_coverage"] is False


def test_visual_mode_is_selectable_without_running_security(monkeypatch, tmp_path):
    visual_calls = []
    monkeypatch.setattr(
        "secman_web_check.cli.scan_all",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("security ran")),
    )
    monkeypatch.setattr(
        "secman_web_check.cli.scan_visual_all",
        lambda targets, config, options, **kwargs: (
            visual_calls.append((targets, config, options)) or clean_run(targets, config, **kwargs)
        ),
    )

    result = runner.invoke(
        app,
        [
            "scan",
            "example.com",
            "--scan-mode",
            "visual",
            "--visual-no-ai",
            "--output-dir",
            str(tmp_path),
            "--fail-on",
            "none",
        ],
    )

    assert result.exit_code == 0, result.output
    assert visual_calls[0][2].analyze is False


def test_both_mode_uploads_separate_terminal_snapshots(monkeypatch, tmp_path):
    uploads = []
    monkeypatch.setattr("secman_web_check.cli.scan_all", clean_run)
    monkeypatch.setattr(
        "secman_web_check.cli.scan_visual_all",
        lambda targets, config, _options, **kwargs: clean_run(targets, config, **kwargs),
    )
    monkeypatch.setattr(
        "secman_web_check.cli._push_to_secman",
        lambda run, *, active, scanner_id, mode, **kwargs: uploads.append((scanner_id, mode)),
    )
    monkeypatch.setenv("SECMAN_SECURITY_SCANNER_ID", "41")
    monkeypatch.setenv("SECMAN_VISUAL_SCANNER_ID", "42")

    result = runner.invoke(
        app,
        [
            "scan",
            "example.com",
            "--scan-mode",
            "both",
            "--visual-no-ai",
            "--push-to-secman",
            "--output-dir",
            str(tmp_path),
            "--fail-on",
            "none",
        ],
    )

    assert result.exit_code == 0, result.output
    assert uploads == [(41, "security"), (42, "visual")]


def test_secman_loaded_target_uses_same_asset_binding_for_other_scanner(monkeypatch, tmp_path):
    monkeypatch.setenv("SECMAN_URL", "https://secman.example.test")
    monkeypatch.setenv("SECMAN_WEB_CHECK_OUTBOX", str(tmp_path / "queue"))
    target = replace(
        normalize_target("https://example.com"),
        secman_subject_id=4,
        secman_asset_id=9,
    )
    run = clean_run((target,), None)
    uploads = []

    class Client:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def capabilities(self):
            return None

        def list_subjects(self, scanner_id, **_options):
            assert scanner_id == 42
            return [IntegrationSubject(40, 42, 9, "example.com", "https://example.com/")]

        def submit_run(self, body):
            uploads.append(body)
            return {"id": 1, "scannerId": body["scannerId"], "subjectId": body["subjectId"]}

    monkeypatch.setattr("secman_web_check.cli._integration_client", Client)

    _push_to_secman(run, active=False, scanner_id=42, mode="visual")

    assert uploads[0]["subjectId"] == 40
    assert uploads[0]["completeCoverage"] is False
    _push_to_secman(
        run,
        active=True,
        scanner_id=42,
        mode="security-extended",
        terminal_coverage=False,
    )
    assert uploads[1]["completeCoverage"] is False


def test_explicit_output_dir_without_format_writes_report_files(monkeypatch, tmp_path):
    monkeypatch.setattr("secman_web_check.cli.scan_all", clean_run)
    out = tmp_path / "reports"
    result = runner.invoke(
        app, ["scan", "example.com", "--output-dir", str(out), "--fail-on", "none"]
    )
    assert result.exit_code == 0, result.output
    names = sorted(path.name for path in out.iterdir())
    assert any(name.endswith(".sarif.json") for name in names)
    assert any(name.endswith(".html") for name in names)
    assert any(name.endswith(".csv") for name in names)
    assert any(name.endswith(".json") and not name.endswith(".sarif.json") for name in names)


def test_without_output_dir_or_format_only_the_csv_export_is_written(monkeypatch, tmp_path):
    monkeypatch.setattr("secman_web_check.cli.scan_all", clean_run)
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["scan", "example.com", "--fail-on", "none"])
    assert result.exit_code == 0, result.output
    names = [path.name for path in (tmp_path / "scan-output").iterdir()]
    assert len(names) == 1 and names[0].endswith(".csv")


def test_progress_lines_are_never_wrapped_in_logs(monkeypatch, tmp_path):
    monkeypatch.setattr("secman_web_check.cli.scan_all", clean_run)
    host = "a-very-long-hostname-for-wrapping-checks." + "x" * 60 + ".example"
    result = runner.invoke(app, ["scan", host, "--output-dir", str(tmp_path), "--fail-on", "none"])
    assert result.exit_code == 0, result.output
    progress = [line for line in result.output.splitlines() if line.startswith("[1/1]")]
    assert len(progress) == 1
    assert progress[0].rstrip().endswith("s")
    assert host in progress[0]


def _pqc_run(targets, _config, progress=None, pqc_only=False, **_options):
    from secman_web_check.models import PqcObservation, PqcStatus

    assert pqc_only
    statuses = (PqcStatus.PQ_PREFERRED, PqcStatus.CLASSICAL_ONLY)
    results = tuple(
        TargetResult(
            target,
            TargetStatus.SUCCESS,
            pqc=PqcObservation(status, "192.0.2.1", preferred_group="x25519"),
            complete=False,
        )
        for target, status in zip(targets, statuses, strict=False)
    )
    if progress is not None:
        for completed, result in enumerate(results, 1):
            progress(completed, len(results), result)
    now = datetime.now(UTC)
    return ScanRun("00000000-0000-4000-8000-000000000003", results, now, now, profile="pqc-only")


def test_pqc_only_is_forwarded_and_summary_replaces_the_target_report(monkeypatch, tmp_path):
    monkeypatch.setattr("secman_web_check.cli.scan_all", _pqc_run)
    targets = tmp_path / "targets.txt"
    targets.write_text("a.example\nb.example\n", encoding="utf-8")
    result = runner.invoke(
        app,
        [
            "scan",
            "--targets-file",
            str(targets),
            "--pqc-only",
            "--summary",
            "--pqc-csv",
            str(tmp_path / "pqc.csv"),
            "--output-dir",
            str(tmp_path / "out"),
            "--format",
            "terminal",
            "--fail-on",
            "none",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Scan summary" in result.output
    assert "Post-quantum TLS readiness" in result.output
    assert "Ready" in result.output and "Not ready" in result.output
    # Neither per-target progress lines nor per-target report blocks are printed.
    assert "[1/2]" not in result.output
    assert "HTTP redirect followed" not in result.output
    assert (tmp_path / "pqc.csv").read_text(encoding="utf-8").splitlines() == [
        "target,ok,pqc_status,preferred_group,reason",
        "https://a.example/,yes,PQ_PREFERRED,x25519,",
        "https://b.example/,no,CLASSICAL_ONLY,x25519,",
    ]


@pytest.mark.parametrize(
    "extra",
    [["--active"], ["--crawl"], ["--push-to-secman"], ["--scan-mode", "visual"]],
)
def test_pqc_only_rejects_other_scan_opt_ins_and_secman_upload(extra):
    result = runner.invoke(app, ["scan", "example.com", "--pqc-only", *extra])
    assert result.exit_code == 2
    assert "--pqc-only" in result.output


def _crtsh_names(monkeypatch, *names):
    monkeypatch.setattr(
        "secman_web_check.crtsh.fetch_certificates",
        lambda _domain, client=None: [{"name_value": "\n".join(names)}],
    )


def test_crtsh_is_exclusive_with_other_target_inputs(tmp_path):
    csv = tmp_path / "t.csv"
    csv.write_text("awsAccountNumber,target\n")
    for extra in (["example.com"], ["--targets-csv", str(csv)], ["--targets-from-secman"]):
        result = runner.invoke(app, ["scan", "--targets-from-crtsh", "example.com", *extra])
        assert result.exit_code == 2, extra
        assert "--targets-from-crtsh cannot be combined" in result.output


def test_secman_direct_conflicts_and_requirements(monkeypatch):
    monkeypatch.delenv("SECMAN_DIRECT", raising=False)
    result = runner.invoke(app, ["scan", "example.com", "--secman-direct"])
    assert result.exit_code == 2 and "requires --push-to-secman" in result.output
    result = runner.invoke(
        app, ["scan", "--targets-from-secman", "--push-to-secman", "--secman-direct"]
    )
    assert result.exit_code == 2 and "--targets-from-secman" in result.output


def test_crtsh_discovery_scans_kept_names_and_reports_skips(monkeypatch):
    import ipaddress

    from secman_web_check.targets import AddressDenied

    _crtsh_names(
        monkeypatch, "www.example.com", "internal.example.com", "gone.example.com", "a.example.com"
    )

    def resolve(target, policy):
        if target.host == "internal.example.com":
            raise AddressDenied("denied")
        if target.host == "gone.example.com":
            raise OSError("nxdomain")
        assert not policy.allow_private
        return (str(ipaddress.ip_address("93.184.216.34")),)

    scanned = []

    def capture(targets, config, **options):
        scanned.extend(targets)
        return clean_run(targets, config, **options)

    monkeypatch.setattr("secman_web_check.cli.resolve_allowed", resolve)
    monkeypatch.setattr("secman_web_check.cli.scan_all", capture)

    result = runner.invoke(
        app, ["scan", "--targets-from-crtsh", "example.com", "--fail-on", "none"]
    )

    assert result.exit_code == 0, result.output
    assert [t.url for t in scanned] == ["https://a.example.com/", "https://www.example.com/"]
    assert "internal.example.com" in result.output and "address policy" in result.output
    assert "4 found, 2 kept, 1 unresolvable, 1 blocked" in result.output


def test_crtsh_error_and_empty_result_are_usage_errors(monkeypatch):
    result = runner.invoke(app, ["scan", "--targets-from-crtsh", "not a domain"])
    assert result.exit_code == 2
    _crtsh_names(monkeypatch)
    result = runner.invoke(app, ["scan", "--targets-from-crtsh", "example.com"])
    assert result.exit_code == 2 and "no usable targets" in result.output
    result = runner.invoke(
        app, ["scan", "--targets-from-crtsh", "example.com", "--crtsh-max-targets", "5000"]
    )
    assert result.exit_code == 2


def test_pqc_only_upload_needs_direct_mode():
    result = runner.invoke(app, ["scan", "example.com", "--pqc-only", "--push-to-secman"])
    assert result.exit_code == 2
    assert "--secman-direct" in result.output


def test_direct_upload_needs_no_scanner_ids_and_uses_pqc_mode(monkeypatch):
    for variable in (
        "SECMAN_SCANNER_ID",
        "SECMAN_SECURITY_SCANNER_ID",
        "SECMAN_EXTENDED_SCANNER_ID",
        "SECMAN_VISUAL_SCANNER_ID",
    ):
        monkeypatch.delenv(variable, raising=False)
    uploads = []
    monkeypatch.setattr("secman_web_check.cli.scan_all", clean_run)
    monkeypatch.setattr(
        "secman_web_check.cli._push_direct_to_secman",
        lambda run, mode, **kwargs: uploads.append((run, mode, kwargs)),
    )

    result = runner.invoke(
        app,
        [
            "scan",
            "example.com",
            "--pqc-only",
            "--push-to-secman",
            "--secman-direct",
            "--fail-on",
            "none",
        ],
    )

    assert result.exit_code == 0, result.output
    assert [(mode, kw["allow_resolution"]) for _r, mode, kw in uploads] == [("pqc", True)]


def test_direct_env_var_enables_direct_and_both_mode_sends_separate_runs(monkeypatch, tmp_path):
    monkeypatch.setenv("SECMAN_DIRECT", "1")
    uploads = []
    monkeypatch.setattr("secman_web_check.cli.scan_all", clean_run)
    monkeypatch.setattr(
        "secman_web_check.cli.scan_visual_all",
        lambda targets, config, _options, **kwargs: clean_run(targets, config, **kwargs),
    )
    monkeypatch.setattr(
        "secman_web_check.cli._push_direct_to_secman",
        lambda run, mode, **kwargs: uploads.append(mode),
    )
    monkeypatch.setattr(
        "secman_web_check.cli._push_to_secman",
        lambda *_a, **_k: pytest.fail("scanner-based upload used"),
    )

    result = runner.invoke(
        app,
        [
            "scan",
            "example.com",
            "--scan-mode",
            "both",
            "--visual-no-ai",
            "--push-to-secman",
            "--output-dir",
            str(tmp_path),
            "--fail-on",
            "none",
        ],
    )

    assert result.exit_code == 0, result.output
    assert uploads == ["security", "visual"]


def test_direct_csv_account_number_reaches_the_request_body(monkeypatch, tmp_path):
    csv = tmp_path / "t.csv"
    csv.write_text("awsAccountNumber,target\n111122223333,example.com\n")
    monkeypatch.setenv("SECMAN_URL", "https://secman.example.test")
    monkeypatch.setenv("SECMAN_WEB_CHECK_OUTBOX", str(tmp_path / "queue"))
    sent = []

    class Client:
        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return None

        def capabilities(self):
            return None

        def submit_direct_run(self, body):
            sent.append(body)
            return {"runId": 1, "assetId": 2, "assetCreated": False}

    monkeypatch.setattr("secman_web_check.cli._integration_client", Client)
    monkeypatch.setattr("secman_web_check.cli.scan_all", clean_run)

    result = runner.invoke(
        app,
        [
            "scan",
            "--targets-csv",
            str(csv),
            "--push-to-secman",
            "--secman-direct",
            "--output-dir",
            str(tmp_path / "out"),
            "--fail-on",
            "none",
        ],
    )

    assert result.exit_code == 0, result.output
    assert sent[0]["awsAccountNumber"] == "111122223333"
    assert sent[0]["mode"] == "security"
    assert sent[0]["completeCoverage"] is False  # no approved baseline hash configured


def test_delivery_upload_direct_enqueues_and_retry_posts_to_direct_runs(monkeypatch, tmp_path):
    import json

    from secman_web_check.reports.json_report import run_document

    monkeypatch.setenv("SECMAN_URL", "https://secman.example.test")
    monkeypatch.setenv("SECMAN_WEB_CHECK_OUTBOX", str(tmp_path / "queue"))
    report = tmp_path / "r.json"
    report.write_text(json.dumps(run_document(clean_run((normalize_target("example.com"),), None))))
    sent = []

    class Client:
        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return None

        def capabilities(self):
            return None

        def submit_direct_run(self, body):
            sent.append(body)
            return {"runId": 9, "assetId": 2}

    monkeypatch.setattr("secman_web_check.cli._integration_client", Client)

    deferred = runner.invoke(
        app, ["delivery", "upload", "--report", str(report), "--direct", "--defer"]
    )
    assert deferred.exit_code == 0 and not sent
    retried = runner.invoke(app, ["delivery", "retry"])
    assert retried.exit_code == 0, retried.output
    assert sent[0]["mode"] == "security" and sent[0]["completeCoverage"] is False
    assert json.loads(retried.output)[0]["state"] == "delivered"

    bad = runner.invoke(
        app, ["delivery", "upload", "--report", str(report), "--direct", "--scanner-id", "3"]
    )
    assert bad.exit_code == 2
    bad = runner.invoke(
        app, ["delivery", "upload", "--report", str(report), "--scanner-id", "3", "--mode", "pqc"]
    )
    assert bad.exit_code == 2
