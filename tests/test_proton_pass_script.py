from __future__ import annotations

import os
import subprocess
from pathlib import Path


def _executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


def test_proton_pass_wrapper_resolves_env_and_enables_secman_upload(tmp_path: Path) -> None:
    calls = tmp_path / "calls.txt"
    env_file = tmp_path / "scanner.env"
    env_file.write_text("SECMAN_PASSWORD=pass://Test/SecMan/password\n", encoding="utf-8")
    _executable(
        tmp_path / "pass-cli",
        "#!/usr/bin/env bash\n"
        'printf \'%s\\n\' "$*" > "$CALLS"\n'
        "while [[ $# -gt 0 && $1 != -- ]]; do shift; done\n"
        "shift\n"
        'exec "$@"\n',
    )
    _executable(
        tmp_path / "uv",
        '#!/usr/bin/env bash\nprintf \'uv %s\\n\' "$*" >> "$CALLS"\n',
    )
    script = Path(__file__).parents[1] / "scripts" / "scan-with-proton-pass.sh"
    environment = {
        **os.environ,
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "CALLS": str(calls),
    }

    result = subprocess.run(
        [str(script), "--env-file", str(env_file), "example.com", "--fail-on", "none"],
        capture_output=True,
        text=True,
        check=False,
        env=environment,
    )

    assert result.returncode == 0, result.stderr
    recorded = calls.read_text(encoding="utf-8")
    assert f"run --env-file {env_file} --" in recorded
    assert "secman-web-check scan example.com --fail-on none --push-to-secman" in recorded
    assert "pass://Test/SecMan/password" not in recorded


def test_scan_list_wrapper_maps_pqc_only_and_summary_flags(tmp_path: Path) -> None:
    calls = tmp_path / "calls.txt"
    _executable(tmp_path / "uv", '#!/usr/bin/env bash\nprintf \'%s\\n\' "$*" > "$CALLS"\n')
    targets = tmp_path / "targets.txt"
    targets.write_text("example.com\n", encoding="utf-8")
    script = Path(__file__).parents[1] / "scripts" / "scan-list.sh"
    environment = {
        **os.environ,
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "CALLS": str(calls),
    }

    result = subprocess.run(
        [str(script), "--pqc-only", str(targets), "-summary", "--", "--fail-on", "none"],
        capture_output=True,
        text=True,
        check=False,
        env=environment,
    )

    assert result.returncode == 0, result.stderr
    assert calls.read_text(encoding="utf-8").split() == [
        "run",
        "--locked",
        "--project",
        str(Path(__file__).parents[1]),
        "secman-web-check",
        "scan",
        "--targets-file",
        str(targets),
        "--pqc-only",
        "--summary",
        "--fail-on",
        "none",
    ]


def test_scan_list_wrapper_keeps_caller_directory_for_relative_paths(tmp_path: Path) -> None:
    _executable(
        tmp_path / "uv",
        '#!/usr/bin/env bash\nprintf \'%s\\n%s\\n\' "$PWD" "$*" > "$CALLS"\n',
    )
    (tmp_path / "targets.txt").write_text("example.com\n", encoding="utf-8")
    environment = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "CALLS": "calls.txt"}

    result = subprocess.run(
        [str(Path(__file__).parents[1] / "scripts" / "scan-list.sh"), "targets.txt"],
        capture_output=True,
        text=True,
        check=False,
        env=environment,
        cwd=tmp_path,
    )

    assert result.returncode == 0, result.stderr
    cwd, args = (tmp_path / "calls.txt").read_text(encoding="utf-8").splitlines()
    assert Path(cwd).resolve() == tmp_path.resolve()
    assert "--targets-file targets.txt" in args


def test_scan_list_wrapper_rejects_unknown_wrapper_flags(tmp_path: Path) -> None:
    script = Path(__file__).parents[1] / "scripts" / "scan-list.sh"
    result = subprocess.run(
        [str(script), "--bogus", str(tmp_path)], capture_output=True, text=True, check=False
    )
    assert result.returncode == 2
    assert "usage:" in result.stderr


def test_scan_list_wrapper_reports_missing_target_file(tmp_path: Path) -> None:
    script = Path(__file__).parents[1] / "scripts" / "scan-list.sh"
    missing = tmp_path / "hosts.txt"
    result = subprocess.run(
        [str(script), "--pqc-only", str(missing)], capture_output=True, text=True, check=False
    )
    assert result.returncode == 2
    assert f"target file does not exist or is not readable: {missing}" in result.stderr


SCRIPTS = Path(__file__).parents[1] / "scripts"


def _stub_environment(tmp_path: Path, calls: Path) -> dict[str, str]:
    _executable(
        tmp_path / "uv",
        "#!/usr/bin/env bash\n"
        'printf \'uv %s url=%s scanner=%s password=%s\\n\' "$*" "$SECMAN_URL"'
        ' "$SECMAN_SECURITY_SCANNER_ID" "$SECMAN_PASSWORD" >> "$CALLS"\n',
    )
    return {
        **os.environ,
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "CALLS": str(calls),
        "SECMAN_URL": "",
        "SECMAN_SECURITY_SCANNER_ID": "",
        "SECMAN_PASSWORD": "",
    }


def _run(args: list[str], environment: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, check=False, env=environment)


def test_wrappers_upload_with_command_line_parameters_and_password_file(tmp_path: Path) -> None:
    calls = tmp_path / "calls.txt"
    password = tmp_path / "password"
    password.write_text("file-password\n", encoding="utf-8")
    password.chmod(0o600)
    environment = _stub_environment(tmp_path, calls)

    result = _run(
        [
            str(SCRIPTS / "scan-single.sh"),
            "--secman-url",
            "https://secman.example",
            "--secman-security-scanner-id",
            "41",
            "--secman-password-file",
            str(password),
            "--push-to-secman",
            "example.com",
            "--",
            "--fail-on",
            "none",
        ],
        environment,
    )

    assert result.returncode == 0, result.stderr
    recorded = calls.read_text(encoding="utf-8")
    assert "scan example.com --fail-on none --push-to-secman" in recorded
    assert "url=https://secman.example scanner=41 password=file-password" in recorded
    assert "file-password" not in result.stdout + result.stderr


def test_wrapper_rejects_password_file_readable_by_others(tmp_path: Path) -> None:
    password = tmp_path / "password"
    password.write_text("secret\n", encoding="utf-8")
    password.chmod(0o644)
    targets = tmp_path / "targets.txt"
    targets.write_text("example.com\n", encoding="utf-8")

    result = _run(
        [
            str(SCRIPTS / "scan-list.sh"),
            "--push-to-secman",
            "--secman-password-file",
            str(password),
            str(targets),
        ],
        _stub_environment(tmp_path, tmp_path / "calls.txt"),
    )

    assert result.returncode == 2
    assert "chmod 600" in result.stderr


def test_scan_list_defer_implies_upload_and_forwards_flag(tmp_path: Path) -> None:
    calls = tmp_path / "calls.txt"
    targets = tmp_path / "targets.txt"
    targets.write_text("example.com\n", encoding="utf-8")
    environment = _stub_environment(tmp_path, calls)

    result = _run(
        [
            str(SCRIPTS / "scan-list.sh"),
            "--defer-secman",
            "--secman-url",
            "https://secman.example",
            str(targets),
        ],
        environment,
    )

    assert result.returncode == 0, result.stderr
    assert f"scan --targets-file {targets} --push-to-secman --defer-secman" in calls.read_text(
        encoding="utf-8"
    )


def test_scan_list_proton_pass_env_file_resolves_through_pass_cli(tmp_path: Path) -> None:
    calls = tmp_path / "calls.txt"
    env_file = tmp_path / "scanner.env"
    env_file.write_text("SECMAN_PASSWORD=pass://Test/SecMan/password\n", encoding="utf-8")
    targets = tmp_path / "targets.txt"
    targets.write_text("example.com\n", encoding="utf-8")
    environment = _stub_environment(tmp_path, calls)
    _executable(
        tmp_path / "pass-cli",
        "#!/usr/bin/env bash\n"
        'printf \'pass-cli %s\\n\' "$*" > "$CALLS"\n'
        "while [[ $# -gt 0 && $1 != -- ]]; do shift; done\n"
        "shift\n"
        'exec "$@"\n',
    )

    result = _run(
        [str(SCRIPTS / "scan-list.sh"), "--env-file", str(env_file), str(targets)], environment
    )

    assert result.returncode == 0, result.stderr
    recorded = calls.read_text(encoding="utf-8")
    assert f"pass-cli run --env-file {env_file} --" in recorded
    assert "--push-to-secman" in recorded


def test_scan_single_aws_secret_delegates_to_aws_wrapper(tmp_path: Path) -> None:
    calls = tmp_path / "calls.txt"
    environment = _stub_environment(tmp_path, calls)
    _executable(
        tmp_path / "aws",
        "#!/usr/bin/env bash\n"
        'printf \'aws %s\\n\' "$*" > "$CALLS"\n'
        'printf \'%s\\n\' \'{"SECMAN_URL":"https://secman.example",'
        '"SECMAN_SECURITY_SCANNER_ID":"7","SECMAN_PASSWORD":"aws-password"}\'\n',
    )

    result = _run(
        [
            str(SCRIPTS / "scan-single.sh"),
            "--secret-id",
            "prod/secman/web-check",
            "--region",
            "eu-central-1",
            "--defer-secman",
            "example.com",
        ],
        environment,
    )

    assert result.returncode == 0, result.stderr
    recorded = calls.read_text(encoding="utf-8")
    assert "--secret-id prod/secman/web-check" in recorded
    assert "--region eu-central-1" in recorded
    assert "scan example.com --defer-secman --push-to-secman" in recorded
    assert "url=https://secman.example scanner=7 password=aws-password" in recorded


def test_wrappers_reject_conflicting_secman_sources(tmp_path: Path) -> None:
    env_file = tmp_path / "scanner.env"
    env_file.write_text("X=pass://a/b/c\n", encoding="utf-8")
    conflicts = (
        ["--env-file", str(env_file), "--secret-id", "x"],
        ["--env-file", str(env_file), "--secman-url", "https://secman.example"],
        ["--secman-url", "https://secman.example"],
        ["--region", "eu-central-1"],
    )
    for extra in conflicts:
        result = _run([str(SCRIPTS / "scan-single.sh"), *extra, "example.com"], dict(os.environ))
        assert result.returncode == 2, extra
        assert "error:" in result.stderr


def test_wrapper_help_lists_every_credential_source_with_examples() -> None:
    for name in ("scan-single.sh", "scan-list.sh"):
        result = _run([str(SCRIPTS / name), "--help"], dict(os.environ))
        assert result.returncode == 0
        for text in ("--push-to-secman", "--secman-url", "--env-file", "--secret-id", "Examples"):
            assert text in result.stdout, (name, text)


def test_scan_list_proton_pass_launcher_defaults_and_forwards(tmp_path: Path) -> None:
    calls = tmp_path / "calls.txt"
    env_file = tmp_path / "scanner.env"
    env_file.write_text("SECMAN_PASSWORD=pass://Test/SecMan/password\n", encoding="utf-8")
    targets = tmp_path / "targets.txt"
    targets.write_text("example.com\n", encoding="utf-8")
    environment = _stub_environment(tmp_path, calls)
    environment["SECMAN_WEB_CHECK_PASS_ENV_FILE"] = str(env_file)
    _executable(
        tmp_path / "pass-cli",
        "#!/usr/bin/env bash\n"
        'printf \'pass-cli %s\\n\' "$*" > "$CALLS"\n'
        "while [[ $# -gt 0 && $1 != -- ]]; do shift; done\n"
        "shift\n"
        'exec "$@"\n',
    )

    result = _run(
        [str(SCRIPTS / "scan-list-proton-pass.sh"), "--summary", str(targets), "--", "--strict"],
        environment,
    )

    assert result.returncode == 0, result.stderr
    recorded = calls.read_text(encoding="utf-8")
    assert f"pass-cli run --env-file {env_file} --" in recorded
    assert f"--targets-file {targets} --summary --strict --push-to-secman" in recorded


def test_scan_list_aws_launcher_uses_environment_default_and_requires_secret(
    tmp_path: Path,
) -> None:
    calls = tmp_path / "calls.txt"
    targets = tmp_path / "targets.txt"
    targets.write_text("example.com\n", encoding="utf-8")
    environment = _stub_environment(tmp_path, calls)
    environment.pop("SECMAN_WEB_CHECK_AWS_SECRET_ID", None)
    _executable(
        tmp_path / "aws",
        "#!/usr/bin/env bash\n"
        'printf \'aws %s\\n\' "$*" > "$CALLS"\n'
        "printf '%s\\n' '{\"SECMAN_URL\":\"https://secman.example\"}'\n",
    )
    script = str(SCRIPTS / "scan-list-aws-secrets.sh")

    missing = _run([script, str(targets)], environment)
    assert missing.returncode == 2
    assert "SECMAN_WEB_CHECK_AWS_SECRET_ID" in missing.stderr

    environment["SECMAN_WEB_CHECK_AWS_SECRET_ID"] = "prod/secman/web-check"
    result = _run([script, "--region", "eu-central-1", "--defer-secman", str(targets)], environment)

    assert result.returncode == 0, result.stderr
    recorded = calls.read_text(encoding="utf-8")
    assert "--secret-id prod/secman/web-check" in recorded
    assert "--region eu-central-1" in recorded
    assert f"scan --targets-file {targets} --defer-secman --push-to-secman" in recorded


def test_scan_list_launchers_have_help_with_examples() -> None:
    for name in ("scan-list-proton-pass.sh", "scan-list-aws-secrets.sh"):
        result = _run([str(SCRIPTS / name), "--help"], dict(os.environ))
        assert result.returncode == 0
        assert "Examples:" in result.stdout
        assert "How to save results to SecMan" in result.stdout
        assert "SECMAN_SECURITY_SCANNER_ID" in result.stdout


def test_secman_direct_is_forwarded_without_scanner_ids(tmp_path: Path) -> None:
    calls = tmp_path / "calls.txt"
    targets = tmp_path / "targets.txt"
    targets.write_text("example.com\n", encoding="utf-8")
    environment = _stub_environment(tmp_path, calls)

    result = _run(
        [
            str(SCRIPTS / "scan-list.sh"),
            "--push-to-secman",
            "--secman-direct",
            "--secman-url",
            "https://secman.example",
            str(targets),
            "--",
            "--pqc-only",
        ],
        environment,
    )

    assert result.returncode == 0, result.stderr
    recorded = calls.read_text(encoding="utf-8")
    assert f"scan --targets-file {targets} --pqc-only --push-to-secman --secman-direct" in recorded


def test_secman_direct_without_upload_is_rejected(tmp_path: Path) -> None:
    calls = tmp_path / "calls.txt"
    result = _run(
        [str(SCRIPTS / "scan-single.sh"), "--secman-direct", "example.com"],
        _stub_environment(tmp_path, calls),
    )

    assert result.returncode == 2
    assert "--secman-direct needs --push-to-secman" in result.stderr


def test_wrapper_help_documents_secman_direct() -> None:
    result = subprocess.run(
        [str(SCRIPTS / "scan-list.sh"), "--help"], capture_output=True, text=True, check=False
    )
    assert "--secman-direct" in result.stdout


PQC_IMPORT = Path(__file__).parents[1] / "examples" / "pqc-import.sh"


def test_pqc_import_uploads_directly_and_dry_run_does_not(tmp_path: Path) -> None:
    calls = tmp_path / "calls.txt"
    _executable(tmp_path / "uv", '#!/usr/bin/env bash\nprintf \'%s\\n\' "$*" > "$CALLS"\n')
    targets = tmp_path / "my targets.csv"
    targets.write_text("awsAccountNumber,target,owner\n", encoding="utf-8")
    environment = {
        **os.environ,
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "CALLS": str(calls),
        "SECMAN_URL": "https://secman.example",
        "SECMAN_USERNAME": "scanner-user",
        "SECMAN_PASSWORD": "stub-password",
    }

    result = _run([str(PQC_IMPORT), str(targets)], environment)

    assert result.returncode == 0, result.stderr
    recorded = calls.read_text(encoding="utf-8")
    assert f"scan --targets-csv {targets} --pqc-only --fail-on none" in recorded
    assert "--push-to-secman --secman-direct" in recorded
    assert "stub-password" not in recorded

    environment = {**environment, "SECMAN_PASSWORD": "", "SECMAN_DIRECT": "1"}
    result = _run([str(PQC_IMPORT), "--dry-run", str(targets)], environment)

    assert result.returncode == 0, result.stderr
    assert "secman" not in calls.read_text(encoding="utf-8").split("--pqc-only")[1]


def test_pqc_import_requires_credentials_and_has_help(tmp_path: Path) -> None:
    targets = tmp_path / "targets.csv"
    targets.write_text("awsAccountNumber,target,owner\n", encoding="utf-8")
    environment = {**os.environ, "SECMAN_URL": "", "SECMAN_USERNAME": "", "SECMAN_PASSWORD": ""}

    missing = _run([str(PQC_IMPORT), str(targets)], environment)

    assert missing.returncode == 2
    assert "SECMAN_URL" in missing.stderr
    shown = _run([str(PQC_IMPORT), "-h"], environment)
    assert shown.returncode == 0 and "--dry-run" in shown.stdout
