"""Every example script and the recurring launcher explain themselves without side effects."""

import os
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = [
    ROOT / "scripts" / "scan-recurring.sh",
    *(
        ROOT / "examples" / f"{name}.sh"
        for name in (
            "secman-assets",
            "upload-report",
            "audit-import",
            "visual-redacted",
            "crtsh-targets",
            "compare-reports",
            "history",
            "queue-maintenance",
        )
    ),
]


def _run(*arguments: str, **environment: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        arguments, capture_output=True, text=True, env={**os.environ, **environment}, check=False
    )


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda path: path.name)
def test_help(script: Path) -> None:
    result = _run(str(script), "--help")

    assert result.returncode == 0 and "usage:" in result.stdout


def test_recurring_dry_run_covers_both_credential_sources(tmp_path: Path) -> None:
    script = str(ROOT / "scripts" / "scan-recurring.sh")
    env_file = tmp_path / "pass.env"
    env_file.write_text("SECMAN_PASSWORD=pass://Vault/Item/password\n")

    proton = _run(script, "--env-file", str(env_file), "--dry-run")
    aws = _run(script, "--secret-id", "example/secret", "--security", "--dry-run")

    assert proton.returncode == 0, proton.stderr
    assert "--targets-from-secman-assets" in proton.stdout and "--pqc-only" in proton.stdout
    assert "scan-with-aws-secrets.py" in aws.stdout and "--pqc-only" not in aws.stdout
    env_file.write_text("SECMAN_PASSWORD=plain\n")
    assert _run(script, "--env-file", str(env_file), "--dry-run").returncode == 2
    assert _run(script, "--dry-run", SECMAN_WEB_CHECK_PASS_ENV_FILE="").returncode == 2


def test_recurring_runs_never_overlap(tmp_path: Path) -> None:
    script = str(ROOT / "scripts" / "scan-recurring.sh")
    env_file = tmp_path / "pass.env"
    env_file.write_text("SECMAN_URL=pass://Vault/Item/url\n")
    stub = tmp_path / "pass-cli"
    stub.write_text('#!/bin/sh\ntouch "$STARTED"\nwhile [ ! -e "$RELEASE" ]; do sleep 0.05; done\n')
    stub.chmod(0o755)
    environment = {
        **os.environ,
        "SECMAN_PASS_CLI": str(stub),
        "SECMAN_WEB_CHECK_LOCK": str(tmp_path / "lock"),
        "SECMAN_WEB_CHECK_OUTPUT_DIR": str(tmp_path / "out"),
        "STARTED": str(tmp_path / "started"),
        "RELEASE": str(tmp_path / "release"),
    }
    command = [script, "--env-file", str(env_file)]
    first = subprocess.Popen(command, env=environment)
    try:
        for _ in range(200):
            if (tmp_path / "started").exists():
                break
            time.sleep(0.05)
        second = subprocess.run(
            command, env=environment, capture_output=True, text=True, check=False
        )
    finally:
        (tmp_path / "release").touch()
        assert first.wait(timeout=20) == 0

    assert second.returncode == 2 and "already running" in second.stderr


def test_recurring_passes_the_aws_address_options_through(tmp_path: Path) -> None:
    script = str(ROOT / "scripts" / "scan-recurring.sh")
    secret = ("--secret-id", "example/secret", "--dry-run")

    plain = _run(script, *secret)
    chosen = _run(script, *secret, "--aws-ips-only", "--include-nat")
    included = _run(script, *secret, "--security", "--include-aws-ips")
    helped = _run(script, "--help")

    assert "--aws-ips" not in plain.stdout and "--include-" not in plain.stdout
    assert "--aws-ips-only --include-nat" in chosen.stdout
    assert "--include-aws-ips" in included.stdout and "--pqc-only" not in included.stdout
    assert all(
        option in helped.stdout
        for option in ("--aws-ips-only", "--include-aws-ips", "--include-nat")
    )
