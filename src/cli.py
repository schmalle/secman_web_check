"""Typer command-line client for scans, reports, storage and SecMan upload."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlsplit

import httpx
import typer
from rich.console import Console
from rich.markup import escape
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

from . import crtsh
from .agent import AgentOptions
from .api_inventory import openapi_inventory
from .browser_discovery import BrowserDiscoveryOptions
from .config import Exclusions, load_config
from .crawler import CrawlOptions, allowed_origin, openapi_get_paths
from .evaluation import evaluate
from .external_profile import load_external_profile
from .external_scanners import SUPPORTED_SCANNERS
from .intelligence import load_snapshot, update_snapshot
from .models import (
    INCOMPLETE_STATUSES,
    ScanRun,
    Severity,
    TargetResult,
    TargetStatus,
    public_url,
)
from .orchestrator import scan_all
from .recurring import (
    AssetTargets,
    asset_targets,
    load_exclusions,
    split_skipped,
)
from .reports import (
    render_summary,
    render_terminal,
    write_csv,
    write_html,
    write_json,
    write_pqc_csv,
    write_sarif,
)
from .reports.common import atomic_write
from .reports.compare import compare_reports
from .secman import (
    AmbiguousSubject,
    IntegrationClient,
    SecmanIntegrationError,
    targets_from_subjects,
)
from .storage import DatabaseSettings, MariaDbStore, StorageError, connect_database
from .system_review import ReviewOptions, default_prompt_path, load_prompt, review_run
from .targets import (
    AddressDenied,
    AddressPolicy,
    NormalizedTarget,
    TargetError,
    load_targets,
    normalize_target,
    resolve_allowed,
)
from .traffic import traffic_run
from .visual import VisualOptions, merge_runs, scan_visual_all
from .wire import CHUNK_SIZE

app = typer.Typer(
    name="secman-web-check",
    help="Authorized, bounded web-security scanning for explicit targets.",
    no_args_is_help=True,
    rich_help_panel=None,
    context_settings={"max_content_width": 120},
)
db_app = typer.Typer(help="Manage optional MariaDB scan history.")
history_app = typer.Typer(help="Inspect optional MariaDB scan history.")
intel_app = typer.Typer(help="Explicit maintained advisory snapshot updates.")
audit_app = typer.Typer(help="Import Cloudflare security-audit-skill results.")
app.add_typer(intel_app, name="intel")
app.add_typer(audit_app, name="audit")
app.add_typer(db_app, name="db")
app.add_typer(history_app, name="history")
# soft_wrap keeps every progress/report line on one physical line in redirected logs.
console = Console(soft_wrap=True)
error_console = Console(stderr=True, soft_wrap=True)

_FORMATS = {"terminal", "json", "sarif", "html"}
_DEFAULT_REVIEW_PROMPT = default_prompt_path()
_SEVERITY = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}
_STATUS_STYLES = {
    TargetStatus.SUCCESS: "green",
    TargetStatus.PARTIAL: "yellow",
    TargetStatus.FAILED: "red",
    TargetStatus.SKIPPED: "dim",
}


class _ScanProgress:
    """One scan phase on stderr: start line, live bar, and a line per finished target."""

    def __init__(self, label: str, total: int, details: str, *, quiet: bool = False) -> None:
        self._quiet = quiet
        noun = "target" if total == 1 else "targets"
        error_console.print(f"[bold]{label}:[/bold] {total} {noun} ({details})")
        self._progress = Progress(
            SpinnerColumn(),
            TextColumn("[bold]{task.description}"),
            BarColumn(),
            MofNCompleteColumn(),
            TimeElapsedColumn(),
            console=error_console,
            transient=True,
            disable=not error_console.is_interactive,
        )
        self._task = self._progress.add_task(label, total=total)
        self._progress.start()

    def __call__(self, completed: int, total: int, result: TargetResult) -> None:
        if self._quiet:
            self._progress.update(self._task, completed=completed, total=total)
            return
        duration = (result.completed_at - result.started_at).total_seconds()
        style = _STATUS_STYLES.get(result.status, "white")
        self._progress.console.print(
            f"[dim]\\[{completed}/{total}][/dim] {escape(public_url(result.target.url))} — "
            f"[{style}]{result.status.value}[/{style}] · "
            f"{len(result.findings)} findings · {len(result.errors)} errors · {duration:.1f}s"
        )
        self._progress.update(self._task, completed=completed, total=total)

    def close(self) -> None:
        self._progress.stop()


def _database() -> tuple[MariaDbStore, Any]:
    settings = DatabaseSettings.from_environ(os.environ)
    connection = connect_database(settings)
    return MariaDbStore(connection), connection


def _write_reports(
    run: ScanRun, formats: tuple[str, ...], output_dir: Path, *, summary: bool = False
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    if not output_dir.is_dir():
        raise ValueError("output directory is not a directory")
    if summary:
        render_summary(run, console)
    elif "terminal" in formats:
        render_terminal(run, console)
    # Every run gets a CSV export with one line per finding, whatever --format says.
    path = write_csv(run, output_dir / f"{run.run_id}.csv")
    console.print(f"CSV report: {path}")
    if "json" in formats:
        path = write_json(run, output_dir / f"{run.run_id}.json")
        console.print(f"JSON report: {path}")
    if "sarif" in formats:
        path = write_sarif(run, output_dir / f"{run.run_id}.sarif.json")
        console.print(f"SARIF report: {path}")
    if "html" in formats:
        path = write_html(run, output_dir / f"{run.run_id}.html")
        console.print(f"HTML report: {path}")


def _integration_client() -> IntegrationClient:
    try:
        base_url = os.environ["SECMAN_URL"]
    except KeyError as error:
        raise SecmanIntegrationError("SecMan environment configuration is incomplete") from error
    try:
        return IntegrationClient.login(
            base_url,
            os.environ["SECMAN_USERNAME"],
            os.environ["SECMAN_PASSWORD"],
        )
    except KeyError as error:
        raise SecmanIntegrationError("SecMan credentials are incomplete") from error


def _targets_from_secman(scanner_id: int) -> tuple[NormalizedTarget, ...]:
    with _integration_client() as client:
        return targets_from_subjects(client.list_subjects(scanner_id))


def _push_to_secman(
    run: ScanRun,
    *,
    active: bool,
    scanner_id: int,
    mode: str,
    terminal_coverage: bool = True,
    deferred: bool = False,
    screenshots: bool = False,
) -> None:
    from .delivery import templates
    from .reports.json_report import run_document

    records = templates(
        run_document(run),
        scanner_id,
        mode if not active else "security-extended",
        allow_resolution=terminal_coverage and not active,
        screenshots=[t.screenshot_path for t in run.targets] if screenshots else (),
    )
    _send(records, deferred=deferred)


class _Undelivered(SecmanIntegrationError):
    def __init__(self, unreachable: bool) -> None:
        super().__init__("SecMan delivery pending or blocked; inspect delivery status")
        self.unreachable = unreachable  # no login, or every record failed in a retryable way


def _send(records: list[dict[str, Any]], *, deferred: bool, supersede: bool = False) -> None:
    from .delivery import LoginState, deliver

    truncated = sum(
        "truncatedFindings" in record["body"].get("diagnostics", {})
        or "truncatedComponents" in record["body"].get("diagnostics", {})
        for record in records
    )
    if truncated:
        error_console.print(
            f"[yellow]{truncated} snapshot(s) cut to the server limits[/yellow]; "
            "the local report is complete"
        )
    unscreened = sum(
        any(
            error.startswith("Screenshot")
            for error in record["body"].get("diagnostics", {}).get("errors", [])
        )
        for record in records
    )
    if unscreened:
        error_console.print(
            f"[yellow]{unscreened} screenshot(s) left out[/yellow]; findings are still uploaded"
        )
    login = LoginState()
    undelivered = deliver(
        records, _integration_client, deferred=deferred, supersede=supersede, login=login
    )
    if deferred:
        error_console.print("SecMan delivery queued; use delivery status/retry to synchronize.")
    elif undelivered:
        if login.error is not None:
            error_console.print(f"[red]{escape(str(login.error))}[/red]")
        raise _Undelivered(login.error is not None or undelivered == ["pending"] * len(records))


def _targets_from_crtsh(
    domain: str, max_targets: int, policy: AddressPolicy
) -> tuple[NormalizedTarget, ...]:
    """Discover, DNS-filter and policy-filter names; skipped names are reported, not fatal."""
    denied: dict[str, str] = {}

    def allowed(name: str) -> bool:
        try:
            resolve_allowed(normalize_target(f"https://{name}/"), policy)
        except AddressDenied as error:
            denied[name] = str(error)
            return False
        except (OSError, TargetError):
            return False
        return True

    error_console.print(
        f"[dim]Querying crt.sh for {escape(domain)} (domain disclosed to crt.sh)…[/dim]"
    )
    try:
        found = crtsh.discover(domain, max_targets=max_targets, resolver=allowed)
    except ValueError as error:
        raise typer.BadParameter(str(error)) from error
    for skipped in found.skipped:
        if skipped.name in denied:
            error_console.print(f"[yellow]Skipped[/yellow] {escape(skipped.name)}: address policy")
    policy_skipped = sum(1 for item in found.skipped if item.name in denied)
    unresolvable = sum(
        1 for item in found.skipped if item.reason == "unresolvable" and item.name not in denied
    )
    error_console.print(
        f"crt.sh {found.domain}: {found.found} found, {len(found.targets)} kept, "
        f"{unresolvable} unresolvable, {policy_skipped} blocked by address policy"
        + (f", truncated to --crtsh-max-targets {max_targets}" if found.truncated else "")
    )
    return tuple(normalize_target(f"https://{name}/") for name in found.targets)


def _push_direct_to_secman(
    run: ScanRun,
    mode: str,
    *,
    allow_resolution: bool,
    deferred: bool = False,
    screenshots: bool = False,
    supersede: bool = False,
) -> int:
    """Upload one snapshot per target; return how many are PARTIAL or FAILED."""
    from .delivery import destination, direct_templates
    from .reports.json_report import run_document

    destination()
    records = direct_templates(
        run_document(run),
        mode,
        allow_resolution=allow_resolution,
        screenshots=[t.screenshot_path for t in run.targets] if screenshots else (),
    )
    _send(records, deferred=deferred, supersede=supersede)
    return sum(record["body"]["status"] in INCOMPLETE_STATUSES for record in records)


def _aws_ip_selection(
    from_assets: bool, only: bool, include: bool, include_nat: bool
) -> dict[str, str]:
    """Scan-target filters for the AWS public IP options; empty without them."""
    if not from_assets and (only or include or include_nat):
        raise typer.BadParameter(
            "--aws-ips-only, --include-aws-ips and --include-nat require "
            "--targets-from-secman-assets"
        )
    if only and include:
        raise typer.BadParameter("--aws-ips-only cannot be combined with --include-aws-ips")
    selection = {"awsIps": "only" if only else "include"} if only or include else {}
    if include_nat:
        selection["includeUnscannable"] = "true"
    return selection


def _asset_mode_targets(
    mode: str, exclude_file: Path | None, selection: dict[str, str]
) -> AssetTargets:
    exclusions = load_exclusions(exclude_file) if exclude_file else Exclusions()
    with _integration_client() as client:
        version = client.contract_version()
        if version < 2:
            raise SecmanIntegrationError(
                "--targets-from-secman-assets needs SecMan integration contract version 2, "
                f"but this server reports version {version}. Upgrade the SecMan backend first."
            )
        rows = client.list_scan_targets(mode, selection=selection)
        # An older SecMan ignores the filter and returns every web asset: contact none of them.
        if selection.get("awsIps") == "only" and any(row.get("kind") != "AWS_IP" for row in rows):
            raise SecmanIntegrationError(
                "--aws-ips-only needs a SecMan that marks AWS public IPs, but this server "
                "returned other targets. Upgrade the SecMan backend first."
            )
        found = asset_targets(rows, exclusions, tls_only=mode == "pqc")
    error_console.print(
        f"SecMan assets: {len(found.targets)} to scan, {found.excluded} excluded, "
        f"{len(found.invalid)} with an unusable URL"
    )
    hosts = dict(found.unreadable_hosts)
    for asset_id in found.invalid:
        reason = (
            f"host {escape(hosts[asset_id])} cannot be read by SecMan"
            if asset_id in hosts
            else "has no usable URL"
        )
        error_console.print(f"[yellow]Skipped[/yellow]: asset {asset_id} {reason}")
    return found


def _reviewed_snapshot(original: ScanRun, reviewed: ScanRun) -> ScanRun:
    by_url = {public_url(item.target.url): item for item in reviewed.targets}
    targets = []
    for target in original.targets:
        enriched = by_url[public_url(target.target.url)]
        additions = tuple(
            item for item in enriched.findings if item.engine == "secman-web-check-openrouter"
        )
        review_stages = tuple(
            stage for stage in enriched.analysis_stages if stage.name == "system-review"
        )
        review_failed = any(stage.state in {"failed", "cancelled"} for stage in review_stages)
        targets.append(
            replace(
                target,
                findings=(*target.findings, *additions),
                analysis_stages=(*target.analysis_stages, *review_stages),
                complete=False,
                status=TargetStatus.PARTIAL if review_failed else target.status,
                errors=(*target.errors, "System review failed; scan evidence retained")
                if review_failed
                else target.errors,
                completed_at=enriched.completed_at,
            )
        )
    return replace(
        original,
        targets=tuple(targets),
        manifest_json=reviewed.manifest_json,
        completed_at=reviewed.completed_at,
        profile=original.profile + ",review",
    )


def _scanner_id(mode: str, *, combined: bool) -> int:
    variable = {
        "security": "SECMAN_SECURITY_SCANNER_ID",
        "extended": "SECMAN_EXTENDED_SCANNER_ID",
        "visual": "SECMAN_VISUAL_SCANNER_ID",
    }[mode]
    value = os.environ.get(variable)
    if value is None and not combined and mode != "extended":
        value = os.environ.get("SECMAN_SCANNER_ID")
    try:
        scanner_id = int(value or "")
    except ValueError as error:
        suffix = "; combined scans require both mode-specific IDs" if combined else ""
        raise SecmanIntegrationError(f"{variable} is missing or invalid{suffix}") from error
    if scanner_id < 1:
        raise SecmanIntegrationError(f"{variable} must be a positive integer")
    return scanner_id


@dataclass(frozen=True, slots=True)
class _Outcome:
    run: ScanRun
    failed: bool  # operational failure: exit 2
    unchecked: bool
    findings: bool  # at or above --fail-on
    stop: bool


_SCAN_EPILOG = """
[bold]Saving results to SecMan[/bold] (off by default; HTTPS only, TLS always verified)

Needs SECMAN_URL, the scanner ID(s) for the selected mode (SECMAN_SECURITY_SCANNER_ID,
SECMAN_EXTENDED_SCANNER_ID, SECMAN_VISUAL_SCANNER_ID) and
SECMAN_USERNAME + SECMAN_PASSWORD. Secrets are never CLI options: argv is visible in `ps`.

[bold]Examples[/bold]

  Environment variables:
    export SECMAN_URL=https://secman.example.org SECMAN_SECURITY_SCANNER_ID=41
    export SECMAN_USERNAME=scanner-user SECMAN_PASSWORD=...
    secman-web-check scan example.com --push-to-secman

  Queue now, upload later (no credentials needed until retry):
    secman-web-check scan example.com --push-to-secman --defer-secman
    secman-web-check delivery retry

  Command-line parameters via the wrapper scripts:
    ./scripts/scan-list.sh --push-to-secman --secman-url URL targets.txt
    (also --secman-*-scanner-id ID and --secman-password-file FILE; see --help)

  Proton Pass CLI (file of pass:// references):
    ./scripts/scan-list.sh --env-file .env targets.txt -- --scan-mode both

  AWS Secrets Manager (one JSON secret with the SECMAN_* keys):
    ./scripts/scan-list.sh --secret-id prod/secman/web-check targets.txt

  Direct import, no scanner registration (ADMIN or VULN user; only ADMIN auto-creates assets):
    export SECMAN_URL=https://secman.example.org SECMAN_USERNAME=scanner-user SECMAN_PASSWORD=...
    secman-web-check scan example.com --push-to-secman --secman-direct
    (POST /api/integrations/v1/direct-runs; env SECMAN_DIRECT=1 is equivalent)

  Discover subdomains from Certificate Transparency (crt.sh) and probe post-quantum TLS readiness:
    secman-web-check scan --targets-from-crtsh example.com --pqc-only \\
      --push-to-secman --secman-direct
    (sends only the domain to crt.sh; names must resolve and pass the network policy;
     at most --crtsh-max-targets, default 100)

  Check every web asset SecMan knows (contract version 2; see scripts/scan-recurring.sh):
    secman-web-check scan --targets-from-secman-assets --pqc-only \\
      --push-to-secman --secman-direct --fail-on none
    (exit 3: everything delivered, some targets partial or failed; 2: operational failure;
     skipped targets are counted but do not change the exit code)

  Upload an existing report:  secman-web-check delivery upload --help
  Full guide: docs/SECMAN.md
"""


@app.command(epilog=_SCAN_EPILOG)
def scan(
    target: Annotated[
        str | None,
        typer.Argument(help="One authorized HTTP(S) target; HTTPS is assumed without a scheme."),
    ] = None,
    targets_file: Annotated[
        Path | None,
        typer.Option("--targets-file", help="UTF-8 file with one explicit target per line."),
    ] = None,
    targets_csv: Annotated[
        Path | None,
        typer.Option(
            "--targets-csv",
            help="CSV file with the exact header awsAccountNumber,target[,owner].",
        ),
    ] = None,
    targets_from_secman: Annotated[
        bool,
        typer.Option(
            "--targets-from-secman",
            help="Use the authorized subjects bound to this scan mode's SecMan scanner.",
        ),
    ] = False,
    targets_from_crtsh: Annotated[
        str | None,
        typer.Option(
            "--targets-from-crtsh",
            metavar="DOMAIN",
            help="Discover targets for DOMAIN and its subdomains from crt.sh "
            "Certificate Transparency data. Only DOMAIN is sent to crt.sh (third party). "
            "Names must resolve and pass the address policy. Exclusive with every other "
            "target input.",
        ),
    ] = None,
    crtsh_max_targets: Annotated[
        int,
        typer.Option(
            "--crtsh-max-targets",
            help="Keep at most this many discovered names (sorted alphabetically; 1-1000).",
        ),
    ] = crtsh.DEFAULT_MAX_TARGETS,
    targets_from_secman_assets: Annotated[
        bool,
        typer.Option(
            "--targets-from-secman-assets",
            help="Scan every web asset SecMan knows and report by asset ID. Needs "
            "--push-to-secman --secman-direct and a server with contract version 2.",
        ),
    ] = False,
    exclude_hosts_file: Annotated[
        Path | None,
        typer.Option(
            "--exclude-hosts-file",
            help="With --targets-from-secman-assets: one host or *.suffix per line to leave out.",
        ),
    ] = None,
    aws_ips_only: Annotated[
        bool,
        typer.Option(
            "--aws-ips-only",
            help="With --targets-from-secman-assets: only the imported AWS public IPs.",
        ),
    ] = False,
    include_aws_ips: Annotated[
        bool,
        typer.Option(
            "--include-aws-ips",
            help="With --targets-from-secman-assets: also the imported AWS public IPs "
            "(the server default for --pqc-only).",
        ),
    ] = False,
    include_nat: Annotated[
        bool,
        typer.Option(
            "--include-nat",
            help="With --targets-from-secman-assets: also addresses marked as not scannable, "
            "such as NAT gateways.",
        ),
    ] = False,
    upload_screenshots: Annotated[
        bool,
        typer.Option(
            "--upload-screenshots",
            help="With --push-to-secman and a visual scan: also upload the raw screenshots "
            "(unredacted).",
        ),
    ] = False,
    strict: Annotated[
        bool,
        typer.Option(
            "--strict",
            help="Abort on the first invalid target line instead of skipping it.",
        ),
    ] = False,
    config: Annotated[
        Path | None,
        typer.Option("--config", help="TOML file containing a \\[scan] table."),
    ] = None,
    formats: Annotated[
        list[str] | None,
        typer.Option("--format", "-f", help="Repeat: terminal, json, sarif, html, or all."),
    ] = None,
    output_dir: Annotated[
        Path | None,
        typer.Option(
            "--output-dir",
            help="Directory for machine-readable reports (default scan-output). "
            "Given without --format, it writes every report format.",
        ),
    ] = None,
    concurrency: Annotated[
        int | None,
        typer.Option("--concurrency", min=1, help="Maximum number of targets scanned at once."),
    ] = None,
    active: Annotated[
        bool,
        typer.Option("--active", help="Enable the fixed allowlist of bounded active probes."),
    ] = False,
    dirbuster: Annotated[
        bool,
        typer.Option(
            "--dirbuster",
            help="Explicitly enable bounded, non-recursive path discovery on HTTP 200 targets.",
        ),
    ] = False,
    crawl: Annotated[
        bool,
        typer.Option("--crawl", help="Follow public HTML links within a bounded origin scope."),
    ] = False,
    allowed_origins: Annotated[
        list[str] | None,
        typer.Option(
            "--allowed-origin",
            help="Additional HTTP(S) origin allowed for crawling, script inventory or browser resources.",
        ),
    ] = None,
    max_pages: Annotated[
        int,
        typer.Option("--max-pages", min=1, help="Maximum pages per crawled target."),
    ] = 50,
    max_depth: Annotated[
        int,
        typer.Option("--max-depth", min=0, help="Maximum link depth from the target page."),
    ] = 2,
    max_requests: Annotated[
        int,
        typer.Option("--max-requests", min=1, help="Maximum crawl requests per target."),
    ] = 200,
    api_spec: Annotated[
        Path | None,
        typer.Option(
            "--api-spec", help="Local OpenAPI JSON file with public GET paths for crawling."
        ),
    ] = None,
    ai_agent: Annotated[
        bool,
        typer.Option("--ai-agent", help="Let OpenRouter sequence approved active checks."),
    ] = False,
    external_scanner: Annotated[
        list[str] | None,
        typer.Option(
            "--external-scanner",
            help="Explicitly run a safe profile: nuclei or nikto (repeatable).",
        ),
    ] = None,
    javascript_inventory: Annotated[
        bool,
        typer.Option(
            "--javascript-inventory",
            help="Fetch referenced JavaScript, retain SHA-256 and metadata, and discard bytes.",
        ),
    ] = False,
    llm_review: Annotated[
        bool,
        typer.Option(
            "--llm-review",
            help="Explicitly send sanitized scan evidence to OpenRouter for system review.",
        ),
    ] = False,
    llm_prompt: Annotated[
        Path,
        typer.Option(
            "--llm-prompt",
            help="UTF-8 system-prompt file used by the optional OpenRouter review.",
        ),
    ] = _DEFAULT_REVIEW_PROMPT,
    scan_mode: Annotated[
        str,
        typer.Option(
            "--scan-mode",
            help="Select security, visual, or both scanning approaches.",
        ),
    ] = "security",
    visual_no_ai: Annotated[
        bool,
        typer.Option(
            "--visual-no-ai",
            help="Capture screenshots without vision-model finding analysis.",
        ),
    ] = False,
    visual_output_dir: Annotated[
        Path | None,
        typer.Option(
            "--visual-output-dir",
            help="Screenshot directory (default: OUTPUT_DIR/screenshots).",
        ),
    ] = None,
    visual_redacted_crops: Annotated[
        Path | None,
        typer.Option(
            "--visual-redacted-crops",
            help="Directory of operator-reviewed PNG crops for OpenRouter; filenames match screenshots.",
        ),
    ] = None,
    allow_private_targets: Annotated[
        bool,
        typer.Option(
            "--allow-private-targets",
            help="Allow authorized RFC1918/ULA targets; loopback and link-local remain denied.",
        ),
    ] = False,
    external_profile_path: Annotated[
        Path | None,
        typer.Option(
            "--external-profile",
            rich_help_panel="External engines",
            help="Reviewed external binary/template manifest.",
        ),
    ] = None,
    external_profile_sha256: Annotated[
        str | None,
        typer.Option(
            "--external-profile-sha256",
            rich_help_panel="External engines",
            help="Trusted external manifest SHA-256.",
        ),
    ] = None,
    tls_vulnerabilities: Annotated[
        bool,
        typer.Option(
            "--tls-vulnerabilities",
            help="Opt in to TLS vulnerability probes beyond certificate/protocol inventory.",
        ),
    ] = False,
    pqc_only: Annotated[
        bool,
        typer.Option(
            "--pqc-only",
            help="Only probe post-quantum TLS key-exchange readiness; no HTTP checks.",
        ),
    ] = False,
    summary: Annotated[
        bool,
        typer.Option(
            "--summary",
            help="Print aggregate counts instead of per-target results and progress lines.",
        ),
    ] = False,
    pqc_csv: Annotated[
        Path | None,
        typer.Option(
            "--pqc-csv",
            help="Also write one CSV line per target with its post-quantum TLS verdict.",
        ),
    ] = None,
    browser_discovery: Annotated[
        bool,
        typer.Option(
            "--browser-discovery", help="Discover rendered links and read-only browser API traffic."
        ),
    ] = False,
    browser_redirects: Annotated[
        bool,
        typer.Option(
            "--browser-redirects", help="Observe redirects from the target page in Chromium."
        ),
    ] = False,
    advisory_db: Annotated[
        Path | None, typer.Option("--advisory-db", help="Offline maintained OSV snapshot.")
    ] = None,
    advisory_sha256: Annotated[
        str | None,
        typer.Option("--advisory-sha256", help="Trusted SHA-256 of the advisory snapshot."),
    ] = None,
    requests_per_second: Annotated[
        float | None,
        typer.Option("--requests-per-second", rich_help_panel="Traffic limits", min=0.01),
    ] = None,
    tls_connections_per_second: Annotated[
        float | None,
        typer.Option("--tls-connections-per-second", rich_help_panel="Traffic limits", min=0.01),
    ] = None,
    global_requests_per_second: Annotated[
        float | None,
        typer.Option("--global-requests-per-second", rich_help_panel="Traffic limits", min=0.01),
    ] = None,
    per_origin_concurrency: Annotated[
        int | None,
        typer.Option("--per-origin-concurrency", rich_help_panel="Traffic limits", min=1),
    ] = None,
    max_operations: Annotated[
        int | None, typer.Option("--max-operations", rich_help_panel="Traffic limits", min=1)
    ] = None,
    max_provider_calls: Annotated[
        int | None, typer.Option("--max-provider-calls", rich_help_panel="Traffic limits", min=1)
    ] = None,
    store_db: Annotated[
        bool,
        typer.Option("--store-db", help="Persist this run to explicitly configured MariaDB."),
    ] = False,
    push_to_secman: Annotated[
        bool,
        typer.Option(
            "--push-to-secman",
            help="Submit atomic target snapshots through SecMan REST v1 "
            "(credentials from SECMAN_* environment; see examples below).",
        ),
    ] = False,
    secman_direct: Annotated[
        bool,
        typer.Option(
            "--secman-direct",
            envvar="SECMAN_DIRECT",
            help="With --push-to-secman: upload each target via SecMan's direct-runs "
            "endpoint; no scanner IDs or registration needed. "
            "Roles ADMIN or VULN; only ADMIN auto-creates unknown assets. Allows --pqc-only. "
            "Env: SECMAN_DIRECT=1|true.",
        ),
    ] = False,
    defer_secman: Annotated[
        bool, typer.Option("--defer-secman", help="Queue upload without contacting SecMan.")
    ] = False,
    fail_on: Annotated[
        str,
        typer.Option(
            "--fail-on", help="Exit 1 at this severity: info, low, medium, high, critical, none."
        ),
    ] = "high",
) -> None:
    """Scan one target or a target file and produce normalized reports."""
    aws_selection = _aws_ip_selection(
        targets_from_secman_assets, aws_ips_only, include_aws_ips, include_nat
    )
    if targets_from_secman_assets:
        if any((target, targets_file, targets_csv, targets_from_secman, targets_from_crtsh)):
            raise typer.BadParameter(
                "--targets-from-secman-assets cannot be combined with another target input"
            )
        if not (push_to_secman and secman_direct) or defer_secman:
            raise typer.BadParameter(
                "--targets-from-secman-assets needs --push-to-secman --secman-direct "
                "without --defer-secman"
            )
    elif exclude_hosts_file is not None:
        raise typer.BadParameter("--exclude-hosts-file requires --targets-from-secman-assets")
    if targets_from_crtsh is not None and (
        target is not None
        or targets_file is not None
        or targets_csv is not None
        or targets_from_secman
    ):
        raise typer.BadParameter(
            "--targets-from-crtsh cannot be combined with a target, --targets-file, "
            "--targets-csv or --targets-from-secman"
        )
    if (
        sum(
            (
                target is not None,
                targets_file is not None,
                targets_csv is not None,
                targets_from_secman,
                targets_from_crtsh is not None,
                targets_from_secman_assets,
            )
        )
        != 1
    ):
        raise typer.BadParameter(
            "provide exactly one target, --targets-file, --targets-csv, "
            "--targets-from-secman, --targets-from-crtsh, or --targets-from-secman-assets"
        )
    if defer_secman and not push_to_secman:
        raise typer.BadParameter("--defer-secman requires --push-to-secman")
    if secman_direct and not push_to_secman:
        raise typer.BadParameter("--secman-direct requires --push-to-secman")
    if secman_direct and targets_from_secman:
        raise typer.BadParameter(
            "--secman-direct cannot be combined with --targets-from-secman "
            "(subject discovery needs a registered scanner)"
        )
    scan_mode = scan_mode.lower()
    if scan_mode not in {"security", "visual", "both"}:
        raise typer.BadParameter("--scan-mode must be security, visual, or both")
    if upload_screenshots and (not push_to_secman or scan_mode == "security"):
        raise typer.BadParameter(
            "--upload-screenshots requires --push-to-secman and --scan-mode visual or both"
        )
    selected_scanners = tuple(name.lower() for name in (external_scanner or ()))
    unknown_scanners = set(selected_scanners) - SUPPORTED_SCANNERS
    if unknown_scanners:
        raise typer.BadParameter(
            f"--external-scanner must be nuclei or nikto, not {min(unknown_scanners)}"
        )
    if (
        dirbuster
        or selected_scanners
        or crawl
        or ai_agent
        or javascript_inventory
        or browser_discovery
        or browser_redirects
        or tls_vulnerabilities
        or advisory_db
    ) and scan_mode == "visual":
        raise typer.BadParameter(
            "discovery, external scanners, AI agent and JavaScript inventory require a security scan"
        )
    if (
        allowed_origins
        and not crawl
        and not (browser_discovery or browser_redirects)
        and not javascript_inventory
        and scan_mode == "security"
    ):
        raise typer.BadParameter(
            "--allowed-origin requires crawl, script inventory, browser checks or visual mode"
        )
    if pqc_only and (
        scan_mode != "security"
        or active
        or dirbuster
        or selected_scanners
        or crawl
        or ai_agent
        or javascript_inventory
        or browser_discovery
        or browser_redirects
        or tls_vulnerabilities
        or advisory_db
        or api_spec is not None
        or allowed_origins
        or llm_review
        or (push_to_secman and not secman_direct)
    ):
        # A PQC-only snapshot sent to a scanner-bound upload would let SecMan resolve every
        # other finding by absence; the direct "pqc" mode has its own isolated scanner.
        raise typer.BadParameter(
            "--pqc-only cannot be combined with other scan opt-ins or visual mode, nor with "
            "scanner-based SecMan upload; use --push-to-secman --secman-direct"
        )
    if browser_discovery and browser_redirects:
        raise typer.BadParameter("Use either --browser-discovery or --browser-redirects")
    if api_spec is not None and not crawl:
        raise typer.BadParameter("--api-spec requires --crawl")
    try:
        crawl_options = (
            CrawlOptions(
                allowed_origins=frozenset(allowed_origin(value) for value in allowed_origins or ()),
                max_pages=max_pages,
                max_depth=max_depth,
                max_requests=max_requests,
                seed_paths=openapi_get_paths(api_spec) if api_spec is not None else (),
            )
            if crawl
            else None
        )
    except (OSError, TargetError, TypeError, ValueError) as error:
        raise typer.BadParameter(str(error)) from error
    # An explicit report directory without --format means the caller wants report files.
    requested = tuple(formats or (("all",) if output_dir is not None else ("terminal",)))
    output_dir = output_dir if output_dir is not None else Path("scan-output")
    if "all" in requested:
        requested = ("terminal", "json", "sarif", "html")
    unknown = set(requested) - _FORMATS
    if unknown:
        raise typer.BadParameter(f"unknown report format: {min(unknown)}")
    threshold_name = fail_on.upper()
    if threshold_name != "NONE" and threshold_name not in Severity.__members__:
        raise typer.BadParameter("--fail-on must be info, low, medium, high, critical, or none")
    review_options: ReviewOptions | None = None
    try:
        scan_config = load_config(
            config,
            os.environ,
            concurrency=concurrency,
            tls_vulnerabilities=True if tls_vulnerabilities else None,
            requests_per_second=requests_per_second,
            tls_connections_per_second=tls_connections_per_second,
            global_requests_per_second=global_requests_per_second,
            per_origin_concurrency=per_origin_concurrency,
            max_operations=max_operations,
            max_provider_calls=max_provider_calls,
            active=True if active else None,
            allow_private_targets=True if allow_private_targets else None,
        )
        if ai_agent and not scan_config.active:
            raise typer.BadParameter("--ai-agent requires --active for approved check actions")
        agent_options = (
            AgentOptions(
                api_key=os.environ.get("SECMAN_AI_API_KEY", ""),
                model=os.environ.get("SECMAN_AI_MODEL", "anthropic/claude-sonnet-4.5"),
                base_url=os.environ.get("SECMAN_AI_BASE_URL", "https://openrouter.ai/api/v1"),
            )
            if ai_agent
            else None
        )
        if selected_scanners and not (external_profile_path and external_profile_sha256):
            raise ValueError(
                "External scanners require --external-profile and --external-profile-sha256"
            )
        reviewed_profile = (
            load_external_profile(external_profile_path, external_profile_sha256)
            if external_profile_path and external_profile_sha256
            else None
        )
        if bool(advisory_db) != bool(advisory_sha256):
            raise ValueError("--advisory-db and --advisory-sha256 must be supplied together")
        snapshot = (
            load_snapshot(advisory_db, advisory_sha256) if advisory_db and advisory_sha256 else None
        )
        declared_operations = openapi_inventory(api_spec) if api_spec else ()
        browser_options = (
            BrowserDiscoveryOptions(
                frozenset(allowed_origin(value) for value in allowed_origins or ()),
                max_pages,
                max_depth,
                redirect_only=browser_redirects,
            )
            if browser_discovery or browser_redirects
            else None
        )
        extended = bool(
            scan_config.active
            or scan_config.tls_vulnerabilities
            or dirbuster
            or selected_scanners
            or crawl
            or ai_agent
            or javascript_inventory
            or llm_review
            or browser_options is not None
        )
        if push_to_secman and not secman_direct:
            if scan_mode in {"security", "both"}:
                _scanner_id("extended" if extended else "security", combined=scan_mode == "both")
            if scan_mode in {"visual", "both"}:
                _scanner_id("visual", combined=scan_mode == "both")
        if llm_review:
            load_prompt(llm_prompt)
            review_options = ReviewOptions(
                prompt_path=llm_prompt,
                api_key=os.environ.get("OPENROUTER_API_KEY", ""),
                model=os.environ.get("SECMAN_OPENROUTER_MODEL", "anthropic/claude-sonnet-4.5"),
                base_url=os.environ.get(
                    "SECMAN_OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1"
                ),
            )
        if targets_from_secman:
            source_mode = (
                "visual" if scan_mode == "visual" else ("extended" if extended else "security")
            )
            error_console.print("[dim]Fetching authorized subjects from SecMan…[/dim]")
            targets = _targets_from_secman(_scanner_id(source_mode, combined=scan_mode == "both"))
        elif targets_from_secman_assets:
            if pqc_only:
                asset_mode = "pqc"
            elif scan_mode == "visual":
                asset_mode = "visual"
            else:
                asset_mode = "security-extended" if extended else "security"
            asset_list = _asset_mode_targets(asset_mode, exclude_hosts_file, aws_selection)
            targets = asset_list.targets
            # Targets are already filtered; this also covers redirects and follow-up requests.
            scan_config = replace(scan_config, exclusions=asset_list.exclusions)
        elif targets_from_crtsh is not None:
            targets = _targets_from_crtsh(
                targets_from_crtsh, crtsh_max_targets, AddressPolicy.from_config(scan_config)
            )
        else:
            loaded_targets = load_targets(target, targets_file, targets_csv, strict=strict)
            targets = loaded_targets.targets
            for skipped in loaded_targets.skipped:
                error_console.print(f"[yellow]Skipped invalid target[/yellow]: {skipped.reason}")
    except (
        OSError,
        TypeError,
        ValueError,
        TargetError,
        SecmanIntegrationError,
        crtsh.CrtshError,
    ) as error:
        raise typer.BadParameter(str(error)) from error
    if not targets:
        if not targets_from_secman_assets:
            raise typer.BadParameter("no usable targets were supplied")
        error_console.print(f"Nothing to scan. Skipped targets: {len(asset_list.invalid)}")
        raise typer.Exit(0)
    if selected_scanners and any(
        item.url != public_url(item.url) or urlsplit(item.url).path != "/" for item in targets
    ):
        raise typer.BadParameter(
            "External scanners require explicit origin-root targets without queries"
        )

    visual_options = None
    if scan_mode in {"visual", "both"}:
        try:
            visual_options = VisualOptions(
                output_dir=visual_output_dir or output_dir / "screenshots",
                analyze=not visual_no_ai,
                api_key=os.environ.get("SECMAN_VISION_API_KEY"),
                model=os.environ.get("SECMAN_VISION_MODEL", "anthropic/claude-sonnet-4.5"),
                base_url=os.environ.get("SECMAN_VISION_BASE_URL", "https://openrouter.ai/api/v1"),
                allowed_origins=frozenset(allowed_origin(value) for value in allowed_origins or ()),
                redacted_crops=visual_redacted_crops,
                jpeg_copy=upload_screenshots,
            )
        except ValueError as error:
            raise typer.BadParameter(str(error)) from error

    def execute(
        batch: tuple[NormalizedTarget, ...], offset: int, refused: tuple[TargetResult, ...]
    ) -> _Outcome:
        with traffic_run(scan_config) as traffic:
            security_run: ScanRun | None = None
            if scan_mode in {"security", "both"}:
                # Redirect destinations have no SecMan subject, so subject-bound runs skip them.
                follow_redirects = not (push_to_secman or targets_from_secman)
                security_progress = _ScanProgress(
                    "Post-quantum TLS scan" if pqc_only else "Security scan",
                    len(batch),
                    f"concurrency {scan_config.concurrency}, "
                    + (
                        "readiness probe only"
                        if pqc_only
                        else f"{'active' if scan_config.active else 'passive'} mode"
                    ),
                    quiet=summary,
                )
                try:
                    if pqc_only:
                        security_run = scan_all(
                            batch,
                            scan_config,
                            progress=security_progress,
                            traffic=traffic,
                            pqc_only=True,
                        )
                    elif (
                        browser_options is not None
                        or snapshot is not None
                        or dirbuster
                        or selected_scanners
                        or javascript_inventory
                        or crawl_options is not None
                        or agent_options is not None
                    ):
                        security_run = scan_all(
                            batch,
                            scan_config,
                            progress=security_progress,
                            dirbuster=dirbuster,
                            external_scanners=selected_scanners,
                            external_profile=reviewed_profile,
                            crawl_options=crawl_options,
                            agent_options=agent_options,
                            javascript=javascript_inventory,
                            script_origins=frozenset(
                                allowed_origin(value) for value in allowed_origins or ()
                            ),
                            traffic=traffic,
                            browser_options=browser_options,
                            api_operations=declared_operations,
                            advisory_snapshot=snapshot,
                            follow_external_redirects=follow_redirects,
                        )
                    else:
                        security_run = scan_all(
                            batch,
                            scan_config,
                            progress=security_progress,
                            traffic=traffic,
                            follow_external_redirects=follow_redirects,
                        )
                finally:
                    security_progress.close()
            visual_run: ScanRun | None = None
            if visual_options is not None:
                visual_progress = _ScanProgress(
                    "Visual scan",
                    len(batch),
                    f"concurrency {scan_config.concurrency}, "
                    f"vision analysis {'on' if visual_options.analyze else 'off'}",
                    quiet=summary,
                )
                try:
                    visual_run = scan_visual_all(
                        batch,
                        scan_config,
                        replace(visual_options, start_index=offset + 1),
                        progress=visual_progress,
                        traffic=traffic,
                    )
                except (OSError, RuntimeError, ValueError) as error:
                    error_console.print(f"[red]Operational error:[/red] {error}")
                    raise typer.Exit(2) from error
                finally:
                    visual_progress.close()
            if refused:
                if security_run is not None:
                    security_run = replace(security_run, targets=(*security_run.targets, *refused))
                if visual_run is not None:
                    visual_run = replace(visual_run, targets=(*visual_run.targets, *refused))
            run: ScanRun | None
            if security_run is not None and visual_run is not None:
                run = merge_runs(security_run, visual_run)
            else:
                run = security_run or visual_run
            if run is None:  # pragma: no cover - guarded by scan_mode validation
                raise typer.Exit(2)
            if llm_review:
                _write_reports(run, requested, output_dir, summary=summary)
                try:
                    if review_options is None:  # pragma: no cover - initialized with llm_review
                        raise RuntimeError("system review configuration is unavailable")
                    error_console.print("[dim]Reviewing sanitized evidence with OpenRouter…[/dim]")
                    run = review_run(run, review_options, traffic=traffic)
                    if security_run is not None:
                        security_run = _reviewed_snapshot(security_run, run)
                    elif visual_run is not None:
                        visual_run = _reviewed_snapshot(visual_run, run)
                except (httpx.HTTPError, OSError, RuntimeError, TypeError, ValueError) as error:
                    error_console.print(f"[red]Operational error:[/red] {error}")
                    raise typer.Exit(2) from error
            run = replace(run, metrics_json=json.dumps(traffic.metrics(), sort_keys=True))
            # For recurring scans an unchecked target is exit 3, not an operational failure.
            unchecked = any(result.status in INCOMPLETE_STATUSES for result in run.targets)
            operational_failure = not targets_from_secman_assets and unchecked
            stop = False
            try:
                _write_reports(run, requested, output_dir, summary=summary)
                if pqc_csv is not None and not targets_from_secman_assets:
                    console.print(f"PQC CSV report: {write_pqc_csv(run, pqc_csv)}")
                if push_to_secman:
                    _write_reports(run, ("json",), output_dir)
                if (
                    security_run is not None
                    and visual_run is not None
                    and (push_to_secman or "json" in requested)
                ):
                    write_json(security_run, output_dir / f"{run.run_id}-security.json")
                    write_json(visual_run, output_dir / f"{run.run_id}-visual.json")
                if store_db and not traffic.cancelled:
                    error_console.print("[dim]Storing run in MariaDB…[/dim]")
                    try:
                        store, connection = _database()
                        try:
                            store.save(run)
                        finally:
                            connection.close()
                    except (StorageError, OSError, ValueError):
                        operational_failure = True
                        error_console.print("MariaDB persistence failed; local report retained.")
                if push_to_secman and not traffic.cancelled:
                    combined = scan_mode == "both"
                    for scan_snapshot, mode in (
                        (security_run, "security-extended" if extended else "security"),
                        (visual_run, "visual"),
                    ):
                        if scan_snapshot is None:
                            continue
                        try:
                            if secman_direct:
                                incomplete = _push_direct_to_secman(
                                    scan_snapshot,
                                    "pqc" if pqc_only else mode,
                                    allow_resolution=pqc_only or mode == "security",
                                    deferred=defer_secman,
                                    screenshots=upload_screenshots and mode == "visual",
                                    supersede=targets_from_secman_assets,
                                )
                                unchecked = unchecked or bool(incomplete)
                                continue
                            _push_to_secman(
                                scan_snapshot,
                                active=scan_config.active if mode != "visual" else False,
                                scanner_id=_scanner_id(
                                    "extended" if mode == "security-extended" else mode,
                                    combined=combined,
                                ),
                                mode=mode,
                                terminal_coverage=mode == "security",
                                deferred=defer_secman,
                                screenshots=upload_screenshots and mode == "visual",
                            )
                        except (SecmanIntegrationError, OSError, ValueError) as error:
                            operational_failure = True
                            stop = stop or (isinstance(error, _Undelivered) and error.unreachable)
                            error_console.print(
                                f"{mode} synchronization failed; report/queue retained. Use delivery status."
                            )
            except (
                AmbiguousSubject,
                OSError,
                SecmanIntegrationError,
                StorageError,
                ValueError,
            ) as error:
                error_console.print(f"[red]Operational error:[/red] {error}")
                raise typer.Exit(2) from error
            found = False
            if threshold_name != "NONE":
                threshold = _SEVERITY[Severity[threshold_name]]
                found = any(
                    _SEVERITY[finding.severity] >= threshold
                    for result in run.targets
                    for finding in result.findings
                )
            return _Outcome(run, operational_failure, unchecked, found, stop or traffic.cancelled)

    if not targets_from_secman_assets:
        outcome = execute(targets, 0, ())
        if outcome.failed:
            raise typer.Exit(2)
        if outcome.findings:
            raise typer.Exit(1)
        return

    outcomes: list[_Outcome] = []
    for start in range(0, len(targets), CHUNK_SIZE):
        allowed, refused = split_skipped(
            targets[start : start + CHUNK_SIZE],
            AddressPolicy.from_config(scan_config),
            tls_only=pqc_only,
        )
        outcomes.append(execute(allowed, start, refused))
        if outcomes[-1].stop:
            error_console.print(
                "[red]Stopping:[/red] SecMan is unreachable or the run was cancelled"
            )
            break
    if pqc_csv is not None:
        combined_results = tuple(item for done in outcomes for item in done.run.targets)
        path = write_pqc_csv(replace(outcomes[-1].run, targets=combined_results), pqc_csv)
        console.print(f"PQC CSV report: {path}")
    skipped_count = len(asset_list.invalid) + sum(
        result.status is TargetStatus.SKIPPED for done in outcomes for result in done.run.targets
    )
    error_console.print(f"Skipped targets: {skipped_count}")
    if any(done.failed or done.stop for done in outcomes):
        raise typer.Exit(2)
    if any(done.unchecked for done in outcomes):
        raise typer.Exit(3)
    if any(done.findings for done in outcomes):
        raise typer.Exit(1)


@app.command()
def compare(
    old: Annotated[Path, typer.Argument(help="Earlier local JSON report.")],
    new: Annotated[Path, typer.Argument(help="Later local JSON report.")],
    json_output: Annotated[
        bool, typer.Option("--json", help="Print machine-readable comparison JSON.")
    ] = False,
) -> None:
    """Compare stable finding IDs without claiming resolution from partial coverage."""
    try:
        result = compare_reports(old, new)
    except (OSError, TypeError, ValueError) as error:
        raise typer.BadParameter(str(error)) from error
    if json_output:
        typer.echo(json.dumps(result, sort_keys=True))
        return
    console.print(
        f"[bold]Comparison[/bold] {escape(str(result['oldRunId']))} "
        f"→ {escape(str(result['newRunId']))}"
    )
    for name in ("introduced", "resolved", "unconfirmedAbsent"):
        console.print(f"{name}: {len(result[name])}")
    console.print(f"unchanged: {result['unchangedCount']}")


@audit_app.command("import")
def audit_import(
    findings_file: Annotated[Path, typer.Argument(help="findings.json from the audit skill.")],
    target: Annotated[
        str | None, typer.Option("--target", help="Deployed URL the audited code belongs to.")
    ] = None,
    commit_sha: Annotated[str | None, typer.Option("--commit-sha")] = None,
    min_severity: Annotated[
        Severity, typer.Option("--min-severity", case_sensitive=False)
    ] = Severity.INFO,
    include_needs_validation: Annotated[bool, typer.Option("--include-needs-validation")] = False,
    include_exploit_detail: Annotated[
        bool,
        typer.Option("--include-exploit-detail", help="Include payloads and reproduction steps."),
    ] = False,
    output: Annotated[Path | None, typer.Option("--output", help="Write normalized JSON.")] = None,
    push_to_github: Annotated[bool, typer.Option("--push-to-github")] = False,
    github_repo: Annotated[str | None, typer.Option("--github-repo", help="owner/name")] = None,
    allow_public_repo: Annotated[bool, typer.Option("--allow-public-repo")] = False,
    max_issues: Annotated[int, typer.Option("--max-issues", min=1, max=100)] = 25,
    push_to_secman: Annotated[bool, typer.Option("--push-to-secman")] = False,
    scanner_id: Annotated[
        int | None, typer.Option("--scanner-id", help="Defaults to SECMAN_AUDIT_SCANNER_ID.")
    ] = None,
) -> None:
    """Normalize audit findings; optionally open GitHub issues and upload to SecMan.

    Without --push-to-* flags this is a local dry run. GitHub issues are created first so
    SecMan findings can link to them. Uploads never resolve older findings.
    """
    from .code_audit import (
        AuditError,
        GithubIssueClient,
        build_audit_run_body,
        load_audit_findings,
        publish_github_issues,
    )

    try:
        findings = load_audit_findings(
            findings_file,
            include_needs_validation=include_needs_validation,
            min_severity=min_severity,
            include_exploit_detail=include_exploit_detail,
        )
        issue_urls: dict[str, str] = {}
        if push_to_github:
            if not github_repo:
                raise AuditError("--github-repo is required with --push-to-github")
            token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
            with GithubIssueClient(github_repo, token) as github:
                issue_urls = publish_github_issues(
                    github,
                    findings,
                    commit_sha=commit_sha,
                    allow_public=allow_public_repo,
                    max_issues=max_issues,
                )
        if push_to_secman:
            if not target:
                raise AuditError("--target is required with --push-to-secman")
            normalized = normalize_target(target)
            sid = (
                scanner_id
                if scanner_id is not None
                else _scanner_id_from_env("SECMAN_AUDIT_SCANNER_ID")
            )
            with _integration_client() as client:
                from .secman import match_subject

                subject = match_subject(client.list_subjects(sid), normalized.url)
                if subject is None:
                    raise SecmanIntegrationError("no authorized SecMan subject matches --target")
                client.submit_run(
                    build_audit_run_body(
                        sid,
                        subject,
                        findings,
                        target_url=normalized.url,
                        commit_sha=commit_sha,
                        issue_urls=issue_urls,
                        typed_fields=client.contract_version() >= 2,
                    )
                )
        if output is not None:
            atomic_write(
                output,
                json.dumps(
                    [f.to_dict() | {"issueUrl": issue_urls.get(f.fingerprint)} for f in findings],
                    indent=2,
                    ensure_ascii=False,
                )
                + "\n",
            )
    except (AuditError, SecmanIntegrationError, TargetError, OSError) as error:
        error_console.print(f"[red]Audit import failed:[/red] {escape(str(error))}")
        raise typer.Exit(2) from error
    table = Table("Severity", "Verdict", "Location", "Title", "Issue")
    for item in findings:
        table.add_row(
            item.severity.value,
            item.verdict,
            item.location,
            escape(item.title),
            issue_urls.get(item.fingerprint, ""),
        )
    console.print(table)
    console.print(
        f"{len(findings)} finding(s); github={'yes' if push_to_github else 'no'} "
        f"secman={'yes' if push_to_secman else 'no'}"
    )


def _scanner_id_from_env(variable: str) -> int:
    try:
        value = int(os.environ.get(variable, ""))
    except ValueError as error:
        raise SecmanIntegrationError(f"{variable} is missing or invalid") from error
    if value < 1:
        raise SecmanIntegrationError(f"{variable} must be a positive integer")
    return value


@db_app.command("install")
def db_install() -> None:
    """Create or validate the optional MariaDB schema."""
    try:
        store, connection = _database()
        try:
            store.install()
        finally:
            connection.close()
    except StorageError as error:
        error_console.print(f"[red]{error}[/red]")
        raise typer.Exit(2) from error
    console.print("MariaDB schema is installed and current.")


@db_app.command("status")
def db_status() -> None:
    """Show the optional MariaDB schema status."""
    try:
        store, connection = _database()
        try:
            status = store.status()
        finally:
            connection.close()
    except StorageError as error:
        error_console.print(f"[red]{error}[/red]")
        raise typer.Exit(2) from error
    if not status.installed:
        console.print("MariaDB schema is not installed.")
        raise typer.Exit(2)
    console.print(f"MariaDB schema version: {status.version}")


@history_app.command("list")
def history_list(
    limit: Annotated[int, typer.Option("--limit", min=1, max=500)] = 50,
) -> None:
    """List recently stored runs from MariaDB."""
    try:
        store, connection = _database()
        try:
            runs = store.list_runs(limit)
        finally:
            connection.close()
    except StorageError as error:
        error_console.print(f"[red]{error}[/red]")
        raise typer.Exit(2) from error
    table = Table("Run", "Started", "Targets", "Findings", "Components")
    for run in runs:
        table.add_row(
            run.run_id,
            run.started_at.isoformat(),
            str(run.target_count),
            str(run.finding_count),
            str(run.component_count),
        )
    console.print(table)


@app.command("evaluate")
def evaluate_command(
    corpus: Annotated[Path, typer.Argument(help="Synthetic vulnerable/safe response corpus JSON.")],
    output: Annotated[Path, typer.Option("--output", help="Detection measurements JSON.")],
) -> None:
    """Measure class-level precision/recall without any target requests."""
    try:
        result = evaluate(corpus)
        atomic_write(output, json.dumps(result, indent=2, sort_keys=True) + "\n")
    except (OSError, TypeError, ValueError) as error:
        raise typer.BadParameter(str(error)) from error
    console.print(f"Measurements: {output}")
    if not result["passed"]:
        raise typer.Exit(1)


@intel_app.command("update")
def intel_update(
    output: Annotated[Path, typer.Option("--output", help="Normalized offline snapshot path.")],
    advisory: Annotated[
        list[str] | None, typer.Option("--advisory", help="OSV advisory ID, repeatable.")
    ] = None,
    package: Annotated[
        list[str] | None,
        typer.Option(
            "--package", help="Supported npm package, repeatable; discovers new advisories."
        ),
    ] = None,
) -> None:
    """Explicitly fetch selected public OSV records; no target inventory is transmitted."""
    try:
        digest = update_snapshot(tuple(advisory or ()), output, packages=tuple(package or ()))
    except (httpx.HTTPError, OSError, RuntimeError, TypeError, ValueError) as error:
        error_console.print(f"[red]Advisory update failed:[/red] {error}")
        raise typer.Exit(2) from error
    console.print(f"Snapshot: {output}\nSHA-256: {digest}")


@history_app.command("export")
def history_export(
    run_id: Annotated[str, typer.Argument(help="Stored run UUID.")],
    output: Annotated[Path, typer.Option("--output", help="Destination JSON file.")],
) -> None:
    """Export a full archived JSON report; older summary-only runs fail explicitly."""
    try:
        store, connection = _database()
        try:
            document = store.export(run_id)
        finally:
            connection.close()
        atomic_write(output, json.dumps(document, indent=2, ensure_ascii=False) + "\n")
    except (OSError, StorageError, ValueError) as error:
        error_console.print(f"[red]Export failed:[/red] {error}")
        raise typer.Exit(2) from error
    console.print(f"JSON report: {output}")


@app.command("delivery")
def delivery_command(
    action: Annotated[str, typer.Argument(help="status, retry, upload, quarantine, or purge")],
    report: Annotated[
        Path | None, typer.Option("--report", help="upload: saved JSON report (<= 16 MiB).")
    ] = None,
    scanner_id: Annotated[
        int | None,
        typer.Option("--scanner-id", help="upload: SecMan scanner ID (not with --direct)."),
    ] = None,
    mode: Annotated[
        str,
        typer.Option(
            "--mode",
            help="Scanner-based upload: security, security-extended or visual. "
            "With --direct additionally pqc.",
        ),
    ] = "security",
    direct: Annotated[
        bool,
        typer.Option(
            "--direct",
            help="upload: send the report's targets via the direct-runs endpoint "
            "(no --scanner-id). Saved reports never resolve findings (completeCoverage=false).",
        ),
    ] = False,
    defer: Annotated[
        bool, typer.Option("--defer", help="Queue only; do not contact SecMan.")
    ] = False,
    resume_blocked: Annotated[bool, typer.Option("--resume-blocked")] = False,
    delivery_id: Annotated[str | None, typer.Option("--delivery-id")] = None,
) -> None:
    """Upload a saved JSON report or recover durable deliveries without rescanning.

    status: list the queue. retry: send pending records (scanner-based and direct). upload
    --report FILE (--scanner-id ID | --direct) [--mode ...]: enqueue and send a saved report.
    quarantine --delivery-id ID: park a permanently blocked record. purge [--delivery-id ID]:
    delete quarantined records (they count against the queue limit until then).

    Example: secman-web-check delivery upload --report scan-output/<run>.json --direct --mode pqc
    """
    from .delivery import deliver, direct_templates, queue_path, synchronize, templates
    from .integration_outbox import DeliveryError, Outbox

    if action not in {"status", "retry", "upload", "quarantine", "purge"} or mode not in {
        "security",
        "security-extended",
        "visual",
        "pqc",
    }:
        raise typer.BadParameter("Choose status/retry/upload/quarantine/purge and a supported mode")
    try:
        if action == "upload":
            if direct:
                if (
                    report is None
                    or scanner_id is not None
                    or report.stat().st_size > 16 * 1024 * 1024
                ):
                    raise ValueError("A bounded JSON report and no scanner ID are required")
                records = direct_templates(json.loads(report.read_text()), mode)
            else:
                if (
                    report is None
                    or scanner_id is None
                    or mode == "pqc"
                    or report.stat().st_size > 16 * 1024 * 1024
                ):
                    raise ValueError("A bounded JSON report and scanner ID are required")
                records = templates(json.loads(report.read_text()), scanner_id, mode)
            deliver(records, _integration_client, deferred=defer)
        queue = Outbox(queue_path())
        try:
            if action == "quarantine":
                if not delivery_id:
                    raise ValueError("--delivery-id is required")
                queue.quarantine(delivery_id)
                rows = queue.status()
            elif action == "purge":
                error_console.print(f"Purged {queue.purge(delivery_id)} quarantined record(s).")
                rows = queue.status()
            elif action != "status" and not defer:
                rows = synchronize(queue, _integration_client, resume=resume_blocked)
            else:
                rows = queue.status()
        finally:
            queue.close()
        typer.echo(json.dumps(rows))
        if (
            action in {"retry", "upload"}
            and not defer
            and any(row["state"] not in {"delivered", "quarantined"} for row in rows)
        ):
            raise typer.Exit(2)
    except (DeliveryError, ValueError, OSError):
        error_console.print("Delivery failed; inspect retained queue and configuration.")
        raise typer.Exit(2) from None


if __name__ == "__main__":
    app()
