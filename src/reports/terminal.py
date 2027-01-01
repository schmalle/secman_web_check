"""Rich terminal report."""

from __future__ import annotations

from rich.console import Console
from rich.table import Table

from ..models import PqcStatus, ScanRun, Severity, TargetStatus, public_url
from .common import browser_http_label, browser_navigation_label, pqc_label, redirect_label

_PQC_BUCKETS = (
    (PqcStatus.PQ_PREFERRED, "Ready · hybrid ML-KEM preferred"),
    (PqcStatus.PQ_SUPPORTED, "Partial · hybrid accepted, classical preferred"),
    (PqcStatus.CLASSICAL_ONLY, "Not ready · TLS 1.3 classical key exchange only"),
    (PqcStatus.NO_TLS13, "Not ready · TLS 1.3 not supported"),
    (PqcStatus.INCONCLUSIVE, "Inconclusive"),
    (None, "Not checked"),
)
_SEVERITY_ORDER = tuple(reversed(Severity))


def render_summary(run: ScanRun, console: Console | None = None) -> None:
    """Aggregate counts only: no per-target blocks, so it stays short for long lists."""
    output = console if console is not None else Console()
    output.print(f"[bold]Scan summary[/bold] {run.run_id} ({run.profile})")
    statuses: dict[TargetStatus, int] = {
        status: 0 for status in TargetStatus if status is not TargetStatus.SKIPPED
    }
    for target in run.targets:
        statuses[target.status] = statuses.get(target.status, 0) + 1
    output.print(
        f"Targets: {len(run.targets)} · "
        + " · ".join(f"{status.value.lower()} {count}" for status, count in statuses.items())
    )
    severities = {severity: 0 for severity in _SEVERITY_ORDER}
    affected: dict[str, tuple[Severity, str, set[str]]] = {}
    for target in run.targets:
        for finding in target.findings:
            severities[finding.severity] += 1
            entry = affected.setdefault(finding.rule_id, (finding.severity, finding.title, set()))
            entry[2].add(target.target.url)
    output.print(
        "Findings: "
        + " · ".join(f"{severity.value.lower()} {count}" for severity, count in severities.items())
    )
    if run.profile == "pqc-only" or any(target.pqc is not None for target in run.targets):
        counts = {status: 0 for status, _label in _PQC_BUCKETS}
        for target in run.targets:
            counts[target.pqc.status if target.pqc is not None else None] += 1
        readiness = Table("Post-quantum TLS readiness", "Targets")
        for status, label in _PQC_BUCKETS:
            readiness.add_row(label, str(counts[status]))
        output.print(readiness)
    if affected:
        rules = Table("Severity", "Rule", "Finding", "Targets")
        ranked = sorted(
            affected.items(),
            key=lambda item: (_SEVERITY_ORDER.index(item[1][0]), -len(item[1][2]), item[0]),
        )
        for rule_id, (severity, title, urls) in ranked:
            rules.add_row(severity.value, rule_id, title, str(len(urls)))
        output.print(rules)


def render_terminal(run: ScanRun, console: Console | None = None) -> None:
    output = console if console is not None else Console()
    output.print(f"[bold]SecMan web-security scan[/bold] {run.run_id} ({run.profile})")
    output.print(f"Profile hash: {run.profile_hash}")
    for target in run.targets:
        output.print(
            f"\n[bold]{public_url(target.target.url)}[/bold] — {target.status.value} "
            f"({len(target.findings)} findings, {len(target.components)} components)"
        )
        if target.coverage.pages_discovered:
            output.print(
                f"Coverage: {target.coverage.pages_scanned} pages scanned, "
                f"{target.coverage.pages_discovered} discovered"
            )
        output.print(f"HTTP redirect followed: {redirect_label(target.exposure)}")
        if target.pqc is not None:
            output.print(f"Post-quantum TLS: {pqc_label(target.pqc)}", markup=False)
        output.print(f"Browser-style HTTP: {browser_http_label(target.browser_http)}", markup=False)
        navigation = browser_navigation_label(
            target.browser_navigation_observed, target.browser_navigation_diagnostic
        )
        output.print(f"Browser navigation after load: {navigation}", markup=False)
        if target.browser_navigation_hops:
            output.print(
                "Browser redirect hops: " + " → ".join(target.browser_navigation_hops), markup=False
            )
        if target.exposure is not None:
            status = (
                "-" if target.exposure.http_status is None else str(target.exposure.http_status)
            )
            body_length = (
                "-"
                if target.exposure.body_length is None
                else f"{target.exposure.body_length} bytes"
            )
            output.print(
                f"Exposure: {target.exposure.reachability.value} · HTTP {status} · "
                f"{target.exposure.redirect_count} redirects · body {body_length}"
            )
        for error in target.errors:
            output.print(f"[yellow]Incomplete:[/yellow] {error}")
        table = Table(show_header=True)
        table.add_column("Severity")
        table.add_column("Rule")
        table.add_column("Finding")
        table.add_column("Evidence")
        table.add_column("Attribution / validation")
        for finding in target.findings:
            table.add_row(
                finding.severity.value,
                finding.rule_id,
                finding.title,
                finding.evidence,
                f"{finding.engine} / {finding.model or '-'} / {finding.validation_status}",
            )
        output.print(table)
        if target.coverage.executions:
            counts: dict[str, int] = {}
            for item in target.coverage.executions:
                counts[item.state] = counts.get(item.state, 0) + 1
            output.print(
                "Check execution states: "
                + ", ".join(f"{key}={value}" for key, value in sorted(counts.items()))
            )
        if target.api_operations:
            api = Table("Method", "API path", "Source", "Parameters", "Execution")
            for operation in target.api_operations:
                api.add_row(
                    operation.method,
                    operation.path,
                    operation.source,
                    ", ".join(operation.parameters),
                    "executed" if operation.executed else "inventory only",
                )
            output.print(api)
        for stage in target.analysis_stages:
            output.print(
                f"Analysis {stage.name}: {stage.state}; model={stage.model}; "
                f"prompt={stage.prompt_hash}; policy={stage.policy_version}"
            )
        if target.components:
            components = Table(show_header=True)
            components.add_column("Category")
            components.add_column("Component")
            components.add_column("Version")
            components.add_column("Evidence")
            for component in target.components:
                components.add_row(
                    component.category.value,
                    component.name,
                    component.version or "unknown",
                    component.evidence,
                )
            output.print(components)
        if target.javascript_assets:
            scripts = Table(show_header=True)
            scripts.add_column("JavaScript URL")
            scripts.add_column("SHA-256")
            scripts.add_column("Bytes", justify="right")
            scripts.add_column("HTTP")
            for asset in target.javascript_assets:
                scripts.add_row(
                    public_url(asset.url),
                    asset.sha256,
                    str(asset.size_bytes),
                    str(asset.status_code),
                )
            output.print(scripts)
