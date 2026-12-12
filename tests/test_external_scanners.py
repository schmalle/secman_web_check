"""Nuclei/Nikto adapters: command shape and strict output parsing, with no process launched."""

import json
from contextlib import contextmanager
from pathlib import Path

import pytest

from secman_web_check import external_scanners
from secman_web_check.external_scanners import scan_with_external
from secman_web_check.models import Severity
from secman_web_check.targets import AddressPolicy, normalize_target

TARGET = normalize_target("https://example.com/")


class Profile:
    digest = "d" * 64

    def entry(self, name):
        return {"path": f"/reviewed/{name}", "assets": [{"path": "/reviewed/template.yaml"}]}


@pytest.fixture
def harness(monkeypatch):
    """Replace resolution, proxy, copies and the confined run; record each command."""
    state = {"commands": [], "outputs": {}, "resolved": 0}

    def resolve(target, policy):
        state["resolved"] += 1
        if state.get("deny"):
            raise ValueError("denied")
        return ("93.184.216.34",)

    @contextmanager
    def proxy(target, policy, traffic, timeout):
        yield 18123

    def copy(asset, destination):
        destination.write_bytes(b"copy")
        return destination

    def run(command, output, timeout, port, files):
        state["commands"].append(command)
        output.write_text(state["outputs"][Path(command[0]).name], encoding="utf-8")

    monkeypatch.setattr(external_scanners, "resolve_allowed", resolve)
    monkeypatch.setattr(external_scanners, "scoped_proxy", proxy)
    monkeypatch.setattr(external_scanners, "verified_copy", copy)
    monkeypatch.setattr(external_scanners, "confined_run", run)
    return state


def scan(scanners, **kwargs):
    return scan_with_external(TARGET, scanners, policy=AddressPolicy(), profile=Profile(), **kwargs)


def test_nuclei_runs_through_the_proxy_with_safe_flags(harness):
    rows = [
        {"template-id": "exposed-panel", "info": {"severity": "high"}},
        {"template-id": "odd", "info": {"severity": "unheard-of"}},
    ]
    harness["outputs"]["nuclei"] = "\n".join([json.dumps(rows[0]), "not json", json.dumps(rows[1])])
    result = scan(("nuclei",))
    assert result.errors == ()
    assert [(f.rule_id, f.severity) for f in result.findings] == [
        ("NUCLEI-exposed-panel", Severity.HIGH),
        ("NUCLEI-odd", Severity.INFO),
    ]
    assert all(f.engine == "nuclei" and Profile.digest in f.evidence for f in result.findings)
    command = harness["commands"][0]
    for flag in ("-no-interactsh", "-disable-redirects", "-disable-update-check", "-omit-raw"):
        assert flag in command
    assert command[command.index("-proxy") + 1] == "http://127.0.0.1:18123"
    assert command[command.index("-u") + 1] == TARGET.url
    assert command.count("-t") == 1


def test_nuclei_output_is_capped_at_500_rows(harness):
    row = json.dumps({"template-id": "repeat", "info": {"severity": "low"}})
    harness["outputs"]["nuclei"] = "\n".join([row] * 600)
    assert len(scan(("nuclei",)).findings) == 500


@pytest.mark.parametrize(
    "line",
    [
        json.dumps({"template-id": "bad id/../x"}),
        json.dumps(["not", "an", "object"]),
        json.dumps({"template-id": "ok", "info": "not an object"}),
    ],
)
def test_nuclei_untrusted_rows_fail_closed(harness, line):
    harness["outputs"]["nuclei"] = line
    result = scan(("nuclei",))
    assert result.findings == ()
    assert result.errors == ("nuclei scan failed",)


def test_nikto_findings_are_low_and_identity_checked(harness):
    harness["outputs"]["nikto"] = json.dumps(
        {"vulnerabilities": [{"id": "999100"}, "skip me", {"id": "000-1"}]}
    )
    result = scan(("nikto",), timeout_seconds=0.4)
    assert [(f.rule_id, f.severity) for f in result.findings] == [
        ("NIKTO-999100", Severity.LOW),
        ("NIKTO-000-1", Severity.LOW),
    ]
    command = harness["commands"][0]
    assert command[command.index("-maxtime") + 1] == "1s"
    assert command[command.index("-useproxy") + 1] == "http://127.0.0.1:18123"
    assert "-nointeractive" in command


@pytest.mark.parametrize("output", ["{broken", json.dumps({"vulnerabilities": [{"id": "a b"}]})])
def test_nikto_invalid_output_is_an_error(harness, output):
    harness["outputs"]["nikto"] = output
    assert scan(("nikto",)).errors == ("nikto scan failed",)


def test_nikto_non_object_document_yields_nothing(harness):
    harness["outputs"]["nikto"] = json.dumps(["vulnerabilities"])
    assert scan(("nikto",)) == external_scanners.ExternalScanResult()


def test_each_scanner_resolves_again_and_runs_once(harness):
    harness["outputs"].update(nuclei="", nikto=json.dumps({"vulnerabilities": []}))
    result = scan(("nuclei", "nikto", "nuclei"))
    assert result.errors == ()
    assert harness["resolved"] == 2
    assert [Path(c[0]).name for c in harness["commands"]] == ["nuclei", "nikto"]


def test_denied_resolution_reports_each_scanner_without_running(harness):
    harness["deny"] = True
    result = scan(("nuclei", "nikto"))
    assert result.errors == ("nuclei scan failed", "nikto scan failed")
    assert harness["commands"] == []


def test_unknown_scanner_is_refused():
    with pytest.raises(ValueError, match="unsupported external scanner: zap"):
        scan(("zap",))
