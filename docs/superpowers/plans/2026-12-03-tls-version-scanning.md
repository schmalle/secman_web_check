# Holistic TLS Protocol-Version Scanning Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Classify SSL 2.0–TLS 1.3 per resolved address with ≤ 7 handshakes each. Turn the
observations into findings by a pure policy step. Persist and report the protocol matrix,
and optionally deliver it to SecMan.

**Architecture:** Stage A (`tls_versions.py`) runs one nassl handshake per version through
the single pinned/admitted dialer extracted from `tls_transport.py`. Stage B (`tls.py`)
narrows SSLyze cipher enumeration to the versions Stage A accepted. `tls_policy.py` maps
the `TlsProtocolInventory` to findings, per-rule `CheckExecution`s and errors. Reports,
MariaDB, `compare` and (Phase 3, cross-repo) the SecMan v1 inventory consume the same model.

**Tech Stack:** Python 3.12, nassl 5.4.0 / SSLyze 6.3.1 (already locked), Typer, pytest,
ruff, mypy strict, MariaDB. Phase 3: Kotlin/Micronaut backend, Astro/React frontend in `secman`.

**Spec:** `docs/TLS_VERSION_SCANNING.md`. Task 0 amends it as listed below. Executors read both.

## Global Constraints

- Branch `dev` in `extensions/secman_web_check` (verify `git branch --show-current` before editing and before committing). Phase 3 backend work: `task/tls-inventory` from `dev` in `secman`.
- No new third-party dependency. Use nassl/SSLyze from `uv.lock` only.
- Every TLS socket goes through `tls_transport.open_pinned_socket` (DNS revalidation, IP policy, port/host match, `TrafficController` admission `kind="tls"`). No second dial path.
- Persist only states, reason tokens, negotiated cipher names and counts. Never store raw handshake bytes.
- Existing rule IDs and severities are unchanged: `WEB-TLS-PROTOCOL-SSL-2` CRITICAL, `-SSL-3` HIGH, `-1-0` HIGH, `-1-1` MEDIUM.
- New rules: `WEB-TLS-PROTOCOL-MODERN-MISSING` HIGH, `WEB-TLS-PROTOCOL-1-3-MISSING` LOW (D2), `WEB-TLS-PROTOCOL-INCONSISTENT` LOW.
- `tls_max_addresses` default `4`, minimum `1` (D3). Env `SECMAN_WEB_CHECK_TLS_MAX_ADDRESSES`, CLI `--tls-max-addresses`.
- Reason tokens (closed set, ≤ 64 chars): `handshake-complete`, `protocol-version`, `handshake-failure`, `insufficient-security`, `alert`, `wrong-version`, `reset`, `eof`, `timeout`, `refused`, `denied`, `deadline`, `client-unsupported`, `library-error`, `stage-conflict`.
- Inconclusive evidence must never let a finding resolve. SecMan resolves by absence only on a `SUCCESS` run with `completeCoverage=true`, i.e. `TargetResult.complete`. So every `INCONCLUSIVE`/`UNTESTED` version must append an error.
- Full gate for this repo: `./scripts/verify.sh`. Commit messages end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Never push.

## Spec amendments (applied in Task 0)

- **A1, preferred version:** nassl's modern client does not expose the version of an auto-negotiated handshake. `preferred_version` is therefore the highest `ACCEPTED` version on the endpoint, with no 8th handshake. Budget: ≤ 7 per endpoint.
- **A2, resolution safety is run-level:** `CheckExecution`s never reach SecMan. Non-resolution is guaranteed because any `INCONCLUSIVE`/`UNTESTED` version adds an error, which makes `complete=False`. Per-rule executions stay for local reports and `compare`. Capping by `tls_max_addresses` is *visible* (evidence, execution reason, `addressesResolved`) but does **not** make the target incomplete. Today's single-address scan is also counted complete, and hosts with > 4 addresses would otherwise never resolve anything.
- **A3, reset/EOF:** Schannel-style servers reset the connection on a disabled version. A `reset`/`eof` counts as `REJECTED` when the same endpoint accepted at least one other version, and as `INCONCLUSIVE` otherwise.
- **A4, stage conflict:** Stage B enumerates only accepted versions, so the reachable conflict is "Stage A `ACCEPTED`, Stage B zero suites". That version becomes `INCONCLUSIVE`/`stage-conflict`.
- **A5, address selection:** interleave sorted IPv4 and sorted IPv6 answers (v4, v6, v4, …), then cap. Both families stay represented.
- **A6:** the MariaDB table is `scan_tls_observation` (matches the `scan_*` naming). JSON `schemaVersion` becomes `1.4`.
- **Decisions:** D1 accepted with a review gate (Task 10). D2 = LOW. D3 = 4. D4 deferred.

## Review Focus

1. **Server resets on disabled versions (IIS/Schannel)** → `REJECTED`, run complete. Not a permanently incomplete target. *Owned by Task 3 (`test_reset_is_rejected_only_when_endpoint_accepts_another_version`).*
2. **Deadline exhausted mid-Stage-A** → remaining versions `INCONCLUSIVE`/`deadline`, no dial attempted, no leaked lease, target incomplete. *Task 3 (`test_deadline_marks_remaining_versions_without_dialing`).*
3. **TLS 1.3-only server** → no protocol findings, Stage B queues only the 1.3 cipher command, and no "incomplete capability" errors come from unqueued commands. *Task 5 (`test_tls13_only_server_queues_only_tls13_and_reports_nothing`).*
4. **Mixed A/AAAA answers with cap 1–4** → deterministic interleaved selection. An IPv6 literal target works. *Task 3 (`test_address_selection_interleaves_families_and_caps`).*
5. **`http://` target and cross-host redirect** → no inventory. Protocol executions are `unsupported` for http, and the configured host is scanned on a cross-host redirect. *Task 6 (`test_http_target_has_no_tls_inventory_and_unsupported_protocol_rules`).*

---

## File Structure

| File | Responsibility | Phase |
| --- | --- | --- |
| `src/models.py` | `TlsVersion`, `ProtocolState`, `TlsVersionObservation`, `TlsEndpointInventory`, `TlsProtocolInventory`; `TargetResult.tls_inventory` | 1 |
| `src/config.py`, `src/cli.py` | `tls_max_addresses` | 1 |
| `src/tls_transport.py` | Public `open_pinned_socket`; SSLyze hook delegates to it | 1 |
| `src/tls_versions.py` (new) | Stage A: classify, probe, settle, select addresses, discover | 1 |
| `src/tls_policy.py` (new) | Pure inventory → findings/executions/errors; owns `_finding` helper | 1 |
| `src/checks/registry.py` | Three new rules | 1 |
| `src/tls.py` | Stage A → narrowed Stage B → policy; `TlsEvidence.inventory/executions` | 1 |
| `src/orchestrator.py`, `src/coverage.py` | Wire executions/inventory/errors; revision file lists | 1 |
| `src/reports/common.py`, `json_report.py`, `terminal.py`, `html.py` | Matrix rendering, JSON `tlsInventory` | 2 |
| `src/reports/compare.py` | `tlsTransitions` | 2 |
| `src/storage.py`, `db/migrations/005_tls_observation.sql` | Schema v5 and insert | 2 |
| `src/secman.py` | `inventory.tls` body (Phase 3) | 3 |
| `secman/src/backendng/...`, `secman/src/frontend/...`, `secman/docs/contracts/integration-run-v1.json` | Backend contract extension | 3 |

---

## Phase 0

### Task 0: Amend the spec

**Files:** Modify `docs/TLS_VERSION_SCANNING.md`

- [ ] **Step 1:** Apply A1–A6 to §4.1 (budget 7, no 8th handshake; reset/eof rule), §4.2 (conflict direction), §4.3 (interleave; cap does not set incomplete), §4.6 (run-level resolution guarantee; executions are local), §4.7 (table name, schema 1.4). Change the status line to `accepted 2026-12-03`. Mark D1–D4 as decided, as in "Decisions" above.
- [ ] **Step 2:** Commit.

```bash
git add docs/TLS_VERSION_SCANNING.md docs/superpowers/plans/2026-12-03-tls-version-scanning.md
git commit -m "docs: accept TLS version scanning spec and plan"
```

---

## Phase 1: Engine and policy

### Task 1: Data model and `tls_max_addresses` setting

**Files:**
- Modify: `src/models.py`, `src/config.py:15-90`, `src/cli.py:459-462,584`, `docs/CLI.md` (Traffic limits table), `docs/CONFIGURATION.md` (settings table)
- Test: `tests/test_models.py`, `tests/test_config.py`, `tests/test_cli.py`

**Interfaces — Produces:**
```python
class TlsVersion(StrEnum): SSL_2_0, SSL_3_0, TLS_1_0, TLS_1_1, TLS_1_2, TLS_1_3  # value == name
TLS_VERSIONS: tuple[TlsVersion, ...]           # oldest → newest, exactly the six above
class ProtocolState(StrEnum): ACCEPTED, REJECTED, INCONCLUSIVE, UNTESTED
@dataclass(frozen=True, slots=True)
class TlsVersionObservation: version: TlsVersion; state: ProtocolState; reason: str; cipher: str | None = None
    # conclusive -> bool property: state in {ACCEPTED, REJECTED}
@dataclass(frozen=True, slots=True)
class TlsEndpointInventory: ip: str; port: int; versions: tuple[TlsVersionObservation, ...]
    # __post_init__: versions must match TLS_VERSIONS order exactly, else ValueError
    # preferred_version -> TlsVersion | None : highest ACCEPTED
    # accepted -> frozenset[TlsVersion]
@dataclass(frozen=True, slots=True)
class TlsProtocolInventory: host: str; endpoints: tuple[TlsEndpointInventory, ...]; addresses_resolved: int
    # conclusive -> bool : every observation conclusive
    # complete -> bool   : conclusive and len(endpoints) == addresses_resolved
TargetResult.tls_inventory: TlsProtocolInventory | None = None
ScannerConfig.tls_max_addresses: int = 4
```

- [ ] **Step 1: Write failing tests**

```python
# tests/test_models.py
def test_endpoint_requires_all_six_versions_in_order():
    obs = [TlsVersionObservation(v, ProtocolState.REJECTED, "protocol-version") for v in TLS_VERSIONS]
    with pytest.raises(ValueError):
        TlsEndpointInventory("192.0.2.1", 443, tuple(reversed(obs)))
    with pytest.raises(ValueError):
        TlsEndpointInventory("192.0.2.1", 443, tuple(obs[:5]))

def test_preferred_version_is_highest_accepted_and_inventory_completeness():
    obs = tuple(
        TlsVersionObservation(v, ProtocolState.ACCEPTED if v in {TlsVersion.TLS_1_0, TlsVersion.TLS_1_2} else ProtocolState.REJECTED, "x")
        for v in TLS_VERSIONS
    )
    endpoint = TlsEndpointInventory("192.0.2.1", 443, obs)
    assert endpoint.preferred_version is TlsVersion.TLS_1_2
    assert endpoint.accepted == {TlsVersion.TLS_1_0, TlsVersion.TLS_1_2}
    assert TlsProtocolInventory("h", (endpoint,), 1).complete is True
    assert TlsProtocolInventory("h", (endpoint,), 3).complete is False
    assert TlsProtocolInventory("h", (endpoint,), 3).conclusive is True

# tests/test_config.py
def test_tls_max_addresses_default_env_and_bounds():
    assert ScannerConfig().tls_max_addresses == 4
    assert load_config(None, {"SECMAN_WEB_CHECK_TLS_MAX_ADDRESSES": "2"}).tls_max_addresses == 2
    with pytest.raises(ValueError):
        ScannerConfig(tls_max_addresses=0)

# tests/test_cli.py — follow the existing option-forwarding test style there
def test_tls_max_addresses_option_reaches_config(...): ...  # `--tls-max-addresses 1` → config.tls_max_addresses == 1
```

- [ ] **Step 2:** Run `uv run --locked pytest tests/test_models.py tests/test_config.py tests/test_cli.py -q`. Expected: the new tests FAIL (ImportError / AttributeError).
- [ ] **Step 3:** Implement the model types listed under Interfaces. Add `tls_max_addresses` to `ScannerConfig`, to the `__post_init__` check (`"tls_max_addresses must be at least 1"`) and to the integer set in `_coerce`. Add the Typer option `--tls-max-addresses` (`int | None`, `rich_help_panel="Traffic limits"`, `min=1`) and forward it to `load_config`. Add one row each to `docs/CLI.md` and `docs/CONFIGURATION.md`.
- [ ] **Step 4:** Re-run the Step 2 command. Expected: PASS.
- [ ] **Step 5:** Commit: `git add src/models.py src/config.py src/cli.py docs/CLI.md docs/CONFIGURATION.md tests/test_models.py tests/test_config.py tests/test_cli.py && git commit -m "feat(tls): add protocol inventory model and tls_max_addresses"`

### Task 2: Extract `open_pinned_socket`

**Files:** Modify `src/tls_transport.py:46-95`. Test: `tests/test_tls_policy.py`

**Interfaces — Produces:**
```python
def open_pinned_socket(
    target: NormalizedTarget, config: ScannerConfig, controller: TrafficController,
    ip: str, port: int, deadline: float, network_timeout: float,
) -> socket.socket   # a _LeasedSocket; raises TlsConnectionDenied on any policy/admission refusal
```
The SSLyze `connect` hook keeps its own `location.hostname != target.host` check, then
delegates. All existing checks move into `open_pinned_socket` unchanged.

- [ ] **Step 1: Write failing tests** in `tests/test_tls_policy.py`:
  - `test_open_pinned_socket_refuses_denied_ip_wrong_port_and_dns_drift`: three cases. Monkeypatching `AddressPolicy.allows` to False, `port=8443` for a `:443` target, and `resolve_allowed` raising `AddressDenied` each raise `TlsConnectionDenied`. `socket.create_connection` (monkeypatched to record) is never called.
  - `test_open_pinned_socket_holds_and_releases_lease`: on success `traffic.ledger.lease_count() == 1`, after `.close()` it is `0`, and `traffic.metrics()["tls"] == 1`.
- [ ] **Step 2:** `uv run --locked pytest tests/test_tls_policy.py -q`. Expected: the new tests FAIL (ImportError). The existing tests pass.
- [ ] **Step 3:** Move the body of `connect()` into `open_pinned_socket`. `connect` computes nothing new: it passes `location.ip_address`, `location.port` and the shared `deadline`.
- [ ] **Step 4:** Re-run. Expected: all PASS, including `test_real_sslyze_certificate_handshakes_share_and_release_socket_leases`.
- [ ] **Step 5:** Commit: `git commit -m "refactor(tls): expose single pinned socket dialer" -- src/tls_transport.py tests/test_tls_policy.py`

### Task 3: Stage A version discovery

**Files:** Create `src/tls_versions.py`, `tests/test_tls_versions.py`. Modify `src/coverage.py` (add `tls_versions.py` to `engineRevision`), `docs/ARCHITECTURE.md` (module table row), `docs/SAFETY.md` (Stage A handshake characteristics).

**Interfaces:**
- Consumes: Task 1 model, Task 2 `open_pinned_socket`.
- Produces:
```python
RETRY_CIPHERS_TLS12: str = "ECDHE+AESGCM:ECDHE+CHACHA20"
def classify_failure(error: BaseException) -> tuple[ProtocolState, str]
def probe_version(sock: socket.socket, host: str, version: TlsVersion, ciphers: str | None = None) -> TlsVersionObservation
def settle_endpoint(observations: tuple[TlsVersionObservation, ...]) -> tuple[TlsVersionObservation, ...]
def select_addresses(addresses: tuple[str, ...], limit: int) -> tuple[str, ...]
def discover(target: NormalizedTarget, config: ScannerConfig, traffic: TrafficController,
             addresses: tuple[str, ...], deadline: float) -> TlsProtocolInventory
```

Rules the implementer cannot derive:
- `classify_failure` mapping, checked in this order:

| Input | Result |
| --- | --- |
| `TlsConnectionDenied` | `INCONCLUSIVE`, `denied` |
| `TimeoutError` | `INCONCLUSIVE`, `timeout` |
| `ConnectionRefusedError` | `INCONCLUSIVE`, `refused` |
| `ConnectionResetError` | `REJECTED`, `reset` |
| nassl error, message contains `alert protocol version` | `REJECTED`, `protocol-version` |
| … `alert handshake failure` | `REJECTED`, `handshake-failure` |
| … `alert insufficient security` | `REJECTED`, `insufficient-security` |
| … `wrong version number` / `unsupported protocol` / `wrong ssl version` | `REJECTED`, `wrong-version` |
| … `no protocols available` / `no ciphers available` | `UNTESTED`, `client-unsupported` |
| … any other `alert` | `REJECTED`, `alert` |
| nassl/OS error signalling peer EOF (pin the exact text from the Step 6 fixture) | `REJECTED`, `eof` |
| anything else | `INCONCLUSIVE`, `library-error` |

- `probe_version`: `LegacySslClient` for SSL 2.0, SSL 3.0, TLS 1.0 and TLS 1.1 (as SSLyze does). `SslClient` for TLS 1.2/1.3. Use `ssl_verify=OpenSslVerifyEnum.NONE`, `server_name_indication=host`, cipher list `ciphers or "ALL:COMPLEMENTOFALL"` (plus `@SECLEVEL=0` on the modern client for TLS 1.2). `do_handshake()` once; on success `ACCEPTED`, `handshake-complete`, `cipher=get_current_cipher_name()`. Always `shutdown()`/close in `finally`. Never `write`/`read` application data.
- `settle_endpoint`: if no observation is `ACCEPTED`, rewrite every `REJECTED` with reason `reset`/`eof` to `INCONCLUSIVE` (same reason). Otherwise return the input unchanged.
- `select_addresses`: sort v4 and v6 separately by `ipaddress.ip_address`, interleave v4 first, then truncate to `limit`.
- `discover`: for each selected IP, and each version in `TLS_VERSIONS`: if `monotonic() >= deadline`, record `INCONCLUSIVE`/`deadline` without dialing. Otherwise dial via `open_pinned_socket(..., network_timeout=config.connect_timeout_seconds)`, catch the dial error through `classify_failure`, and probe. For `TLS_1_2` with result `REJECTED`/`handshake-failure`, dial once more and probe with `RETRY_CIPHERS_TLS12`. Then `settle_endpoint`. `addresses_resolved=len(addresses)`.

- [ ] **Step 1: Write failing unit tests** (`tests/test_tls_versions.py`; fake errors built from `nassl._nassl.OpenSSLError("…tlsv1 alert protocol version")` etc.):
  - `test_classify_failure_table`: parametrized over every row of the table above.
  - `test_reset_is_rejected_only_when_endpoint_accepts_another_version`: with TLS 1.2 `ACCEPTED`, a TLS 1.0 `reset` stays `REJECTED`. With nothing accepted, every `reset`/`eof` becomes `INCONCLUSIVE`, and `protocol-version` stays `REJECTED`.
  - `test_address_selection_interleaves_families_and_caps`: `("2001:db8::2","192.0.2.9","2001:db8::1","192.0.2.1")` with limit 3 → `("192.0.2.1","2001:db8::1","192.0.2.9")`. Limit 1 → `("192.0.2.1",)`. A v6-only input works.
  - `test_discover_handshake_budget`: monkeypatch `tls_versions.open_pinned_socket` (counting fake socket) and `tls_versions.probe_version` (accept 1.2/1.3, reject others with `protocol-version`). Two addresses → 12 dials, `inventory.endpoints[0].preferred_version is TLS_1_3`. Then make the first TLS 1.2 probe return `handshake-failure` → 13 dials, and the retry was called with `RETRY_CIPHERS_TLS12`.
  - `test_deadline_marks_remaining_versions_without_dialing`: deadline already past → 0 dials, all six `INCONCLUSIVE`/`deadline`, `inventory.conclusive is False`.
  - `test_denied_dial_is_inconclusive_not_rejected`: the fake dialer raises `TlsConnectionDenied` → `INCONCLUSIVE`/`denied`.
- [ ] **Step 2:** `uv run --locked pytest tests/test_tls_versions.py -q`. Expected: FAIL (module missing).
- [ ] **Step 3:** Implement `src/tls_versions.py` per Interfaces and rules.
- [ ] **Step 4:** Re-run. Expected: PASS.
- [ ] **Step 5: Write the real-handshake fixture test.** Reuse the certificate/server helper from `test_real_sslyze_certificate_handshakes_share_and_release_socket_leases` (extract it into `tests/fixtures/tls_server.py` as `serve_tls(tmp_path, minimum, maximum, ciphers=None)`, a context manager yielding the port). Then add `test_real_version_matrix` parametrized over Python `ssl.TLSVersion` profiles:

| Profile | Expected `ACCEPTED` |
| --- | --- |
| min=max=TLSv1_3 | `{TLS_1_3}` |
| min=max=TLSv1_2 | `{TLS_1_2}` |
| min=TLSv1_2, max=TLSv1_3 | `{TLS_1_2, TLS_1_3}` |
| min=max=TLSv1, ciphers `DEFAULT@SECLEVEL=0` | `{TLS_1_0}`; `pytest.skip` if the local OpenSSL refuses to build the context |

  Every other version must be `REJECTED`. `traffic.ledger.lease_count() == 0` afterwards. Use the same three monkeypatches as the existing real test (loopback resolve and `allows`).
- [ ] **Step 6:** `uv run --locked pytest tests/test_tls_versions.py -q`. Expected: PASS. If a real failure message falls into `library-error`, add its exact substring to the classifier table (code and the parametrized test) and re-run. That is how the EOF row gets pinned.
- [ ] **Step 7:** Add `tls_versions.py` to `engineRevision` in `src/coverage.py`, the module row to `docs/ARCHITECTURE.md` (test file `test_tls_versions.py`), and to `docs/SAFETY.md` one paragraph: "Stage A: ≤ 7 complete, ordinary handshakes per address, SNI = configured host, no application data, no malformed records".
- [ ] **Step 8:** Commit: `git commit -m "feat(tls): add bounded per-version protocol discovery" -- src/tls_versions.py src/coverage.py docs/ARCHITECTURE.md docs/SAFETY.md tests/test_tls_versions.py tests/fixtures/tls_server.py tests/test_tls_policy.py`

### Task 4: Protocol policy and rules

**Files:** Create `src/tls_policy.py`, `tests/test_tls_protocol_policy.py`. Modify `src/checks/registry.py` (after `WEB-TLS-PROTOCOL-1-1`), `docs/CHECKS.md` (TLS table), `docs/ARCHITECTURE.md` (module row), `src/coverage.py` (`tls_policy.py` into `rulesRevision`).

**Interfaces:**
- Consumes: Task 1 model; `Finding`, `CheckExecution` from `models`; `RULES`.
- Produces:
```python
PROTOCOL_RULES: tuple[str, ...]  # the 4 existing + 3 new protocol rule IDs
def make_finding(rule_id: str, target: NormalizedTarget, evidence: str) -> Finding   # moved from tls._finding
@dataclass(frozen=True, slots=True)
class PolicyOutcome: findings: tuple[Finding, ...]; executions: tuple[CheckExecution, ...]; errors: tuple[str, ...]
def evaluate_protocol_policy(target: NormalizedTarget, inventory: TlsProtocolInventory) -> PolicyOutcome
def protocol_executions(url: str, state: str, reason: str = "") -> tuple[CheckExecution, ...]  # for unsupported/failed paths
```
Semantics:
- **Precedence per rule:** `executed-positive` if the condition holds on conclusive evidence. Otherwise `failed` if any input the rule needs is not conclusive (any `INCONCLUSIVE`/`UNTESTED`). Otherwise `executed-negative`.
- **Conditions:** legacy rules fire if any endpoint has the version `ACCEPTED`. MODERN-MISSING fires if some endpoint has TLS 1.2 **and** 1.3 `REJECTED` and ≥ 1 version `ACCEPTED`. 1-3-MISSING fires if some endpoint has TLS 1.3 `REJECTED` and ≥ 1 version `ACCEPTED`. INCONSISTENT fires if ≥ 2 fully conclusive endpoints have different `accepted` sets.
- **Evidence string:** `"<label> accepted on <ip>:<port>[, …]; addresses scanned <n> of <m>"`. The label keeps today's wording (`"TLS 1.0 accepted"`), so the evidence of existing findings stays recognisable.
- **Execution `reason`:** `"addresses scanned n of m"` when capped, else `""`.
- **`errors`:** one per non-conclusive observation: `"TLS protocol <VERSION> <state lower> on <ip>: <reason>"`.

- [ ] **Step 1: Write failing tests** (a table-driven builder `inv(*endpoints)` where each endpoint is a dict version→state):
  - `test_legacy_versions_map_to_existing_rules_and_severities`: endpoint accepting SSL2/SSL3/1.0/1.1/1.2 → rule IDs and severities exactly CRITICAL/HIGH/HIGH/MEDIUM, plus `1-3-MISSING` LOW.
  - `test_modern_only_server_has_no_findings`: 1.2+1.3 accepted → no findings, all 7 executions `executed-negative`, `errors == ()`.
  - `test_tls13_only_server_has_no_findings`.
  - `test_modern_missing_fires_high`: only 1.0 accepted → `WEB-TLS-PROTOCOL-MODERN-MISSING` HIGH present.
  - `test_inconclusive_version_fails_its_rules_and_reports_errors`: 1.0 `INCONCLUSIVE` → `WEB-TLS-PROTOCOL-1-0` execution `failed`, no 1-0 finding, one error mentioning `TLS_1_0`.
  - `test_positive_wins_over_inconclusive_on_other_endpoint`: endpoint A accepts 1.0, endpoint B 1.0 inconclusive → 1-0 `executed-positive`.
  - `test_inconsistent_backends`: A {1.2,1.3}, B {1.0,1.2} → `INCONSISTENT` LOW plus the `1-0` finding whose evidence names only B.
  - `test_capped_coverage_is_visible_but_not_an_error`: 1 endpoint, `addresses_resolved=3` → `errors == ()`, every execution reason `"addresses scanned 1 of 3"`.
- [ ] **Step 2:** `uv run --locked pytest tests/test_tls_protocol_policy.py -q`. Expected: FAIL.
- [ ] **Step 3:** Implement `tls_policy.py`. Add the three `Rule`s to `registry.py`:
  - `WEB-TLS-PROTOCOL-MODERN-MISSING`, HIGH, "No modern TLS protocol is supported", "The endpoint accepted neither TLS 1.2 nor TLS 1.3.", "Enable TLS 1.2 and TLS 1.3 and disable older protocols."
  - `WEB-TLS-PROTOCOL-1-3-MISSING`, LOW, "TLS 1.3 is not supported", "The endpoint rejected TLS 1.3 handshakes.", "Enable TLS 1.3 alongside TLS 1.2."
  - `WEB-TLS-PROTOCOL-INCONSISTENT`, LOW, "TLS protocol support differs between addresses", "Resolved addresses of this host accept different TLS protocol versions.", "Apply one TLS configuration to every server behind the hostname."

  Add the three rows to `docs/CHECKS.md`.
- [ ] **Step 4:** Re-run. Then `uv run --locked pytest -q`. Expected: PASS (registry-consistency tests included).
- [ ] **Step 5:** Commit: `git commit -m "feat(tls): evaluate protocol inventory against TLS 1.2/1.3 baseline" -- src/tls_policy.py src/checks/registry.py src/coverage.py docs/CHECKS.md docs/ARCHITECTURE.md tests/test_tls_protocol_policy.py`

### Task 5: Integrate Stage A and narrowed Stage B in `TlsScanner`

**Files:** Modify `src/tls.py`, `tests/test_tls.py`

**Interfaces:**
- Consumes: `discover` (Task 3); `evaluate_protocol_policy`, `make_finding`, `PolicyOutcome` (Task 4).
- Produces:
```python
@dataclass(frozen=True, slots=True)
class TlsEvidence:
    complete: bool
    errors: tuple[str, ...] = ()
    inventory: TlsProtocolInventory | None = None
    executions: tuple[CheckExecution, ...] = ()
TlsScanner.scan(target) -> tuple[TlsEvidence, tuple[Finding, ...]]          # signature unchanged
TlsScanner._translate(target, attempts, queued: frozenset[str]) -> tuple[TlsEvidence, tuple[Finding, ...]]
```
Flow in `scan` for https:
1. `controller = self.traffic or TrafficController(self.config)` (shared by Stage A and the SSLyze hook); `addresses = resolve_allowed(...)`; `deadline = monotonic() + config.target_timeout_seconds`.
2. `inventory = discover(target, config, controller, addresses, deadline)`.
3. The primary endpoint is `inventory.endpoints[0]`. The SSLyze `ServerNetworkLocation.ip_address` is that endpoint's IP.
4. If `primary.accepted` is empty, skip SSLyze and add the error `"TLS handshake failed for every protocol version"`.
5. Otherwise queue `{CERTIFICATE_INFO, TLS_COMPRESSION}` ∪ the cipher command for each accepted version ∪ the vulnerability commands if opted in.
6. `_translate` ignores every attempt name not in `queued` (no "incomplete" error for unqueued commands). It drops the protocol loop (now policy). It keeps the weak-cipher, certificate and vulnerability logic.
7. Conflict (A4): a queued cipher command that completed with zero accepted suites marks that version `INCONCLUSIVE`/`stage-conflict` in the inventory (`dataclasses.replace`, then `settle_endpoint` is not re-run).
8. Run `evaluate_protocol_policy` on the final inventory. Findings = policy + translate. Errors = translate errors + policy errors + conflict errors. `complete = not errors`.

- [ ] **Step 1: Write failing tests** in `tests/test_tls.py` (monkeypatch `secman_web_check.tls.discover`, `resolve_allowed` and the SSLyze `Scanner` with a fake that records `scan_commands` and returns `SimpleNamespace` attempts):
  - `test_tls13_only_server_queues_only_tls13_and_reports_nothing`: the inventory accepts only 1.3 → queued cipher commands == `{TLS_1_3_CIPHER_SUITES}`, `evidence.errors == ()`, no protocol findings, `evidence.inventory` is the discovered one.
  - `test_stage_conflict_marks_version_inconclusive`: 1.2 accepted in A, but the fake SSLyze returns zero 1.2 suites → `inventory` 1.2 state `INCONCLUSIVE`/`stage-conflict`, `evidence.complete is False`.
  - `test_no_accepted_version_skips_sslyze`: the fake `Scanner` is never constructed; the error is present.
  - Update `test_tls_translation_reports_legacy_protocol_weak_cipher_and_heartbleed`: pass `queued`. The assertion on `WEB-TLS-PROTOCOL-1-0` moves to Task 4 coverage, so assert only the weak-cipher and Heartbleed findings here.
- [ ] **Step 2:** `uv run --locked pytest tests/test_tls.py -q`. Expected: the new tests FAIL.
- [ ] **Step 3:** Implement per the flow above. Delete `tls._finding` and import `make_finding`.
- [ ] **Step 4:** `uv run --locked pytest tests/test_tls.py tests/test_tls_policy.py tests/test_tls_versions.py -q`. Expected: PASS.
- [ ] **Step 5:** Commit: `git commit -m "feat(tls): run version discovery before narrowed cipher enumeration" -- src/tls.py tests/test_tls.py`

### Task 6: Orchestrator wiring

**Files:** Modify `src/orchestrator.py:315-335,533-560`, `src/config.py:27` (update the "~540 handshakes" comment to the measured figure from Task 3/5), `docs/CLI.md:134` (same figure). Test: `tests/test_orchestrator.py`

**Interfaces — Consumes:** `TlsEvidence.inventory/executions`, `protocol_executions` (Task 4).

- In the https success path: `executions.extend(tls_evidence.executions)` alongside the existing `tls:inventory` execution (still used by the certificate rules).
- Non-https: `executions.extend(protocol_executions(target.url, "unsupported"))`.
- In the `except` path: `protocol_executions(target.url, "failed")`.
- Pass `tls_inventory=tls_evidence.inventory` into the main `TargetResult(...)`.

- [ ] **Step 1: Write failing tests** (inject `tls_scanner=` fakes as the existing tests do):
  - `test_http_target_has_no_tls_inventory_and_unsupported_protocol_rules`: an `http://` target → `result.tls_inventory is None`, all 7 protocol executions `unsupported`.
  - `test_inconclusive_tls_version_makes_target_incomplete`: the fake returns `TlsEvidence(False, ("TLS protocol TLS_1_0 inconclusive on 192.0.2.1: timeout",), inventory, executions)` → `result.complete is False`, `status is PARTIAL`, `result.tls_inventory is inventory`.
  - `test_cross_host_redirect_tls_scans_configured_host` (if not already covered, extend the existing redirect test): the fake records the scanned host == the configured host.
- [ ] **Step 2:** `uv run --locked pytest tests/test_orchestrator.py -q`. Expected: FAIL.
- [ ] **Step 3:** Implement the wiring above.
- [ ] **Step 4:** `./scripts/verify.sh`. Expected: `secman-web-check verification passed`.
- [ ] **Step 5:** Run a smoke scan against an authorized public target the user names (do **not** pick one yourself). Record the handshake total from the traffic metrics and put that number into the comments from the Files list.
- [ ] **Step 6:** Commit: `git commit -m "feat(tls): report per-rule protocol executions and inventory" -- src/orchestrator.py src/config.py docs/CLI.md tests/test_orchestrator.py`

**Phase 1 exit:** `./scripts/verify.sh` is green. The terminal output is unchanged apart from the new findings.

---

## Phase 2: Persistence, reports and the fallback-SCSV default

### Task 7: JSON, terminal and HTML output

**Files:** Modify `src/reports/common.py`, `json_report.py:86-165`, `terminal.py`, `html.py`. Test: `tests/test_reports.py`

**Interfaces — Produces:**
```python
def tls_inventory_document(inventory: TlsProtocolInventory | None) -> dict[str, Any] | None   # json_report.py
def tls_matrix_lines(inventory: TlsProtocolInventory) -> tuple[str, ...]                     # common.py
```
- JSON target key `"tlsInventory"`: `{"host","addressesResolved","complete","endpoints":[{"ip","port","preferredVersion","versions":[{"version","state","reason","cipher"}]}]}`. `run_document` `schemaVersion` becomes `"1.4"`.
- Matrix lines: a header `"TLS protocols (n of m addresses):"`, then one line per endpoint: `"  <ip>:<port>  SSL2.0 ✗  SSL3.0 ✗  TLS1.0 ✗  TLS1.1 ✗  TLS1.2 ✓  TLS1.3 ✓"`. Symbols: ✓ ACCEPTED, ✗ REJECTED, ? INCONCLUSIVE, – UNTESTED. Terminal prints them with `markup=False`. HTML renders the same data as an escaped `<table>` built with the module's existing escaping helper.

- [ ] **Step 1: Write failing tests:** `test_json_includes_tls_inventory_and_schema_1_4`, `test_tls_matrix_lines_symbols` (exact string for a two-endpoint inventory with one `?`), `test_html_tls_table_escapes_reason` (a reason containing `<` is rendered escaped. Construct it directly; it bypasses the closed token set on purpose).
- [ ] **Step 2:** `uv run --locked pytest tests/test_reports.py -q`. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Re-run. Expected: PASS.
- [ ] **Step 5:** Commit: `git commit -m "feat(reports): show TLS protocol matrix" -- src/reports tests/test_reports.py`

### Task 8: `compare` transitions

**Files:** Modify `src/reports/compare.py`. Test: `tests/test_compare.py`

**Interfaces — Produces:** the `compare_reports(...)` result gains `"tlsTransitions": list[{"url","ip","port","version","before","after"}]`, sorted by `(url, ip, port, version)`. Only `(url, ip, port, version)` keys present in **both** reports with differing `state` are listed. Older reports without `tlsInventory` yield `[]`.

- [ ] **Step 1: Write failing tests:** `test_tls_transition_reported` (TLS_1_0 ACCEPTED → REJECTED appears exactly once), `test_reports_without_tls_inventory_compare_cleanly` (1.3-schema documents → `tlsTransitions == []`), `test_new_address_is_not_a_transition`.
- [ ] **Step 2–4:** Run (FAIL) → implement → run (PASS): `uv run --locked pytest tests/test_compare.py -q`.
- [ ] **Step 5:** Commit: `git commit -m "feat(compare): report TLS protocol state transitions" -- src/reports/compare.py tests/test_compare.py`

### Task 9: MariaDB schema v5

**Files:** Create `db/migrations/005_tls_observation.sql`. Modify `src/storage.py:120-300`, `docs/DATABASE.md`. Test: `tests/test_storage.py`

```sql
CREATE TABLE IF NOT EXISTS scan_tls_observation (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  scan_target_id BIGINT UNSIGNED NOT NULL,
  ip VARCHAR(45) NOT NULL,
  port SMALLINT UNSIGNED NOT NULL,
  version VARCHAR(8) NOT NULL,
  state VARCHAR(16) NOT NULL,
  reason VARCHAR(64) NOT NULL,
  cipher VARCHAR(128) NULL,
  UNIQUE KEY uq_scan_tls_observation (scan_target_id, ip, port, version),
  CONSTRAINT fk_scan_tls_observation_target FOREIGN KEY (scan_target_id) REFERENCES scan_target(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
```
`_MIGRATION_V5` is byte-identical to the file (stripped). Append `(5, _MIGRATION_V5)` to `_MIGRATIONS`. `save()` inserts one row per (endpoint, version) after the target row, with bound parameters only, in the existing transaction.

- [ ] **Step 1: Write failing tests** (existing fake-connection style in `test_storage.py`): `test_migration_v5_matches_sql_file`, `test_save_writes_tls_observations` (12 parameter tuples for a 2-endpoint inventory, inside the same transaction as `scan_target`), `test_save_without_tls_inventory_writes_none`.
- [ ] **Step 2–4:** Run (FAIL) → implement → run (PASS): `uv run --locked pytest tests/test_storage.py -q`.
- [ ] **Step 5:** Document the table in `docs/DATABASE.md`. Commit: `git commit -m "feat(storage): persist TLS protocol observations (schema v5)" -- db/migrations/005_tls_observation.sql src/storage.py docs/DATABASE.md tests/test_storage.py`

### Task 10: Fallback SCSV in the default inventory (D1, review-gated)

**Files:** Modify `src/tls.py` (`_VULNERABILITY_COMMANDS`, the `completed()` gate set), `src/orchestrator.py:336-370`, `docs/SAFETY.md`, `docs/CLI.md:84`, `docs/CONFIGURATION.md:126`, `docs/ARCHITECTURE_REVIEW.md` (R8 status), `docs/IMPLEMENTATION.md:20`. Test: `tests/test_tls.py`, `tests/test_orchestrator.py`

Behaviour:
- `TLS_FALLBACK_SCSV` leaves `_VULNERABILITY_COMMANDS`. It is queued by default exactly when `len(primary.accepted) >= 2`.
- `WEB-TLS-FALLBACK-SCSV-MISSING` leaves the orchestrator's `vulnerability_rules` set. Its own execution state is: `unsupported` (not https), `skipped` with reason `"Fewer than two protocol versions accepted"`, `failed`, or `executed-positive`/`executed-negative`.

- [ ] **Step 1: Review gate, before any code.** Ask the user to approve this boundary change, quoting: *"Adds one ordinary TLS handshake per HTTPS target, at a version below the highest accepted, carrying the TLS_FALLBACK_SCSV signalling value (0x5600). No malformed records, no renegotiation, no heartbeat. Runs only when ≥ 2 versions are accepted. Moves out of `--tls-vulnerabilities` into the default certificate/protocol inventory."* If they decline, skip this task and record "D1 declined" in the spec.
- [ ] **Step 2: Write failing tests:** `test_fallback_scsv_default_only_with_two_versions` (the queued commands include `TLS_FALLBACK_SCSV` for {1.2,1.3} without the vulnerabilities opt-in, and exclude it for {1.3}); `test_fallback_rule_skipped_reason_with_single_version` (orchestrator execution `skipped` + reason). Also adjust the existing default-command-set assertion (R8 test, in `test_tls.py` or `test_architecture_remediation.py`) to the new default.
- [ ] **Step 3–5:** Run (FAIL) → implement → `./scripts/verify.sh` (PASS).
- [ ] **Step 6:** Update the five docs: the SAFETY default boundary, the CLI/CONFIGURATION opt-in text, R8 "resolved: fallback SCSV reviewed and moved 2026-12-xx", and the IMPLEMENTATION row. Commit: `git commit -m "feat(tls): check fallback SCSV by default when downgrade is possible" -- src/tls.py src/orchestrator.py docs tests`

**Phase 2 exit:** `./scripts/verify.sh` is green. Run `/security-review` on the extension diff (outbound connections changed). HIGH or above blocks.

---

## Phase 3: SecMan inventory delivery (cross-repo, optional)

Rules for this phase: work in `secman` on `task/tls-inventory` from `dev`. Run `/secure-code` before
Task 11. Run `./scripts/owasp-check.sh` after each task. Use the implementation-tier model
(Sonnet-class) per secman CLAUDE.md. Extension commits are path-scoped and never pushed.
**Release order:** backend merged and deployed before Task 14's client commit is used against
production.

### Task 11: Contract and validator

**Files (secman):** Modify `docs/contracts/integration-run-v1.json`, `src/backendng/src/main/kotlin/com/secman/dto/IntegrationDtos.kt:24-31`, `src/backendng/src/main/kotlin/com/secman/service/IntegrationRunValidator.kt`. Test: `src/backendng/src/test/kotlin/com/secman/service/IntegrationRunValidatorTest.kt`

**Interfaces — Produces:**
```kotlin
@Serdeable data class WebInventoryInput(..., val tls: WebTlsInventoryInput? = null)
@Serdeable data class WebTlsInventoryInput(val addressesResolved: Int, val endpoints: List<WebTlsEndpointInput>)
@Serdeable data class WebTlsEndpointInput(val ip: String, val port: Int, val preferredVersion: String?, val versions: List<WebTlsVersionInput>)
@Serdeable data class WebTlsVersionInput(val version: String, val state: String, val reason: String, val cipher: String? = null)
```
Validation (closed sets, fail with the existing generic validation error):
- `version` ∈ {SSL_2_0, SSL_3_0, TLS_1_0, TLS_1_1, TLS_1_2, TLS_1_3}; `state` ∈ {ACCEPTED, REJECTED, INCONCLUSIVE, UNTESTED}.
- Each endpoint has exactly those 6 versions, once each. Endpoints count is 1..16. `addressesResolved` is in `endpoints.size..64`.
- `ip` parses via `InetAddress.ofLiteral` (literal only, never DNS). `port` is 1..65535.
- `reason` matches `^[a-z-]{1,64}$`; `cipher` matches `^[A-Za-z0-9_-]{1,128}$`. `preferredVersion` is null or a listed version that is `ACCEPTED`.
- `tls` is only allowed when `exposure` is present.

- [ ] **Step 1:** Add an `inventory.tls` example (2 endpoints) to `docs/contracts/integration-run-v1.json`.
- [ ] **Step 2: Failing tests:** `validTlsInventoryAccepted`, `rejectsUnknownVersionOrState`, `rejectsMissingOrDuplicateVersion`, `rejectsHostnameInsteadOfIpLiteral`, `rejectsTlsWithoutExposure`, `rejectsOversizeReasonAndCipher`, `rejectsPreferredVersionNotAccepted`.
- [ ] **Step 3–4:** Run (FAIL) → implement → `./scripts/runbackendtests.sh --tests "*IntegrationRunValidatorTest*"` (PASS).
- [ ] **Step 5:** Commit on `task/tls-inventory`.

### Task 12: Persistence

**Files (secman):** Create `src/backendng/src/main/kotlin/com/secman/domain/WebTlsObservation.kt`, a repository, `src/backendng/src/main/resources/db/migration/V<next>__web_tls_observation.sql` (next free number; V314 as of 2026-12-03). Modify the run writer used by `IntegrationScanService` for web inventory. Test: `IntegrationRunWriterTest`, `IntegrationPersistenceTest`.

- Entity columns: `id` (`@GeneratedValue(strategy = GenerationType.IDENTITY)`), `subject_id` FK, `ip`, `port`, `version`, `state`, `reason`, `cipher`, `observed_at`; unique `(subject_id, ip, port, version)`.
- Snapshot semantics: a run carrying `inventory.tls` replaces the subject's rows in the same transaction, using an explicit subject-scoped delete followed by inserts. No JPA cascade or orphanRemoval. A run without `tls` leaves the rows untouched.

- [ ] **Step 1: Failing tests:** `tlsSnapshotReplacesPreviousRowsForSubjectOnly`, `runWithoutTlsKeepsRows`, `rollbackLeavesPreviousSnapshot`.
- [ ] **Step 2–3:** Implement → `./scripts/runbackendtests.sh --tests "*IntegrationRunWriterTest*" --tests "*IntegrationPersistenceTest*"` (PASS).
- [ ] **Step 4:** Commit.

### Task 13: Read surface (REST, MCP, UI)

**Files (secman):** Modify `IntegrationDtos.kt` (`WebExposureDto`), `IntegrationReadService.kt`, `mcp/tools/IntegrationReadTools.kt` (`list_web_exposures` output only; no new tool, so `McpToolPermissions` is unchanged), `src/frontend/src/services/integrationsService.ts`, the component that renders `listWebExposures` results (locate with `grep -rn "listWebExposures\|web-exposures" src/frontend/src`). Create `src/frontend/src/utils/tlsSummary.ts` + `tlsSummary.test.ts`.

**Interfaces — Produces:**
```kotlin
@Serdeable data class WebTlsVersionDto(val version: String, val state: String)
WebExposureDto(..., val tlsVersions: List<WebTlsVersionDto> = emptyList())
```
```ts
export function summarizeTls(versions: {version: string; state: string}[]): string  // e.g. "TLS 1.2, TLS 1.3" or "TLS 1.0 ⚠ …"; "" when empty
```
- Per-subject aggregation across endpoints: `ACCEPTED` if any endpoint accepts. Else `INCONCLUSIVE` if any is inconclusive/untested. Else `REJECTED`.
- Load in **one** query for the page's subject IDs (no N+1; `optimizer-scan` gate). Access stays asset-scoped through the existing read-service filter.

- [ ] **Step 1: Failing tests:** `IntegrationToolsTest.listWebExposuresIncludesTlsVersions`, the read-service test `tlsVersionsAggregatedAcrossEndpoints` and `tlsVersionsRespectAssetScope`, and `tlsSummary.test.ts` (accepted list formatting, legacy-version marker, empty input).
- [ ] **Step 2–3:** Implement → `./scripts/runbackendtests.sh --tests "*Integration*"` and `cd src/frontend && npm test && npm run build` (PASS).
- [ ] **Step 4:** `./scripts/owasp-check.sh` → state the one-line result. Commit.

### Task 14: Client delivery and contract fixtures

**Files:** `extensions/secman_web_check/src/secman.py:195-230`, `tests/test_secman_integration_results.py`, `tests/fixtures/integration-run-v1.json`. Copy the fixture into `extensions/{secman_ai_github,secman_visual_check,secman_source}/tests/fixtures/integration-run-v1.json`.

**Interfaces — Produces:** `_tls_body(inventory: TlsProtocolInventory) -> dict[str, Any]` (camelCase keys per Task 11). The `body["inventory"]` block is emitted when `exposure is not None or components or tls_inventory is not None`, with `"tls"` included when present.

- [ ] **Step 1: Failing tests:** `test_run_body_includes_tls_inventory` (exact dict for a 2-endpoint inventory), `test_run_body_omits_tls_when_absent`, `test_run_key_changes_when_tls_changes`.
- [ ] **Step 2–3:** Implement → `uv run --locked pytest tests/test_secman_integration_results.py -q` (PASS).
- [ ] **Step 4:** From the secman root: `./scripts/check-integration-contract.sh --run`. Expected: exit 0 (the `cmp` of all four fixtures plus the client and backend suites).
- [ ] **Step 5:** Commit in each extension repo, path-scoped, e.g. `git -C extensions/secman_web_check commit -m "feat(secman): deliver TLS protocol inventory" -- src/secman.py tests/test_secman_integration_results.py tests/fixtures/integration-run-v1.json`, and fixture-only commits in the other three. Never push.

### Task 15: SecMan docs and finalization

**Files (secman):** `docs/INTEGRATION_RESULTS.md` (inventory `tls` section, limits, snapshot semantics), `docs/MCP.md` (`list_web_exposures` field), `docs/CHANGELOG.md` and the `CLAUDE.md` "Recent Changes" entry (verbatim pair). Extension: `docs/SECMAN.md`.

- [ ] **Step 1:** Write the docs.
- [ ] **Step 2:** Run `/security-review` on the branch diff (auth-scoped read surface changed).
- [ ] **Step 3:** Hand off to `/finalizer`, which owns the full build, clean startup, `/e2ejs` and `/e2evulnexception`. Report "ready for integration" with the checks run and deferred gates. Do not merge.
