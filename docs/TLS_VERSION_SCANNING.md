# Specification: holistic TLS protocol-version scanning

Status: **proposed** · Date: 2026-12-03 · Scope: `src/tls.py`, `src/tls_transport.py`,
`src/orchestrator.py`, `src/models.py`, reports, storage, SecMan delivery.

## 1. Problem

Today protocol support is a by-product of SSLyze cipher-suite enumeration
(`tls.py`, `_INVENTORY_COMMANDS`). That has five gaps:

| # | Gap | Consequence |
| --- | --- | --- |
| G1 | Versions are inferred from per-suite enumeration of **all six** versions | ~540 handshakes per HTTPS host (`config.py:27`), mostly against versions the server rejects |
| G2 | Only `addresses[0]` is scanned | A legacy backend behind DNS round-robin or dual-stack (A vs AAAA) goes unseen |
| G3 | A version is "supported" or silently absent; an incomplete command only appends a generic error | "Rejected" and "could not test" look the same per version; one failed version marks the whole TLS run failed |
| G4 | Only bad versions produce output; there is no positive inventory | Reports cannot show which versions an endpoint accepts. Missing TLS 1.2/1.3 is never reported |
| G5 | One `tls:inventory` execution covers every protocol rule | SecMan cannot tell which protocol rule was actually evaluated, so resolution by absence is unsafe |

## 2. Goals and non-goals

**Goals**

1. Determine for every in-scope endpoint (host, port, resolved IP) a **tri-state** result
   for each of SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1, TLS 1.2 and TLS 1.3.
2. Do it with a **bounded, small, predictable** number of handshakes, using the existing
   pinned and admitted transport.
3. Separate **observation** (what the server accepts) from **policy** (what is a finding).
4. Emit a positive protocol inventory to every output channel, and give each protocol
   rule its own execution state.
5. Never claim "not supported" or resolve a finding without conclusive evidence.

**Non-goals** (each excluded deliberately, not forgotten)

- STARTTLS, non-HTTPS ports, QUIC/HTTP-3. The scanner tests configured HTTPS targets only.
- Probes without SNI or with a wrong SNI. They need a separate authorization discussion
  because they reach default vhosts the operator may not have listed.
- Version-intolerance probing (unknown future versions, oversized ClientHello).
- Changing certificate checks or the `--tls-vulnerabilities` probe set. That boundary
  (ARCHITECTURE_REVIEW R8) stays as it is, apart from open decision D1.
- A cipher-policy overhaul. Cipher enumeration stays, but only for accepted versions (§4.2).

## 3. Chosen approach

These approaches were considered:

| Option | Verdict |
| --- | --- |
| A. Keep SSLyze per-suite enumeration as the version oracle (status quo) | Rejected: G1–G5 remain |
| B. Python `ssl` module, one handshake per version | Rejected: the linked OpenSSL 3 cannot send SSL 2.0/3.0 and often refuses TLS 1.0/1.1 at its default security level. Such cases would look like server rejections and give false negatives |
| C. External tool (`testssl.sh`, `nmap ssl-enum-ciphers`) | Rejected: a new runtime dependency, a separate egress path that bypasses `tls_transport` pinning and admission, and output to parse |
| **D. Two-stage: nassl version discovery, then SSLyze enumeration of accepted versions only** | **Chosen** |

Option D uses `nassl` 5.4.0, which SSLyze 6.3.1 already pulls in, so it adds no new
dependency. Its `SslClient` and `LegacySslClient` speak every version from SSL 2.0 to
TLS 1.3 (`OpenSslVersionEnum.SSLV2 … TLSV1_3`), independent of the system OpenSSL. All
sockets come from the same connect function that `tls_transport.py` already enforces.

## 4. Design

### 4.1 Stage A: version discovery (always on for HTTPS targets)

For each **endpoint** = (configured host, port, approved IP) and each version V in
`SSLV2, SSLV3, TLSV1, TLSV1_1, TLSV1_2, TLSV1_3`:

1. Open one socket through the shared pinned connector (§4.4).
2. Build a nassl client pinned to exactly V, with SNI set to the configured host, no
   certificate verification (trust is evaluated separately by `certificate_info`), and
   the broadest cipher list that client can offer for V. Use the legacy client for
   SSL 2.0/3.0 and for any version the modern client cannot offer.
3. Attempt **one** handshake and close the connection. Send no application data.
4. Classify the result:

| State | Condition | Evidence recorded |
| --- | --- | --- |
| `ACCEPTED` | Handshake completed at version V | Negotiated cipher name |
| `REJECTED` | Server answered with a TLS alert (`protocol_version`, `handshake_failure`, `insufficient_security`, …), a ServerHello for another version, or closed the connection cleanly right after the ClientHello | Alert name or `closed-after-hello` |
| `INCONCLUSIVE` | Connect, admission or DNS denial, timeout, reset before any server bytes, local library error | Reason category only |
| `UNTESTED` | The local nassl build cannot offer V | `client-unsupported` |

A server can reject a pinned-version hello because none of the offered suites match
rather than because it refuses V. To keep that from becoming a false `REJECTED`, the
hello offers every suite the client has for V. For TLS 1.2 with `handshake_failure`, do
**one** retry with a second, ECDHE/AEAD-only suite list before recording `REJECTED`.

**Budget:** at most 7 handshakes per endpoint (6 versions plus 1 retry), compared with
~540 today.

Also record the **preferred version**: the result of one extra handshake with
`SSLV23`/auto negotiation, which is what an ordinary client gets. That makes 8
handshakes per endpoint in total.

### 4.2 Stage B: per-version cipher enumeration (existing behaviour, narrowed)

Queue `TLS_x_CIPHER_SUITES` SSLyze commands **only for versions that Stage A marked
`ACCEPTED`**. `CERTIFICATE_INFO` and `TLS_COMPRESSION` are unchanged. Stage B runs
against one endpoint (the first approved address, as today) and keeps the
`--tls-vulnerabilities` split.

Stage B no longer decides whether a version is supported. If Stage B accepts suites for
a version that Stage A marked `REJECTED`, record `WEB-TLS-PROTOCOL-STATE-CONFLICT`
evidence, set the version to `INCONCLUSIVE` and treat the run as incomplete. Never pick
one stage's answer silently.

### 4.3 Endpoint coverage

- Resolve once through `resolve_allowed`. Take the approved A **and** AAAA answers in
  deterministic sorted order, capped by a new setting `tls_max_addresses`
  (default `4`, minimum `1`). `1` reproduces today's single-address coverage.
- Run Stage A for each selected address. If answers were dropped by the cap, record that
  in the evidence (`addresses_scanned=2 of 6`) and mark coverage `PARTIAL`, not complete.
- The orchestrator's existing rule still applies: a redirect to another host is
  TLS-checked on the configured host only.

### 4.4 Transport and safety

- Move the body of `connect()` in `tls_transport.py` into a public
  `open_pinned_socket(target, config, traffic, ip, deadline)` and use it from both the
  SSLyze hook and Stage A. Every handshake keeps per-connect DNS revalidation, the
  policy check on the pinned IP, port/host matching and a `TrafficController` admission
  lease (`kind="tls"`). There must be no second dial path.
- Stage A shares the per-target deadline and `tls_connections_per_second`. Lower the
  rate documentation in `CLI.md`/`config.py` once the new handshake counts are measured.
- Persist only states, alert names, negotiated cipher names and counts. Never store raw
  handshake bytes or certificates beyond what `certificate_info` already records
  (repository rule: no raw response bodies).
- Stage A belongs to the default certificate/protocol inventory boundary (SAFETY.md):
  ordinary, complete handshakes only, with no malformed records and no heartbeat,
  renegotiation or oracle traffic.

### 4.5 Data model

Add to `models.py` (frozen, slotted, like the rest):

```python
class TlsVersion(StrEnum):      # SSL_2_0, SSL_3_0, TLS_1_0, TLS_1_1, TLS_1_2, TLS_1_3
class ProtocolState(StrEnum):   # ACCEPTED, REJECTED, INCONCLUSIVE, UNTESTED

@dataclass(frozen=True, slots=True)
class TlsVersionObservation:
    version: TlsVersion
    state: ProtocolState
    reason: str            # alert name / reason category, bounded length
    cipher: str | None     # negotiated suite when ACCEPTED

@dataclass(frozen=True, slots=True)
class TlsEndpointInventory:
    ip: str
    port: int
    preferred_version: TlsVersion | None
    versions: tuple[TlsVersionObservation, ...]   # always all six, fixed order

@dataclass(frozen=True, slots=True)
class TlsProtocolInventory:
    host: str
    endpoints: tuple[TlsEndpointInventory, ...]
    addresses_resolved: int
    complete: bool          # every version on every scanned endpoint is ACCEPTED/REJECTED
                            # and no address was dropped by the cap
```

`TargetResult` gains `tls_inventory: TlsProtocolInventory | None = None`.
`TlsEvidence` stays for errors and adds no new semantics.

### 4.6 Policy evaluation (observation → findings)

A pure function `evaluate_protocol_policy(inventory) -> findings` lives in `tls.py` and
has no I/O. Aggregation over endpoints: **a version counts as accepted for the target if
any endpoint accepts it**, because that is the attacker-reachable surface. The evidence
lists the IPs involved.

Existing rules keep their IDs and severities. SecMan deduplication and history depend on
them.

| Rule | Severity | Fires when |
| --- | --- | --- |
| `WEB-TLS-PROTOCOL-SSL-2` | CRITICAL | SSL 2.0 `ACCEPTED` on any endpoint |
| `WEB-TLS-PROTOCOL-SSL-3` | HIGH | SSL 3.0 `ACCEPTED` on any endpoint |
| `WEB-TLS-PROTOCOL-1-0` | HIGH | TLS 1.0 `ACCEPTED` on any endpoint |
| `WEB-TLS-PROTOCOL-1-1` | MEDIUM | TLS 1.1 `ACCEPTED` on any endpoint |
| **new** `WEB-TLS-PROTOCOL-MODERN-MISSING` | HIGH | On some endpoint TLS 1.2 **and** 1.3 are both `REJECTED` while a handshake succeeds |
| **new** `WEB-TLS-PROTOCOL-1-3-MISSING` | LOW | TLS 1.3 `REJECTED` on any endpoint (hardening signal; NIST SP 800-52r2 requires 1.3 support since 2024) |
| **new** `WEB-TLS-PROTOCOL-INCONSISTENT` | LOW | Scanned endpoints of one host differ in their accepted-version sets |

The baseline matches NIST SP 800-52r2, BSI TR-02102-2 and Mozilla "intermediate": accept
TLS 1.2 and 1.3, reject everything older. Add the new rules to `checks/registry.py` and
`docs/CHECKS.md` in the same change.

**Conclusiveness rule:** for each protocol rule, the evaluator also returns its
execution state:

- `executed-positive`: the firing condition is met.
- `executed-negative`: every input the rule needs is `REJECTED`/`ACCEPTED` on every
  scanned endpoint and coverage is complete.
- `failed`: any needed input is `INCONCLUSIVE`, or coverage is `PARTIAL`.
- `unsupported`: the target is not HTTPS, or the needed input is `UNTESTED`.

This replaces the single `tls:inventory` execution **for protocol rules**, following the
per-rule pattern that `orchestrator.py` already uses for vulnerability rules. Certificate
rules keep `tls:inventory`. Because a `failed` rule is not `executed-negative`,
downstream resolution by absence cannot close a SECMAN finding on inconclusive evidence.

### 4.7 Outputs

| Channel | Change |
| --- | --- |
| Terminal | Compact matrix per target: rows = versions, columns = endpoints, cells ✓ / ✗ / ? / – |
| JSON | `tls_inventory` object (§4.5 shape, snake_case), schema version bump |
| HTML | Same matrix in the target section |
| SARIF | Unchanged except for the new rules; the inventory is not a result |
| CSV | Unchanged (findings only) |
| `compare` | Report version-state transitions between runs (e.g. `TLS_1_0: ACCEPTED → REJECTED`) |
| MariaDB | Migration `005_tls_protocol_inventory.sql`: table `tls_protocol_observation(target_result_id, ip, port, version, state, reason, cipher)` with a unique key on `(target_result_id, ip, port, version)`. Written in the existing transactional save |
| SecMan | Phase 1: findings and per-rule execution states only, **no contract change**. Phase 2 (optional, §6): a structured inventory field |

## 5. Configuration and CLI

| Setting | Env | CLI | Default |
| --- | --- | --- | --- |
| `tls_max_addresses` | `SECMAN_WEB_CHECK_TLS_MAX_ADDRESSES` | `--tls-max-addresses N` (Traffic limits panel) | `4` |

No other knob is added. Stage A always runs for HTTPS targets. Stage B keeps its current
behaviour and needs no flag.

## 6. Delivery phases

1. **Phase 1: engine and policy (this repo only).** §4.1–4.6, terminal and JSON output,
   tests (§7). Existing rule IDs keep their behaviour; the three new rules are added.
2. **Phase 2: persistence and reports.** Migration 005, HTML, `compare`, docs
   (`CHECKS.md`, `SAFETY.md`, `CLI.md`, `CONFIGURATION.md`, `ARCHITECTURE.md` module table).
3. **Phase 3 (optional, cross-repo): SecMan inventory.** Send `TlsProtocolInventory` in the
   v1 run body. This **is a backend contract change**. It must land together with the
   secman backend change and pass `/integration-contract-test` /
   `scripts/check-integration-contract.sh --run` (secman Hard Principle 5b). Do not
   start it from this repository alone.

## 7. Verification

**Unit (no network)**

- Stage A classifier: table-driven over fake nassl outcomes (each alert type, clean
  close, reset, timeout, admission denial, client-unsupported, wrong-version ServerHello)
  → expected `ProtocolState`. Includes the TLS 1.2 retry path.
- Policy evaluator: table-driven over inventories → findings plus per-rule execution
  states. Must include: all `INCONCLUSIVE` → no findings, all rules `failed`; capped
  addresses → `failed`, never `executed-negative`; endpoints disagree → `INCONSISTENT`
  plus the union of protocol findings; TLS 1.3-only server → no findings.
- Stage B narrowing: queued SSLyze commands equal the `ACCEPTED` versions; conflict
  handling (§4.2) produces `INCONCLUSIVE`.
- Regression: existing `test_tls.py` and `test_tls_policy.py` stay green. Rule IDs and
  severities of the four existing protocol rules are unchanged.

**Transport (`test_tls_policy.py` extension)**

- Every Stage A handshake goes through `open_pinned_socket`. A fake connector counts the
  dials: ≤ 8 per endpoint, ≤ 8 × `tls_max_addresses` per target.
- A DNS answer that drifts to a denied address between handshakes refuses the dial and
  yields `INCONCLUSIVE`, never `REJECTED`.
- The deadline and admission limits apply to Stage A.

**Fixture (local, owned; extends the self-signed fixture in `EVALUATION.md`)**

Local `openssl s_server` instances, each restricted to one profile: `-tls1_3` only;
`-tls1_2` only; `-tls1 -cipher DEFAULT@SECLEVEL=0`; plus 1.2 and 1.3 together. Assert the
exact matrix for each. Mark SSL 2.0/3.0 fixtures as skipped when the local OpenSSL cannot
serve them; they are covered at unit level only.

**Gates:** the repository's lint, type and test commands, and `uv run pytest`.

## 8. Acceptance criteria

- [ ] A modern server (TLS 1.2 + 1.3) is fully classified with ≤ 8 handshakes per
      endpoint for Stage A, and Stage B enumerates only TLS 1.2 and 1.3.
- [ ] Every version on every scanned endpoint has an explicit state. Nothing is absent.
- [ ] An inconclusive version never produces `executed-negative`, so it cannot resolve
      an open finding.
- [ ] Multiple approved addresses are scanned up to `tls_max_addresses`. Capping is
      visible and marks coverage partial.
- [ ] All TLS sockets use the single pinned, admitted connector.
- [ ] No new third-party dependency. No raw handshake bytes are persisted.
- [ ] The terminal and JSON outputs show the protocol matrix. The new rules are
      documented in `CHECKS.md`.

## 9. Open decisions

| ID | Question | Recommendation |
| --- | --- | --- |
| D1 | `TLS_FALLBACK_SCSV` is a single ordinary handshake and is version-related. Should it move from `--tls-vulnerabilities` into the default inventory when ≥ 2 versions are accepted? | Yes, but only after an explicit R8 policy review. Unchanged in Phase 1 |
| D2 | Severity of `WEB-TLS-PROTOCOL-1-3-MISSING`: LOW or INFO? | LOW for internet-facing targets. Revisit if it creates noise on internal estates |
| D3 | Default for `tls_max_addresses` | 4. It covers typical dual-stack and round-robin setups and bounds Stage A to 32 handshakes |
| D4 | Detecting the RFC 8446 downgrade sentinel in ServerHello.random | Deferred: nassl does not expose the server random. Needs parsing of the raw ServerHello, which is out of scope |
