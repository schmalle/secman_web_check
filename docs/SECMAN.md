# SecMan REST integration

## Direct import (no scanner registration)

`--push-to-secman --secman-direct` (or `SECMAN_DIRECT=1`) uploads each target's snapshot
to `POST /api/integrations/v1/direct-runs`. No scanner is registered, no scanner ID is
configured and no subject discovery call is made; SecMan resolves the asset from the
target host itself. The scanner-based flow in the rest of this document remains available
and is the right choice when an administrator wants to bind specific assets and service
users to a scanner, or to use `--targets-from-secman`.

```bash
export SECMAN_URL=https://secman.example.org
export SECMAN_USERNAME=scanner-user SECMAN_PASSWORD=...   # read it with `read -rs`
secman-web-check scan example.com --push-to-secman --secman-direct
# PQC readiness for every host found in Certificate Transparency logs:
secman-web-check scan --targets-from-crtsh example.com --pqc-only \
  --push-to-secman --secman-direct
```

### Roles and asset resolution

| Caller role | Host known and visible | Host unknown or invisible |
| --- | --- | --- |
| `ADMIN` | run is recorded | asset is auto-created (`uri` = target URL, `cloudAccountId` = account number, caller recorded as creator) |
| `VULN` | run is recorded | `404 Integration resource not found`; no existence leak, no asset created |

Any other role receives `403`. The host name (lower-cased `targetUrl` host) is matched
against asset names case-insensitively. With `--targets-csv`, the row's account number is
sent as `awsAccountNumber` and narrows the match by `cloudAccountId`, so a same-name asset
in another account is never selected. Visibility is SecMan's normal stored-record asset
access. More than one accessible match fails with `409` rather than guessing.

### Per-mode system scanners

SecMan lazily creates one internal system scanner per mode on first use
(`secman-web-check direct (<mode>)`, stale after 192 h; 24 h on older servers). An administrator can disable one in
the scanner settings; a disabled scanner answers `403`.

| `mode` | System scanner | Source | Sent when |
| --- | --- | --- | --- |
| `security` | `web-check-direct:security` | `WEB_SECURITY` | baseline scan (default) |
| `security-extended` | `web-check-direct:security-extended` | `WEB_SECURITY` | `--active`, `--crawl`, `--tls-vulnerabilities`, JS/browser/AI/review options |
| `visual` | `web-check-direct:visual` | `VISUAL` | `--scan-mode visual`; with `both` a separate run per mode |
| `pqc` | `web-check-direct:pqc` | `WEB_SECURITY` | `--pqc-only` |

The scanners are separate because each owns an independent finding lifecycle: a complete
snapshot resolves findings of *its own* scanner that are absent from it. A PQC-only scan
covers just `WEB-TLS-PQC-KEX-MISSING` and `WEB-TLS-PQC-KEX-NOT-PREFERRED`; sending it to the
`security` scanner would resolve every other open finding. Hence `--pqc-only` is accepted
only with `--secman-direct`, and `--pqc-only` with scanner-based upload is still rejected.
Lifecycle consequence: a successful live PQC probe resolves earlier PQC findings that no
longer apply; failed and inconclusive probes resolve nothing. Baseline `security` runs resolve only under the same approved-profile
conditions as scanner-based uploads (`SECMAN_BASELINE_PROFILE_SHA256`, HTTP 200, no
redirect, no query); `security-extended` and `visual` never resolve by absence.
`delivery upload --direct` (saved reports) never resolves (`completeCoverage=false`).

### PQC readiness view

The `pqc` block of a run (and of ordinary scanner-based `WEB_SECURITY` runs) is stored as
the latest observation per asset endpoint (host and port) and shown in SecMan under
Vulnerability Management, Inventory, "PQC readiness". Statuses: `PQ_PREFERRED` (server
selects a hybrid ML-KEM group even when classical groups are offered), `PQ_SUPPORTED`
(accepts hybrid ML-KEM when it is the only offer, prefers classical), `CLASSICAL_ONLY`
(TLS 1.3 without hybrid ML-KEM; harvest-now-decrypt-later exposure), `NO_TLS13`
(no standard PQ key exchange possible) and `INCONCLUSIVE` (never proof either way).
FAILED and SKIPPED runs do not update it, and an older run never overwrites a newer one.

### Request and response

Body shape: [tests/fixtures/integration-direct-run-v1.json](../tests/fixtures/integration-direct-run-v1.json)
(an exact copy of SecMan's `docs/contracts/integration-direct-run-v1.json`; a test pins
its key set). Top-level keys: `mode`, `targetUrl` (no query or fragment), `awsAccountNumber`
(`null` or 9-12 digits), `owner` (optional; present only when the CSV row names one), `runKey` (`secman-web-check-direct-v1:` + SHA-256 of the canonical
body, so identical content replays idempotently), `status`, `completeCoverage`,
`startedAt`, `completedAt`, `metadataJson`, `findings` (at most 500, same objects as
`/runs`), `inventory` (security modes only, else `null`) and `pqc` (`null` for `visual`
or when no probe ran; `endpoint` is `https://host:port/`).

```json
{ "runId": 1, "scannerId": 7, "subjectId": 12, "assetId": 34, "assetCreated": true,
  "status": "SUCCESS", "accepted": 1, "resolved": 0, "replayed": false }
```

| HTTP | Meaning | Client handling |
| --- | --- | --- |
| 400 | invalid body (mode, URL, account number, pqc fields) | permanent; record blocked |
| 403 | role is not ADMIN/VULN, or the mode's system scanner is disabled | permanent |
| 404 | non-admin caller cannot see the host (or no such asset) | permanent |
| 409 | ambiguous asset match, stale snapshot, retired AWS address, or `runKey` reused with different content | permanent |
| 408, 429, 5xx, network error | transient | retried with backoff (`Retry-After` honoured) |

### Durable delivery

Direct uploads use the same private outbox as scanner-based ones: `--defer-secman` queues
without contacting SecMan, `delivery retry` sends pending direct records to `direct-runs`
(blocking is isolated per mode and target; the acknowledgement must carry an integer
`runId`), and an existing queue of scanner-based records keeps working unchanged (no
schema change). Saved reports:

```bash
secman-web-check delivery upload --report scan-output/RUN.json --direct --mode pqc
secman-web-check delivery upload --report scan-output/RUN.json --direct --mode security --defer
```

`--mode` is `security`, `security-extended`, `visual` or (with `--direct`) `pqc`; `--direct`
and `--scanner-id` are mutually exclusive. With `--mode pqc` only the two PQC findings of
the report are forwarded.

## Recurring checks of every SecMan web asset

`scripts/scan-recurring.sh` checks all web assets SecMan knows and reports the results
back, so SecMan can show whether each one was checked on time. It needs a SecMan server
with integration contract version 2 and a user with the `ADMIN` or `VULN` role.

```bash
./scripts/scan-recurring.sh --env-file ~/.config/secman/pass.env            # Proton Pass
./scripts/scan-recurring.sh --secret-id prod/secman/web-check               # AWS Secrets Manager
./scripts/scan-recurring.sh --env-file FILE --exclude-hosts-file exclude.txt
./scripts/scan-recurring.sh --env-file FILE --dry-run                       # print the command only
./scripts/scan-recurring.sh --env-file FILE --aws-ips-only                  # imported AWS public IPs
```

The Proton Pass file holds `SECMAN_URL`, `SECMAN_USERNAME` and `SECMAN_PASSWORD` as
`pass://` references; the AWS secret is one JSON object with the same keys. Credentials are
never arguments and do not belong in this repository.

The script runs `scan --targets-from-secman-assets --push-to-secman --secman-direct`, by
default with `--pqc-only`. `--security` runs the passive baseline scan instead. Neither adds
active checks.

- Targets come from `GET /api/integrations/v1/scan-targets` and are reported by asset ID,
  so no asset is ever created. The URL host must match the asset.
- `--exclude-hosts-file` takes one host or `*.suffix` per line. `*.example.com` covers
  subdomains, not `example.com` itself. A line that cannot be read stops the run. A listed
  host is never contacted: it is not scanned, and a redirect to it (also from
  `security.txt`) is not followed. With `--security` the report and the upload list such a
  redirect as a skipped check, not a failure, and that target resolves no earlier finding.
- A host name SecMan cannot read (an underscore, non-ASCII characters) is not scanned. The
  run names it and counts it like any other unusable URL.
- Private and reserved addresses stay refused unless `--allow-private-targets` is given.
  A refused target is uploaded as `SKIPPED` with a diagnostic and is not contacted.
- The TLS probe checks an `http://` asset without a port, or with port 80, at
  `https://<host>:443`. An `http://` asset on another port has no TLS endpoint to judge and is
  uploaded as `SKIPPED`. `--security` scans the URL as it is.
- Scans and uploads run in groups of 50. Each group writes its own report files
  (`--output-dir`, default `~/.local/state/secman-web-check/recurring`). Old report files
  are not deleted.
- A screenshot over 700 KiB is sent as a JPEG of lower quality. If none fits, only the
  screenshot is left out, with a note; the findings are still uploaded.
- A failed SecMan login is not repeated for the other records, because repeated failures
  lock the account. The run ends after the current group with exit 2.
- A newer result replaces an older queued one for the same asset if that older one was
  rejected or never sent. A request that was sent but not acknowledged is always sent again
  first.
- Only one run at a time; a second one exits with 2.

| Exit | Meaning |
| --- | --- |
| `0` | Everything delivered; no target partial or failed |
| `2` | Operational failure: delivery pending or blocked, SecMan unreachable, or already running |
| `3` | Everything delivered, but some targets were failed or only partly checked |

Skipped targets (refused address, no TLS endpoint, or a URL from SecMan that cannot be used)
do not change the exit code. The run prints how many there were. A target with an unusable URL
is not uploaded.

Schedule examples for cron, systemd and launchd are in `examples/schedule/`.

### AWS public IPs

SecMan can hold a register of AWS public IPs (see `AWS_PUBLIC_IPS.md` in SecMan). Each address
is a target such as `https://5.6.7.8/`.

| Run | Imported addresses |
|---|---|
| default (`--pqc-only`) | included |
| `--security` and other modes | left out, unless `--include-aws-ips` or `--aws-ips-only` |

```bash
./scripts/scan-recurring.sh --env-file FILE --aws-ips-only          # only the addresses
./scripts/scan-recurring.sh --env-file FILE --security --include-aws-ips
./scripts/scan-recurring.sh --env-file FILE --include-nat           # NAT gateways too
```

- Addresses marked as NAT gateway are left out by default; they accept no incoming connections.
  Retired addresses are never returned.
- An older SecMan ignores these filters. `--aws-ips-only` then stops with exit 2 before any
  target is contacted; `--include-aws-ips` and `--include-nat` have no effect there.
- Only port 443 is checked. A bare address sends no host name, so a load balancer or virtual
  host can answer differently than it does for its name, and the security check often reports a
  certificate name mismatch.
- `--exclude-hosts-file` takes IPv4 addresses. It cannot express an IPv6 address yet.

## What is uploaded (contract version 2)

The client reads `GET /api/integrations/v1/capabilities` before sending. With contract
version 2 each finding also carries `ruleId`, `validation` and `detectedBy`, and each run
carries `diagnostics`: error messages reduced to host names, the analysis stages, counters,
and redirect host names. No query strings, response bodies or header values are sent. With
an older server these fields are left out and `--targets-from-secman-assets` is refused.

`--upload-screenshots` (visual or both mode) also uploads the screenshots. They are the raw,
unredacted captures, so use it only where SecMan may store them. A PNG over 1 MiB is sent as
a JPEG copy; if that is still too large, it is left out with a diagnostic.

A snapshot over 500 findings or components, or over the 5 MiB budget, is cut: screenshots
first, then the lowest severities. It is sent as `PARTIAL`, never complete, with the number
of cut records. The local report keeps everything.

## Scanner-based integration

SecMan upload is disabled unless `--push-to-secman` is supplied. This is the direct
result-import path; no separate export/import step is required.

1. Register a `WEB_SECURITY` scanner for baseline security results, a second
   `WEB_SECURITY` scanner for extended checks, and a `VISUAL` scanner for visual results
   when those modes are needed.
2. Assign their service users and bind only authorized asset subjects.
3. Set `SECMAN_URL` to the HTTPS origin plus `SECMAN_SECURITY_SCANNER_ID`,
   `SECMAN_EXTENDED_SCANNER_ID`, and/or `SECMAN_VISUAL_SCANNER_ID` for selected modes.
4. Set `SECMAN_USERNAME` and `SECMAN_PASSWORD`.
5. Run a local JSON report first, then repeat with `--push-to-secman`.

The client discovers subjects through
`GET /api/integrations/v1/scanners/{id}/subjects` and submits atomic target snapshots to
`POST /api/integrations/v1/runs`. Matching prefers the normalized URI and falls back to
the canonical hostname. For `--targets-csv`, the AWS account number first
narrows the authorized subject list by `cloudAccountId`, preventing a same-hostname
asset in another account from being selected. Missing or ambiguous matches fail safely.
No inventory is created and no legacy endpoint is attempted.

Use `--targets-from-secman` to scan the URI-bearing subjects returned by that discovery
call. The scanner retains the exact subject/asset binding through the run; subjects
without a URI are skipped rather than guessed, and no asset is created or auto-bound.

`WEB_SECURITY` snapshots include an additive inventory block containing the current
exposure observation and detected JavaScript libraries, CSS libraries, and web servers.
The local report retains received body length and the legacy `AUTHENTICATED` label
for the AWS API Gateway `Missing Authentication Token` response. REST v1 sends
`REACHABLE` with an authentication-required metadata flag; it does not assert
authenticated access.
Inventory coverage is independent of finding coverage. A successful complete inventory
snapshot may resolve an absent component; partial, failed, or truncated collection never
does. Visual snapshots do not submit component inventory.
Visual uploads always set finding `completeCoverage=false`: model observations and
screenshot-only runs cannot prove that an older visual finding is absent.

Baseline resolution requires a complete successful passive target, an eligible non-query
HTTP-200 context without redirects, plus an exact operator-approved `SECMAN_BASELINE_PROFILE_SHA256` matching the
report's canonical profile hash. Without that approval, finding and inventory snapshots
are non-terminal. This protects lifecycle boundaries when remote REST v1 does not enforce
manifest equivalence. Review catalogue, scope and limits before approving a changed hash.
Partial and failed results set `completeCoverage=false`, so they never resolve older
findings. Stable external IDs and deterministic run keys make a retry idempotent.

Active probes, TLS vulnerability probes, crawling, browser discovery, JavaScript inventory,
system review, directory discovery, external scanners, and AI agent runs use
`SECMAN_EXTENDED_SCANNER_ID` with a separate `WEB_SECURITY` registration. Their upload
sets finding and inventory `completeCoverage=false` until SecMan has a profile-aware
coverage contract. This prevents selective checks from resolving older findings. Bind
the same authorized assets to the extended registration before using
`--targets-from-secman` for an extended run. Local reports retain actual scan status.

TLS verification is mandatory. Authentication failures and response errors are
sanitized; tokens, passwords, cookies, and raw web response bodies are not uploaded.
Inventory source URLs have no query or fragment, and fixed signature evidence replaces
raw header values. SecMan exposes inventory over its REST v1 and MCP read APIs; there is
no SOAP adapter.

Security and visual results intentionally use separate scanner registrations. A
combined run submits two atomic snapshots; the merged local report is not uploaded as
a third snapshot. This prevents a security-only run from resolving visual findings, or
the reverse. `SECMAN_SCANNER_ID` remains a compatibility fallback only for a
single-mode baseline or visual run.

## Saving results to SecMan from the wrapper scripts

`scripts/scan-single.sh` and `scripts/scan-list.sh` accept the same SecMan options, so one
command scans and saves. Nothing is uploaded unless you ask. Choose **one** credential
source. `./scripts/scan-list.sh --help` prints the same options with examples.

| Source | Options | Notes |
| --- | --- | --- |
| Environment / command-line parameters | `--push-to-secman`, `--secman-url`, `--secman-security-scanner-id`, `--secman-extended-scanner-id`, `--secman-visual-scanner-id`, `--secman-scanner-id`, `--secman-username`, `--secman-password-file` | Flags override same-named `SECMAN_*` variables |
| Proton Pass CLI | `--env-file FILE` | `pass://` references resolved by `pass-cli run`; implies upload; `SECMAN_PASS_CLI` selects the executable |
| AWS Secrets Manager | `--secret-id ID [--region REGION]` | One JSON secret with allowlisted `SECMAN_*` keys; implies upload |
| Any | `--defer-secman` | Queue locally, upload later with `secman-web-check delivery retry`; implies upload |

There is deliberately no `--secman-password` flag: command-line arguments are visible to
every local user in `ps` and end up in shell history. Put the password in a `0600` file
and pass `--secman-password-file` (first line is used), or export the environment variable.
`--secman-*` parameters cannot be combined with `--env-file` or `--secret-id`; the
wrapper stops with exit 2 rather than guess which value wins. Everything after `--` goes
to `secman-web-check scan` unchanged.

```bash
# 1. Command-line parameters (password from a 0600 file)
./scripts/scan-list.sh --push-to-secman \
  --secman-url https://secman.example.org \
  --secman-security-scanner-id 41 \
  --secman-username scanner-user --secman-password-file ~/.config/secman/password \
  targets.txt -- --fail-on none

# 1b. SECMAN_* already exported
./scripts/scan-single.sh --push-to-secman example.com -- --format json

# 2. Proton Pass CLI
cp examples/secman-proton-pass.env .env && pass-cli login
./scripts/scan-list.sh --env-file .env targets.txt -- --scan-mode both

# 3. AWS Secrets Manager
./scripts/scan-single.sh --secret-id prod/secman/web-check --region eu-central-1 example.com

# Scan now, upload later (only SECMAN_URL is needed now)
./scripts/scan-list.sh --defer-secman --secman-url https://secman.example.org targets.txt
secman-web-check delivery retry
```

### Start scripts for `scan-list.sh`

Two launchers fix the credential source so a list scan needs only the target file. Both
upload to SecMan, forward every other `scan-list.sh` option, and have `--help` with examples.

```bash
# Proton Pass: env file = --env-file, else $SECMAN_WEB_CHECK_PASS_ENV_FILE, else ./.env
./scripts/scan-list-proton-pass.sh targets.txt -- --fail-on none

# AWS Secrets Manager: secret = --secret-id, else $SECMAN_WEB_CHECK_AWS_SECRET_ID
# region = --region, else $SECMAN_WEB_CHECK_AWS_REGION, else the AWS CLI default
./scripts/scan-list-aws-secrets.sh --secret-id prod/secman/web-check \
  --region eu-central-1 --summary targets.txt -- --scan-mode both
```

The older `scan-with-proton-pass.sh` and `scan-with-aws-secrets.py` remain and are what
`--env-file` and `--secret-id` call into.

## Proton Pass credentials

The wrapper follows SecMan's `scripts/import.sh` pattern: `pass-cli` resolves references
into a child process environment, then the scanner runs with `--push-to-secman`.

```bash
cp examples/secman-proton-pass.env .env
${EDITOR:-vi} .env
pass-cli login
./scripts/scan-with-proton-pass.sh \
  --targets-csv testdata/targets-aws.csv \
  --format json \
  --output-dir scan-output \
  --fail-on none
```

The reference file must resolve `SECMAN_URL`, the scanner ID(s) required by the chosen
mode, and
`SECMAN_USERNAME` and `SECMAN_PASSWORD`. Do not put resolved
passwords in the file. Select another file with `--env-file FILE` or
`SECMAN_WEB_CHECK_PASS_ENV_FILE`; select another executable with `SECMAN_PASS_CLI`.

## AWS Secrets Manager credentials

For production, store the required variables in one JSON `SecretString`. Supported
keys are the SecMan URL, scanner IDs, token or username/password, and optional vision
provider settings. Then run:

```bash
./scripts/scan-with-aws-secrets.py --secret-id prod/secman/web-check -- \
  https://example.com --scan-mode both --format json --fail-on none
```

The script relies on the standard AWS CLI credential chain, rejects unknown JSON keys,
does not echo the secret response, and passes resolved values only in the child process
environment.

## AWS target CSV

`--targets-csv` accepts UTF-8 CSV with the header `awsAccountNumber,target` or
`awsAccountNumber,target,owner`:

```csv
awsAccountNumber,target
111122223333,https://example.com/
444455556666,service.example.org
```

Each account number must contain 9 to 12 digits and each target must pass the normal URL
and network-policy validation. A target cell may list several whitespace-separated
targets; each is handled as its own row under the same account number. Blank targets,
unexpected columns, malformed rows, and the same normalized target assigned to
different accounts or owners are rejected before scanning.

`owner` is optional per row: at most 255 characters, no control characters. A row with an
owner may leave `awsAccountNumber` blank. The owner appears in the JSON report and is sent
only to `direct-runs`, not to the scanner-based `/runs` endpoint. Deploy a SecMan backend
that understands `owner` before using it. `examples/pqc-import.sh` scans such a file with
`--pqc-only` and imports it (`--dry-run` uploads nothing).
The account is included in the JSON report and in the SecMan subject-selection step.
A ready-to-edit example is available at `testdata/targets-aws.csv`.


Schema 1.3 evidence/coverage, scripts, API inventory and analysis provenance are carried
in snapshot metadata without changing REST v1 top-level fields. Review additions reach
the primary security snapshot (or visual snapshot in visual-only mode), preserving
separate mode lifecycles. They remain non-terminal and require human review. All baseline
profiles are non-terminal unless the exact hash is approved through the environment.

## Durable delivery and standalone report upload

`--push-to-secman` now retains JSON plus a private SQLite delivery queue before upload.
`--defer-secman` (with `--push-to-secman`) queues without contacting SecMan; an explicitly
configured `SECMAN_URL` identifies the destination, but credentials are not needed until
retry. Standalone scans still make no SecMan calls. Subject discovery remains a separate
explicit network operation and fails closed when unavailable.

```sh
secman-web-check scan https://example.com --push-to-secman --defer-secman --format json
secman-web-check delivery status
secman-web-check delivery retry
secman-web-check delivery retry --resume-blocked
secman-web-check delivery upload --report scan.json --scanner-id 41 --mode security
secman-web-check delivery upload --report scan.json --scanner-id 41 --mode security --defer
```

Mode is `security`, `security-extended`, or `visual`. Combined reports are for local
review: upload the separate `*-security.json` and `*-visual.json` mode reports instead.
The JSON export preserves exact subject/asset IDs discovered from SecMan. The existing
account-first URI/hostname matching remains available for direct targets without IDs.
An already prepared delivery is never remapped on retry.

`SECMAN_WEB_CHECK_OUTBOX` selects the private queue directory, defaulting to
`~/.local/state/secman-web-check/delivery`. The POSIX queue uses stdlib SQLite, contains
no credentials, and serializes senders with a file lock. Bounds: 1,000 undelivered records,
256 MiB of their templates, 8 MiB per template. Once SecMan acknowledges a request, its
content is cleared from the queue, and the remaining row is deleted after 30 days. Pending
records are never discarded to make room. `delivery purge` (all, or `--delivery-id ID`)
deletes quarantined records. Uploads of long target lists are sent in groups of 50.

Timeouts, HTTP 429 and transient failures are retried with backoff; permanent errors
remain blocked. Correct the problem before `--resume-blocked`. v1 rejects a delayed
snapshot older than its latest accepted run; the queue retains that rejection without
changing timestamps. Late history-only ingestion is a future v2 capability.

Local DB persistence and each mode's upload are attempted independently. A synchronous
failure exits 2; deferred delivery leaves the scan outcome in control of the exit code.
Status output distinguishes pending, blocked and delivered records without printing
payloads or credentials.

REST v1 exposure sends only supported fields: body length stays in the local report.
The legacy local `AUTHENTICATED` observation maps to central `REACHABLE` with
`authenticationRequired` in run metadata; it never means a successful authenticated
session or grants complete coverage. Metadata uses bounded counts/profile attribution;
full discovery evidence stays in the local JSON archive. Baseline resolution still
requires the exact approved profile, a successful complete HTTP-200 observation,
no redirects and no query context. Extended and visual results never resolve by absence.

Saved-report uploads are always non-resolving: report fields are assertions, not
proof that an approved baseline ran. Live passive uploads require a nonempty
approved profile hash matching the recomputed manifest. Imported asset IDs must
also match the target URL/hostname and supplied account.

For an irrecoverable blocked request (for example a late snapshot, or a
result for an AWS address retired during the scan, rejected with 409), inspect `delivery status`, then run
`secman-web-check delivery quarantine --delivery-id ID`. This retains the
request and error locally but allows later deliveries to proceed. Quarantine
only after deciding that this request should never be retried; it is not an
acknowledgement that SecMan accepted it.

## Efficiency and session handling

- One delivery run lists each scanner's subjects once and reuses that listing for every
  queued target of the same scanner, so a long target list no longer repeats the paged
  `GET /scanners/{id}/subjects` request per target.
- If SecMan offers `GET /api/integrations/v1/capabilities`, the client reads it once per
  delivery run and blocks a request that exceeds the advertised finding or component
  limit, or uses an unsupported direct mode (`exceeds_server_limit`, `unsupported_mode`),
  before sending it. Older servers without the endpoint are unaffected.
- With `SECMAN_USERNAME` / `SECMAN_PASSWORD`, an expired session (HTTP 401) is renewed by
  one new login per delivery run and the same persisted body, with the same run key, is
  sent again. A second 401 blocks the record.
  Credentials stay in memory only, never in the queue, logs or error codes. This works
  the same for `--env-file` (Proton Pass) and `--secret-id` (AWS Secrets Manager) setups,
  which only resolve the variables.
- `scannerVersion` in the run metadata is the installed package version. A new release
  therefore changes the run key of otherwise identical content; replay applies within one
  version.
- Contract conformance tests (`tests/test_contract_conformance.py`) check the bodies built
  by `delivery.templates` / `delivery.direct_templates` against SecMan's shared
  fixtures; the former duplicate builders in `secman.py` were removed.
