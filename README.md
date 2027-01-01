# SecMan web-security check

`secman-web-check` is the merged command-line scanner for two selectable approaches:
bounded HTTP/TLS security checks and headless-browser visual exposure checks. Run
either approach independently or run both against the same explicit target set.

Redirect chains are reported hop by hop. Cross-host transitions and blocked downgrade,
invalid, or over-limit redirects receive distinct findings.

> Scan only systems you own or are explicitly authorized to assess. Passive scanning is
> the default. Active requests and access to RFC1918/ULA targets require separate,
> explicit opt-ins.

## Five-minute quickstart

Prerequisites: macOS or Linux, Python 3.12 or newer, and
[`uv`](https://docs.astral.sh/uv/getting-started/installation/).

```bash
git clone <repository-url> secman_web_check
cd secman_web_check
./scripts/setup.sh
uv run --locked secman-web-check --help
uv run --locked secman-web-check scan https://example.com \
  --format all \
  --output-dir scan-output \
  --fail-on none
```

Replace `https://example.com` with an authorized target. The final command performs a
passive HTTP/TLS scan and writes terminal, JSON, SARIF, and self-contained HTML output.
The terminal, JSON, and HTML views include best-effort JavaScript/CSS library and web
server fingerprints, locally matched vulnerable-version advisories, and external
reachability from the scanner's vantage point. These records can be printed, stored in
the optional local MariaDB, or sent through the optional SecMan integration. Machine
reports never contain raw response bodies.

Referenced JavaScript collection is an explicit opt-in. Each external `src` is fetched
through the same per-request DNS validation and pinned connection path as the main scan;
only its URL, HTTP status, byte count, truncation state, and SHA-256 checksum
are retained. Script response bytes are discarded. Additional script origins require
`--allowed-origin`; unapproved origins leave inventory incomplete:

```bash
uv run --locked secman-web-check scan https://example.com \
  --javascript-inventory --format all --fail-on none
```

Inventory URLs are query-redacted, and combined mode preserves script metadata.
Reports include a versioned coverage manifest/hash, per-check execution states, evidence
references, and analysis attribution. Review failures preserve completed scan evidence.

An optional OpenRouter system review can select supported evidence references for human review. It is
never enabled by default and does not send raw HTTP response bodies. The system prompt
is always read from a file: the packaged `src/prompts/system-review.txt` by default, or
a user-maintained file selected with `--llm-prompt`. Focused templates are also packaged
as `src/prompts/aws-security-review.txt` and
`src/prompts/secrets-security-review.txt`.

```bash
export OPENROUTER_API_KEY='load-from-your-secret-manager'
uv run --locked secman-web-check scan https://example.com \
  --javascript-inventory --llm-review \
  --llm-prompt ./my-system-review-prompt.txt --fail-on none
```

For example, select the AWS-focused template with
`--llm-prompt src/prompts/aws-security-review.txt`. The AWS and secrets templates require
evidence-backed conclusions, prohibit guessing unobserved cloud configuration or secret
values, and preserve the scanner's passive boundary.

You can also activate the virtual environment and use the installed command directly:

```bash
source .venv/bin/activate
secman-web-check scan https://example.com
```

## Common examples

Select the scan approach explicitly:

```bash
# HTTP/TLS checks only (the backward-compatible default)
uv run --locked secman-web-check scan https://example.com --scan-mode security

# Browser screenshot without external image transfer
uv run --locked secman-web-check scan https://example.com \
  --scan-mode visual --visual-no-ai

# Security and visual scans in one local report
uv run --locked secman-web-check scan https://example.com \
  --scan-mode both --visual-no-ai --format all --fail-on none
```

`--visual-no-ai` performs deterministic screenshot capture without a model call, so it
cannot report visual-content findings. Screenshots are written below
`OUTPUT_DIR/screenshots` unless `--visual-output-dir` is supplied. Full-page captures
are capped at 4000 pixels. Only final HTTP 200 responses are captured. To use OpenRouter,
review and redact a local PNG, place a crop with the same filename in a separate
directory, and rerun with `--visual-redacted-crops DIR` and `SECMAN_VISION_API_KEY`.
The raw screenshot and page text are never sent to the provider.

Discover linked public pages and literal GET paths from a local OpenAPI JSON file:

```bash
uv run --locked secman-web-check scan https://example.com \
  --crawl --api-spec openapi.json --max-pages 50 --max-depth 2 \
  --format json --fail-on none
```

`--crawl` stays on the target origin. A repeatable `--allowed-origin URL` grants additional
origins explicitly. The default crawl ceiling is 50 pages, depth 2, and 200 requests per
target. Incomplete coverage marks the target partial.

Let OpenRouter sequence only reviewed active probes:

```bash
SECMAN_AI_API_KEY='load-from-your-secret-manager' \
  uv run --locked secman-web-check scan https://example.com \
  --active --ai-agent --format json --fail-on none
```

The model sees rule IDs, severities, and an origin. It cannot supply request URLs,
methods, headers, or payloads. See [AI agent and image privacy](docs/AI_AGENT.md).

Compare two local JSON reports without treating a partial or different-profile scan as
proof that an old finding was fixed:

```bash
uv run --locked secman-web-check compare old.json new.json --json
```

Scan one public target using safe defaults:

```bash
./scripts/scan-single.sh https://example.com -- --format terminal
```

Verify redirect reporting with the public HTTP testing endpoint:

```bash
uv run --locked secman-web-check scan https://httpbin.org/redirect/1 \
  --format json \
  --fail-on none
```

The JSON findings include `WEB-TRANSPORT-REDIRECT` for the observed hop. Redirects to a
different hostname, HTTPS downgrades, and blocked redirects receive additional rule IDs.

Scan the example target list and write every format:

```bash
./scripts/scan-list.sh examples/targets.txt -- \
  --config examples/config.toml \
  --format all \
  --output-dir scan-output \
  --fail-on medium
```

Check only post-quantum TLS readiness for a host list (no HTTP checks). The file has one
HTTPS host or URL per line; `#` starts a comment line:

```bash
uv run --locked secman-web-check scan --targets-file "$HOME/hosts.txt" \
  --pqc-only --fail-on none
```

To get a CSV with one line per domain saying which is ready, add `--pqc-csv PATH`:

```bash
./scripts/scan-list.sh --pqc-only --summary "$HOME/hosts.txt" -- \
  --pqc-csv pqc-result.csv --fail-on none
```

The columns are `target,ok,pqc_status,preferred_group,reason`. `ok` is `yes` (post-quantum
key exchange preferred), `partial` (accepted, but a classical one preferred), `no`
(classical only or no TLS 1.3) or `unknown` (not checked or inconclusive). Skipped invalid
input lines are not listed.

Add `--summary` to print only the aggregate counts instead of per-target results. An
inconclusive probe still exits with code 2. The wrapper script does the same:

```bash
./scripts/scan-list.sh --pqc-only --summary "$HOME/hosts.txt" -- --fail-on none
```

`--pqc-only` and `--summary` are also scanner options (`secman-web-check scan
--pqc-only --summary ...`); `--summary` works with every scan. PQC-only runs can be
uploaded only with `--secman-direct`. See [CLI reference](docs/CLI.md#post-quantum-readiness-only-and-summary-output).

Find subdomains from Certificate Transparency logs (crt.sh), check their post-quantum
TLS readiness and import the result into SecMan's "PQC readiness" view without registering
a scanner (user needs `ADMIN` or `VULN`; only `ADMIN` auto-creates unknown assets):

```bash
export SECMAN_URL=https://secman.example.org SECMAN_USERNAME=scanner-user
read -rs -p "SecMan password: " SECMAN_PASSWORD; export SECMAN_PASSWORD; echo
secman-web-check scan --targets-from-crtsh example.com --pqc-only \
  --push-to-secman --secman-direct
```

To import your own server list (with accounts and owners) for PQC readiness, use
`examples/pqc-import.sh`. It needs `SECMAN_URL`, `SECMAN_USERNAME` and `SECMAN_PASSWORD`:

```bash
./examples/pqc-import.sh --dry-run examples/targets-owners.csv   # scan only
./examples/pqc-import.sh examples/targets-owners.csv             # scan and import
```

#### SecMan credentials

Use the username and password of a SecMan user holding `VULN` (or `ADMIN` if the scanner
should auto-create unknown assets). The checker logs in itself and renews an expired
session once per run, so no token needs to be generated. Prompt for the password instead of
typing it into your shell history:

```bash
export SECMAN_URL=https://secman.example.org SECMAN_USERNAME=scanner-user
read -rs -p "SecMan password: " SECMAN_PASSWORD; export SECMAN_PASSWORD; echo
```

There is deliberately no password command-line flag, because argv is visible in `ps`.
Never commit the password.

Only the domain is sent to crt.sh; names must resolve and pass the address policy, and at
most `--crtsh-max-targets` (default 100) are scanned. See
[SecMan integration](docs/SECMAN.md#direct-import-no-scanner-registration) and
[Safety](docs/SAFETY.md#certificate-transparency-discovery).

### Check every web asset SecMan knows, on a schedule

```bash
./scripts/scan-recurring.sh --env-file ~/.config/secman/pass.env     # Proton Pass
./scripts/scan-recurring.sh --secret-id prod/secman/web-check        # AWS Secrets Manager
```

It asks SecMan for all assets with a URL, checks post-quantum TLS readiness and reports the
result for each asset. Cron, systemd and launchd examples are in `examples/schedule/`. See
[recurring checks](docs/SECMAN.md#recurring-checks-of-every-secman-web-asset).

AWS public IPs imported into SecMan are part of the post-quantum probe. `--aws-ips-only`,
`--include-aws-ips` and `--include-nat` select them; see
[AWS public IPs](docs/SECMAN.md#aws-public-ips).

### Example scripts

Each prints its usage with `--help`:

| Script | Purpose |
| --- | --- |
| `examples/secman-assets.sh` | Check the web assets SecMan knows |
| `examples/upload-report.sh` | Upload a saved JSON report |
| `examples/audit-import.sh` | Import security-audit findings |
| `examples/visual-redacted.sh` | Visual check with redacted crops |
| `examples/crtsh-targets.sh` | Targets from Certificate Transparency |
| `examples/compare-reports.sh` | Compare two reports |
| `examples/history.sh` | Local MariaDB history |
| `examples/queue-maintenance.sh` | Inspect, retry and purge the upload queue |
| `examples/pqc-import.sh` | Import a server list for PQC readiness |

Run the documented active probe allowlist:

```bash
uv run --locked secman-web-check scan https://example.com --active
```

The `--active` flag enables fixed `TRACE`, `OPTIONS`, `.env`, `.git/HEAD`,
`server-status`, and configuration-backup requests. It does not enable crawling,
arbitrary paths, authentication, exploitation, brute force, or fuzzing.

Additional bounded directory discovery is a separate explicit opt-in. It requests a
small built-in list only when the main response is HTTP 200; it is non-recursive and
does not mutate the target:

```bash
uv run --locked secman-web-check scan https://example.com --dirbuster
```

Two external scanners can be selected with an exact checksum-pinned reviewed profile.
Native macOS containment restricts child egress to the scope proxy; unsupported
containment fails closed. Tools are optional, require reviewed read-only assets, and
are never implied by `--active`. See [CLI.md](docs/CLI.md) for profile format and limits.

```bash
uv run --locked secman-web-check scan https://example.com/ \
  --external-scanner nuclei --external-profile reviewed-profile.json \
  --external-profile-sha256 "$PROFILE_SHA256" --fail-on none
```

Scan an authorized private target:

```bash
uv run --locked secman-web-check scan https://10.20.30.40 \
  --allow-private-targets
```

This flag permits only RFC1918 IPv4 and IPv6 ULA addresses. Loopback, link-local,
multicast, unspecified, documentation, and other special-purpose ranges remain denied.
It does not imply `--active`.

## Evidence, discovery and maintained advisories

All engines share run/origin admission limits, with hard target-worker deadlines. TLS
vulnerability probes require `--tls-vulnerabilities`; the default TLS profile inventories
certificates/protocols. `--active` remains a separate HTTP-probe opt-in. External scanners
now require a checksum-pinned reviewed profile and enforced native macOS containment;
unsupported containment fails closed. See the [CLI reference](docs/CLI.md).

```bash
# Explicit read-only rendered discovery and declared API inventory
secman-web-check scan https://example.com --browser-discovery --crawl --api-spec openapi.json

# Update public vulnerability metadata separately; scans remain offline for matching
secman-web-check intel update --package jquery --package lodash --output advisories.json
secman-web-check scan https://example.com --advisory-db advisories.json \
  --advisory-sha256 "$ADVISORY_SHA256" --format json

# Reproduce the synthetic detection measurements without target requests
secman-web-check evaluate tests/fixtures/detection.json --output measurements.json
```

Keep the checksum printed by the update in trusted configuration. Snapshot provenance,
freshness and unsupported ranges are recorded. Stale snapshots mark coverage incomplete.
Without a snapshot, the small bundled legacy catalogue remains explicitly identified.
Browser discovery follows rendered anchors and observes fetch/XHR through the pinned
collector; writes/session replay stay blocked. OpenAPI declarations include unexecuted
operations and parameter names/types, without example or parameter values.

MariaDB schema 4 adds a full normalized JSON archive. Export it with
`secman-web-check history export RUN_ID --output report.json`; older history remains
summary-only. Model observations carry evidence IDs, prompt/model/policy attribution and
human-review status. They are included in the primary mode's non-terminal SecMan snapshot
and never establish resolution by absence.

## Targets

Supply exactly one positional target, one `--targets-file`, one `--targets-csv`, or
`--targets-from-secman`.
Hostnames without a scheme use HTTPS. Plain target files are UTF-8, one URL or hostname
per line. Several targets on one line may be separated by spaces, or by a comma or
semicolon followed by a space or an `http(s)://` URL. Blank lines and `#` comments are
ignored, URL fragments in list files are dropped, and normalized duplicates are removed.

```bash
secman-web-check scan example.com
secman-web-check scan https://example.com/application/health
secman-web-check scan --targets-file examples/targets.txt
secman-web-check scan --targets-csv testdata/targets-aws.csv
secman-web-check scan --targets-from-secman --push-to-secman
```

AWS target CSV files use this exact header and one account/target pair per row:

```csv
awsAccountNumber,target
111122223333,https://example.com/
444455556666,service.example.org
```

Account numbers must contain 9 to 12 digits. The account number is retained in JSON
reports and narrows SecMan subject matching before URI or hostname matching. A normalized
target cannot be assigned to two different accounts in the same file. A target cell may
list several whitespace-separated targets; each is scanned under the same account number.

An optional third column names the owner of the server:

```csv
awsAccountNumber,target,owner
111122223333,https://www.example.com/,platform-team@example.org
,https://www.example.org/,web-team@example.org
```

The owner is at most 255 characters without control characters. A row with an owner may
leave the account number blank. With `--secman-direct`, SecMan uses the owner for a newly
created asset or one that has no real owner yet; it never replaces an owner someone set.

A line that fails validation never stops a list scan by default: the line is skipped
with a warning on stderr, and scanning continues with the remaining targets. This
applies to plain target files and to individual CSV rows; a malformed CSV header, an
unreadable file, or a list in which every line is invalid still aborts the scan. Pass
`--strict` to abort on the first invalid line instead:

```bash
secman-web-check scan --targets-file examples/targets.txt --strict
```

`--targets-from-secman` loads the authorized subjects bound to the scanner ID selected
by the current mode. Subjects without a URI are not guessed from their name. Loaded
targets retain the exact subject and asset IDs, so a subsequent upload cannot bind the
observation to a same-hostname asset by mistake.

User information, URL fragments (on the command line), non-HTTP schemes, and denied network addresses are
rejected. Every DNS answer and redirect is revalidated. Approved connections pin the
resolved IP while retaining the hostname for HTTP `Host`, TLS SNI, and certificate
verification.

## Reports and exit codes

While a scan runs, progress goes to stderr: one phase line per scan pass (`Security
scan` / `Visual scan`) followed by one line per finished target with its status,
finding and error counts, and duration. Interactive terminals additionally show a live
progress bar. Reports stay on stdout and in the output directory, so piping stdout
remains clean. With `--summary`, the per-target lines and the per-target terminal report
are replaced by one aggregate summary block on stdout.

`--format` is repeatable and accepts `terminal`, `json`, `sarif`, `html`, or `all`.
Terminal is the default. JSON uses schema version `1.3`; SARIF uses version `2.1.0`;
HTML is self-contained, script-free, escaped, and protected by a restrictive CSP.

`--fail-on` accepts `info`, `low`, `medium`, `high`, `critical`, or `none` and defaults
to `high`.

- `0`: scan completed and no finding met the configured threshold.
- `1`: at least one finding met the configured threshold.
- `2`: invalid configuration, a failed/partial target, or an operational adapter error.

See [Report formats](docs/REPORTS.md) for schemas and examples.

## Configuration

Configuration precedence is CLI, `SECMAN_WEB_CHECK_*` environment variables, the
`[scan]` table in a TOML file, then safe defaults. The example config keeps active and
private scanning disabled.

```bash
uv run --locked secman-web-check scan --targets-file examples/targets.txt \
  --config examples/config.toml
```

Secrets are never accepted as CLI values or TOML settings. Vision credentials use
`SECMAN_VISION_API_KEY`; optional `SECMAN_VISION_MODEL` and
`SECMAN_VISION_BASE_URL` select the model/provider. See
[Configuration reference](docs/CONFIGURATION.md).

## Code-audit import (Cloudflare security-audit-skill)

`secman-web-check audit import findings.json` normalizes results from
[cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) and,
only on explicit `--push-to-github` / `--push-to-secman`, opens deduplicated GitHub issues
and uploads non-resolving SecMan findings. See [Code-audit import](docs/CODE_AUDIT.md).

## Optional MariaDB history

MariaDB access occurs only for `db`, `history`, or a scan with `--store-db`.

```bash
export SECMAN_WEB_CHECK_DB_HOST=db.example.invalid
export SECMAN_WEB_CHECK_DB_USER=scanner_user
export SECMAN_WEB_CHECK_DB_PASSWORD='load-from-your-secret-manager'
export SECMAN_WEB_CHECK_DB_NAME=secman_web_check

uv run --locked secman-web-check db install
uv run --locked secman-web-check db status
uv run --locked secman-web-check scan https://example.com --store-db
uv run --locked secman-web-check history list --limit 20
```

See [MariaDB setup](docs/DATABASE.md) before applying the example grants.

## Optional SecMan upload

Shortest path: `--push-to-secman --secman-direct` needs no scanner registration or scanner
IDs ([direct import](docs/SECMAN.md#direct-import-no-scanner-registration)). The scanner-based
flow below gives administrators explicit asset binding.

Register separate SecMan scanners for independent lifecycle snapshots: source
`WEB_SECURITY` for baseline security and a second `WEB_SECURITY` registration for
extended security checks, plus source `VISUAL` for visual results. Assign the same
authorized subjects where appropriate. Extended runs require
`SECMAN_EXTENDED_SCANNER_ID`; their snapshots do not auto-resolve absent findings.
A combined run requires the IDs for both selected modes.

```bash
export SECMAN_URL=https://secman.example.invalid
export SECMAN_SECURITY_SCANNER_ID=41
export SECMAN_VISUAL_SCANNER_ID=42
export SECMAN_USERNAME=scanner-user SECMAN_PASSWORD='load-from-your-secret-manager'

uv run --locked secman-web-check scan https://example.com --scan-mode both \
  --format json \
  --push-to-secman
```

Uploads use `/api/integrations/v1`, never fall back to legacy ingestion, and submit each
target as an atomic snapshot. Security snapshots may include exposure and component
inventory; visual snapshots remain finding-only. Partial or failed coverage never
resolves older findings or components. Baseline resolution additionally requires an exact
operator-approved `SECMAN_BASELINE_PROFILE_SHA256`; other uploads remain non-terminal,
except a successful live `--pqc-only --secman-direct` probe, which resolves PQC findings.
See [SecMan integration](docs/SECMAN.md).

To resolve the SecMan credentials with Proton Pass, copy the reference-only example,
replace its item paths, log in once, and use the wrapper. It always enables direct
SecMan upload:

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

Use `--env-file FILE` (or `SECMAN_WEB_CHECK_PASS_ENV_FILE`) for another reference file.
`SECMAN_PASS_CLI` may name a non-default `pass-cli` executable. Resolved secrets remain
in the child process environment and are never added to the scanner command line.
The ready-to-edit CSV used above is stored at `testdata/targets-aws.csv`.

For production on AWS, store the same variables as a JSON object in Secrets Manager
and use the normal AWS credential chain (instance role, task role, or workload
identity). The wrapper allowlists environment keys and never prints the returned
secret:

```bash
./scripts/scan-with-aws-secrets.py \
  --secret-id prod/secman/web-check -- \
  https://example.com --scan-mode both --format json --fail-on none
```

`scripts/scan-single.sh` and `scripts/scan-list.sh` do the same directly, so a scan and
its upload are one command: `--push-to-secman` with `--secman-url`,
`--secman-security-scanner-id` and `--secman-username`; `--env-file FILE` (Proton Pass);
`--secret-id ID` (AWS); or `--defer-secman` to queue. Passwords are never command-line
values. Run `./scripts/scan-list.sh --help` for examples; see [SecMan integration](docs/SECMAN.md).

## Development and verification

The repository intentionally keeps Python source files directly under `src/`; the build
maps that directory to the installed `secman_web_check` package.

```bash
./scripts/verify.sh
```

The verification script checks the lockfile, tests, Ruff lint/formatting, strict mypy,
the source distribution, and the wheel. Unit tests use deterministic transports and
mock adapters; they do not require a live target, MariaDB instance, or SecMan deployment.

## Documentation

- [CLI reference and troubleshooting](docs/CLI.md)
- [Architecture and code guide](docs/ARCHITECTURE.md)
- [Architecture review and capability roadmap](docs/ARCHITECTURE_REVIEW.md)
- [Checks and severities](docs/CHECKS.md)
- [Configuration reference](docs/CONFIGURATION.md)
- [Safety and authorization](docs/SAFETY.md)
- [Report formats](docs/REPORTS.md)
- [MariaDB setup](docs/DATABASE.md)
- [SecMan integration](docs/SECMAN.md)
- [AI agent and image privacy](docs/AI_AGENT.md)
- [Coverage matrix](docs/COVERAGE.md)
- [Implementation status](docs/IMPLEMENTATION.md)
- [Detection evaluation and measurements](docs/EVALUATION.md)

## Limitations

- Crawling and AI-directed active checks require explicit flags. Authentication testing,
  exploitation, brute force, and arbitrary fuzzing are not implemented. Browser requests
  pass through the pinned HTTP collector within the selected origin scope.
- Active findings use strong bounded signatures but may still require human validation.
- HTTPS targets use SSLyze for the documented TLS capabilities; unavailable individual
  capabilities make the target partial instead of silently clean.
- MariaDB and SecMan behavior is covered with isolated tests here; operators must verify
  connectivity, permissions, TLS trust, and retention policy in their own environment.
