# SecMan integration optimization plan (secman_web_check side)

*Evaluated 2026-12-11 at `d31de37`. Coordinating plan and full findings:
SecMan `docs/SCANNER_INTEGRATION_OPTIMIZATION_PLAN.md`. The source checker's side:
`secman_source` `docs/secman-integration-optimization-plan.md`.
Status: Phases 0-2 implemented on 2026-12-11; Phase 3 awaits decisions.*

## Evaluation

The integration is careful and must stay that way: upload is opt-in, credentials never
enter argv or the queue, redirects and proxy environment are ignored, each mode has its
own scanner lifecycle, `pqc` direct runs forward only `WEB-TLS-PQC-*` findings, and
findings resolve only for an approved passive baseline profile with a live, unredirected
200 response. The integration tests pass (40 tests in `test_secman_integration_results`,
`test_delivery`, `test_integration_outbox`, `test_secman_direct`).

What to improve:

1. **Two payload builders; tests cover the unused one.** Production uploads through
   `delivery.templates` / `delivery.direct_templates` (built from the JSON report).
   `secman.build_run_body` / `build_direct_run_body` are not called from `src/` but carry
   the only fixture conformance test (`test_secman_direct.py`) and most of
   `test_secman_integration_results.py`. They already disagree on coverage: the unused
   builder resolves on `result.complete`; the production one requires the approved
   baseline hash. `tests/fixtures/integration-run-v1.json` is read by no test.
2. **Subject listing per target.** `delivery.prepare()` pages through
   `GET /scanners/{id}/subjects` for every queued target. A 200-target list against 300
   subjects makes 600 listing requests before uploading.
3. **Queue drift.** `integration_outbox.py` is a near-copy of `secman_source`'s; the copies
   diverge in blocking key and acknowledgement handling.
4. **No re-authentication** on `http_401`; the scanner blocks until
   `delivery retry --resume-blocked`.
5. **`audit import` bypasses the queue** (direct `submit_run`, no retry, acknowledgement
   unchecked), uploads code findings to a WEB_SECURITY scanner, and stamps
   `startedAt`/`completedAt` with the current time, so the same file never replays.
6. **`scannerVersion` is hard-coded** as `"0.3.0"` in `delivery._target_body`.

## Plan

Steps follow the phases of the coordinating plan. Work on `dev` (or the requested
branch). Any skill change lands in `.claude/skills/` and `.agents/skills/` together.

### Phase 0 (no wire change)

- **0.3a** Move conformance to the production path: key-set and type tests for
  `delivery.templates(...)[i]["body"]` against `integration-run-v1.json` and for
  `direct_templates(...)` against `integration-direct-run-v1.json` (all four modes).
- **0.3b** Delete `build_run_body` and `build_direct_run_body` from `secman.py` and port
  their still-relevant assertions (determinism, duplicate IDs, 500 limits, PQC block,
  component ordering) to `delivery`-based tests. Keep `_finding_body`-style helpers only
  if `delivery.py` uses them.
- **0.3c** Keep `pqc_endpoint`, `match_subject`, `targets_from_subjects` and
  `IntegrationClient` in `secman.py`; they are used.

Acceptance: renaming a finding field in `delivery.py` fails a test; no function in
`secman.py` is referenced only by tests.

### Phase 1

- **1.4a** Memoize `list_subjects` per `synchronize()` call and per scanner (pass a cache
  into `prepare`). Works against today's server.
- **1.4b** When SecMan supports the `host`/`cloudAccountId`/`assetId` filters and
  `GET /subjects/{id}`, use them; fall back to the cached listing on 404/400.
  Tests: request counting with a fake transport; ambiguity still raises
  `AmbiguousSubject`; `bound_target_mismatch` and `subject_binding_changed` unchanged.

### Phase 2

- **2.2** Read `GET /api/integrations/v1/capabilities` once per client; validate limits and
  direct modes before enqueuing. Fall back to the current constants on 404.
- **2.3** Parity test against SecMan's `docs/contracts/delivery-queue-v1.md`. The direct
  record extensions (`kind`, mode/URL blocking key, `runId` acknowledgement) are
  documented there as the web-specific part.
- **2.4** Re-authenticate at most once per sender run on 401 when username/password are
  configured, resending the same persisted body and run key (also in
  `scripts/lib/secman-upload.sh` flows, which only export variables); a static token
  keeps blocking. Fake credentials in tests; cover both `--env-file` (Proton Pass) and
  `--secret-id` (AWS Secrets Manager) wrappers in `test_proton_pass_script.py` style.
- **2.6** `scannerVersion` from `importlib.metadata.version("secman-web-check")`. Note that
  this changes run keys after each version bump; replay applies only within a version.

### Phase 3 (needs a decision, see coordinating plan)

- **Audit import.** Recommended: deprecate `audit import` here in favour of
  `secman_source`'s `SOURCE_CODE` uploader; keep an alias that prints the replacement for
  one release. If it stays, route it through the outbox, require a `SOURCE_CODE` scanner,
  derive timestamps from the findings file, and validate the acknowledgement. Update the
  `cloudflare-security-audit` skill in both skill trees.
- **Batch direct runs**, only if Phase 1 measurements show per-request overhead matters:
  submit up to 25 queued direct records per request with per-item acknowledgements,
  keeping per-item blocking.

## Verification

`.venv/bin/python -m pytest`, `ruff`, then SecMan's
`scripts/check-integration-contract.sh --run`. Security boundaries from `CLAUDE.md` stay
unchanged: passive defaults, DNS/redirect revalidation, pinned IPs, no raw response bodies.

## Implementation status

Done: 0.3a/0.3b (conformance tests on the production path, unused builders removed, the
visual test ported), 1.4a (subject cache per client), 2.2 (capability check before send),
2.4 (one re-login per client), 2.6 (`scannerVersion` from package metadata). 1.4b is
limited to the cache because the server-side subject filters were cut (see SecMan's
coordinating plan, section 6). 2.3 (queue spec parity test) is deferred. The `unsupported
mode` and `exceeds_server_limit` checks run in `delivery.prepare`, so they apply to queued
records at send time.
