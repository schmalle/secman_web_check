#!/usr/bin/env bash
# Start scan-list.sh with SecMan credentials resolved by the Proton Pass CLI.
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ ${1:-} == --help ]]; then
  cat <<TEXT
usage: $0 [--env-file FILE] [scan-list.sh options] TARGET_FILE [-- SCAN_OPTIONS...]

Runs scan-list.sh with --env-file, so pass-cli resolves the pass:// references and the
results are uploaded to SecMan. FILE defaults to \$SECMAN_WEB_CHECK_PASS_ENV_FILE, then
$repo_dir/.env. \$SECMAN_PASS_CLI selects another pass-cli executable.
Other options (--pqc-only, --summary, --defer-secman, ...) are passed to scan-list.sh.

How to save results to SecMan:
  1. In SecMan register a WEB_SECURITY scanner (and a VISUAL one for --scan-mode visual|both),
     assign its service user and bind the assets to scan.
  2. Copy examples/secman-proton-pass.env to .env and point each line at your vault item:
       SECMAN_URL=pass://Vault/Item/url                  (HTTPS origin of SecMan)
       SECMAN_SECURITY_SCANNER_ID=pass://Vault/Item/id   (VISUAL: SECMAN_VISUAL_SCANNER_ID,
                                                          extended checks: SECMAN_EXTENDED_SCANNER_ID)
       SECMAN_USERNAME=pass://Vault/Item/username
       SECMAN_PASSWORD=pass://Vault/Item/password
     The file holds only pass:// references, never secrets. Do not commit a filled-in value.
  3. pass-cli login, then run this script. Every run is uploaded; nothing needs --push-to-secman.
  4. Check delivery:  uv run --locked secman-web-check delivery status
     (SecMan down or no network? the upload stays queued: ... delivery retry)

Examples:
  cp examples/secman-proton-pass.env .env && pass-cli login
  $0 targets.txt -- --fail-on none
  $0 --env-file ~/secman.env --summary targets.txt -- --scan-mode both
  $0 --defer-secman targets.txt        # queue now, upload later

See: $repo_dir/scripts/scan-list.sh --help
TEXT
  exit 0
fi
env_file="${SECMAN_WEB_CHECK_PASS_ENV_FILE:-$repo_dir/.env}"
if [[ ${1:-} == --env-file ]]; then
  [[ $# -ge 2 && -n $2 ]] || {
    echo "error: --env-file requires a value" >&2
    exit 2
  }
  env_file=$2
  shift 2
fi
exec "$repo_dir/scripts/scan-list.sh" --env-file "$env_file" "$@"
