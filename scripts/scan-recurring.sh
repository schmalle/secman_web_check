#!/usr/bin/env bash
# Check every web asset SecMan knows and report the results back. For cron, systemd or launchd.
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
usage="usage: $0 (--env-file FILE | --secret-id ID [--region R]) [--exclude-hosts-file FILE]
       [--output-dir DIR] [--security] [--aws-ips-only | --include-aws-ips] [--include-nat]
       [--dry-run] [-- SCAN_OPTIONS...]"

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
  cat <<TEXT
$usage

Targets come from SecMan (all assets with a URL). The default check is the post-quantum TLS
probe; --security runs the passive baseline scan instead. No active checks are added.

AWS public IPs imported into SecMan are part of the TLS probe and not of --security:
  --aws-ips-only     only those addresses (needs a SecMan that knows them)
  --include-aws-ips  also those addresses, for --security
  --include-nat      also addresses marked as not scannable, such as NAT gateways

Credentials are read at run time from one of:
  --env-file FILE   Proton Pass: SECMAN_URL, SECMAN_USERNAME, SECMAN_PASSWORD as pass://
                    references (default \$SECMAN_WEB_CHECK_PASS_ENV_FILE); keep FILE
                    outside this repository
  --secret-id ID    AWS Secrets Manager JSON secret with the same keys
                    (default \$SECMAN_WEB_CHECK_AWS_SECRET_ID); --region R

  --output-dir DIR  reports (default ~/.local/state/secman-web-check/recurring)
  --dry-run         print the command, run nothing

An http:// asset on port 80 is checked at https://<host>:443 by the TLS probe; on another
port it is skipped.

Only one run at a time. Exit 0 done, 2 operational failure or already running,
3 everything delivered but some targets partial or failed. Skipped targets (refused address,
no TLS endpoint, unusable URL) are counted and do not change the exit code.
Schedule examples: examples/schedule/
TEXT
  exit 0
fi

fail() {
  echo "error: $*" >&2
  exit 2
}

env_file="${SECMAN_WEB_CHECK_PASS_ENV_FILE:-}"
secret_id="${SECMAN_WEB_CHECK_AWS_SECRET_ID:-}"
region="${SECMAN_WEB_CHECK_AWS_REGION:-}"
exclude=
output_dir="${SECMAN_WEB_CHECK_OUTPUT_DIR:-$HOME/.local/state/secman-web-check/recurring}"
mode=(--pqc-only)
aws=()
dry_run=0
while [[ $# -gt 0 && $1 != -- ]]; do
  case $1 in
    --env-file | --secret-id | --region | --exclude-hosts-file | --output-dir)
      [[ $# -ge 2 && -n $2 ]] || fail "$1 requires a value"
      case $1 in
        --env-file) env_file=$2 secret_id= ;;
        --secret-id) secret_id=$2 env_file= ;;
        --region) region=$2 ;;
        --exclude-hosts-file) exclude=$2 ;;
        --output-dir) output_dir=$2 ;;
      esac
      shift 2
      ;;
    --security)
      mode=()
      shift
      ;;
    --aws-ips-only | --include-aws-ips | --include-nat)
      aws+=("$1")
      shift
      ;;
    --dry-run)
      dry_run=1
      shift
      ;;
    *) fail "$usage" ;;
  esac
done
if [[ ${1:-} == -- ]]; then
  shift
fi

if [[ -n $env_file && -n $secret_id ]] || [[ -z $env_file && -z $secret_id ]]; then
  fail "choose exactly one of --env-file (Proton Pass) or --secret-id (AWS)"
fi
[[ -z $exclude || -r $exclude ]] || fail "exclude file is not readable: $exclude"

scan=(
  --targets-from-secman-assets --push-to-secman --secman-direct --fail-on none --summary
  --format json --output-dir "$output_dir" ${mode[@]+"${mode[@]}"} ${aws[@]+"${aws[@]}"}
)
[[ -n $exclude ]] && scan+=(--exclude-hosts-file "$exclude")
scan+=("$@")

if [[ -n $secret_id ]]; then
  command=("$repo_dir/scripts/scan-with-aws-secrets.py" --secret-id "$secret_id")
  [[ -n $region ]] && command+=(--region "$region")
  command+=(-- "${scan[@]}")
else
  [[ -r $env_file ]] || fail "Proton Pass env file is not readable: $env_file"
  if grep -E '^[[:space:]]*SECMAN_PASSWORD=' "$env_file" | grep -qv 'pass://'; then
    fail "SECMAN_PASSWORD in $env_file must be a pass:// reference"
  fi
  command=("${SECMAN_PASS_CLI:-pass-cli}" run --env-file "$env_file" --
    uv run --locked --project "$repo_dir" secman-web-check scan "${scan[@]}")
fi

if ((dry_run)); then
  printf '%q ' "${command[@]}"
  echo
  exit 0
fi

lock="${SECMAN_WEB_CHECK_LOCK:-$HOME/.local/state/secman-web-check/recurring.lock}"
mkdir -p "$(dirname "$lock")" "$output_dir"
# flock(2) through Python: macOS has no flock command, and the kernel releases the lock
# when the scan ends, even after a crash, so there is never a stale lock to remove.
exec python3 -I -c '
import fcntl, os, sys
descriptor = os.open(sys.argv[1], os.O_CREAT | os.O_RDWR, 0o600)
try:
    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    print("error: a recurring scan is already running", file=sys.stderr)
    sys.exit(2)
os.set_inheritable(descriptor, True)
os.execvp(sys.argv[2], sys.argv[2:])
' "$lock" "${command[@]}"
