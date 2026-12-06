#!/usr/bin/env bash
# Start scan-list.sh with SecMan credentials read from AWS Secrets Manager.
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ ${1:-} == --help ]]; then
  cat <<TEXT
usage: $0 [--secret-id ID] [--region REGION] [scan-list.sh options] TARGET_FILE [-- SCAN_OPTIONS...]

Runs scan-list.sh with --secret-id, so the SECMAN_* keys of one JSON secret are read
through the AWS CLI credential chain and the results are uploaded to SecMan.
ID defaults to \$SECMAN_WEB_CHECK_AWS_SECRET_ID; REGION to \$SECMAN_WEB_CHECK_AWS_REGION
(otherwise the normal AWS region chain). Other options (--pqc-only, --summary,
--defer-secman, ...) are passed to scan-list.sh.

How to save results to SecMan:
  1. In SecMan register a WEB_SECURITY scanner (and a VISUAL one for --scan-mode visual|both),
     assign its service user and bind the assets to scan.
  2. Store ONE JSON secret in AWS Secrets Manager (SecretString):
       {"SECMAN_URL": "https://secman.example.org",
        "SECMAN_SECURITY_SCANNER_ID": "41",
        "SECMAN_VISUAL_SCANNER_ID": "42",            (only for visual mode)
        "SECMAN_EXTENDED_SCANNER_ID": "43",          (only for active/crawl/... checks)
        "SECMAN_TOKEN": "..."}                       (or SECMAN_USERNAME + SECMAN_PASSWORD)
     Unknown keys are rejected. Grant the caller secretsmanager:GetSecretValue on it.
  3. Authenticate the AWS CLI (profile, SSO, or instance/task role), then run this script.
     Every run is uploaded; nothing needs --push-to-secman. The secret is never printed.
  4. Check delivery:  uv run --locked secman-web-check delivery status
     (SecMan down or no network? the upload stays queued: ... delivery retry)

Examples:
  $0 --secret-id prod/secman/web-check targets.txt -- --fail-on none
  SECMAN_WEB_CHECK_AWS_SECRET_ID=prod/secman/web-check $0 --region eu-central-1 targets.txt
  $0 --secret-id prod/secman/web-check --summary targets.txt -- --scan-mode both

See: $repo_dir/scripts/scan-list.sh --help
TEXT
  exit 0
fi
secret_id="${SECMAN_WEB_CHECK_AWS_SECRET_ID:-}"
region="${SECMAN_WEB_CHECK_AWS_REGION:-}"
while [[ $# -gt 0 ]]; do
  case $1 in
    --secret-id | --region)
      [[ $# -ge 2 && -n $2 ]] || {
        echo "error: $1 requires a value" >&2
        exit 2
      }
      if [[ $1 == --secret-id ]]; then secret_id=$2; else region=$2; fi
      shift 2
      ;;
    *) break ;;
  esac
done
if [[ -z $secret_id ]]; then
  echo "error: provide --secret-id or set SECMAN_WEB_CHECK_AWS_SECRET_ID" >&2
  exit 2
fi
options=(--secret-id "$secret_id")
[[ -n $region ]] && options+=(--region "$region")
exec "$repo_dir/scripts/scan-list.sh" "${options[@]}" "$@"
