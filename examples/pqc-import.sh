#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=../scripts/lib/secman-upload.sh
source "$repo_dir/scripts/lib/secman-upload.sh"

usage="usage: $0 [--dry-run] TARGET_CSV [-- SCAN_OPTIONS...]"
dry_run=0
targets_csv=
while [[ $# -gt 0 && $1 != -- ]]; do
  case $1 in
    -h | --help)
      cat <<TEXT
$usage
Check post-quantum TLS readiness for the servers in a CSV file and import them into SecMan.
  CSV header: awsAccountNumber,target,owner   (example: examples/targets-owners.csv)
  --dry-run   scan only, upload nothing
Upload needs SECMAN_URL, SECMAN_USERNAME and SECMAN_PASSWORD (role ADMIN or VULN;
only ADMIN creates unknown assets). Scan options go after "--".
TEXT
      exit 0
      ;;
    --dry-run) dry_run=1 ;;
    -*)
      echo "$usage" >&2
      exit 2
      ;;
    *)
      [[ -z $targets_csv ]] || secman_fail "$usage"
      targets_csv=$1
      ;;
  esac
  shift
done
[[ -n $targets_csv ]] || secman_fail "$usage"
[[ -r $targets_csv ]] || secman_fail "target CSV does not exist or is not readable: $targets_csv"
if [[ ${1:-} == -- ]]; then
  shift
fi

if ((dry_run)); then
  unset SECMAN_DIRECT
else
  for name in SECMAN_URL SECMAN_USERNAME SECMAN_PASSWORD; do
    [[ -n ${!name:-} ]] || secman_fail "$name is not set (export it, or use --dry-run)"
  done
  secman_upload=1
  secman_direct=1
fi
secman_exec --targets-csv "$targets_csv" --pqc-only --fail-on none "$@"
