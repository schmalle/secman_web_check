#!/usr/bin/env bash
# Upload a saved JSON report without scanning again. Saved reports never resolve findings.
set -euo pipefail
if [[ ${1:-} == --help || $# -eq 0 ]]; then
  echo "usage: $0 REPORT.json [security|security-extended|visual|pqc [--defer]]"
  echo "Needs SECMAN_URL, SECMAN_USERNAME, SECMAN_PASSWORD. --defer only queues (SECMAN_URL only)."
  exit 0
fi
report=$1 mode=${2:-security}
shift "$(($# < 2 ? $# : 2))"
repo_dir="$(cd "$(dirname "$0")/.." && pwd)"
exec uv run --locked --project "$repo_dir" secman-web-check delivery upload \
  --report "$report" --direct --mode "$mode" "$@"
