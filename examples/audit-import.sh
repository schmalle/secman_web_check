#!/usr/bin/env bash
# Import a security-audit findings.json. Without push options this is a local dry run.
set -euo pipefail
if [[ ${1:-} == --help || $# -eq 0 ]]; then
  echo "usage: $0 findings.json [--push-to-secman --target URL --scanner-id ID]"
  echo "       [--push-to-github --github-repo owner/name]"
  exit 0
fi
repo_dir="$(cd "$(dirname "$0")/.." && pwd)"
exec uv run --locked --project "$repo_dir" secman-web-check audit import "$@"
