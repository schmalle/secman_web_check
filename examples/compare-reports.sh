#!/usr/bin/env bash
# Show what changed between two saved JSON reports.
set -euo pipefail
if [[ ${1:-} == --help || $# -lt 2 ]]; then
  echo "usage: $0 OLD.json NEW.json [--json]"
  exit 0
fi
repo_dir="$(cd "$(dirname "$0")/.." && pwd)"
exec uv run --locked --project "$repo_dir" secman-web-check compare "$@"
