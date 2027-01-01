#!/usr/bin/env bash
# Local scan history in MariaDB (connection variables: docs/DATABASE.md).
set -euo pipefail
if [[ ${1:-} == --help || $# -eq 0 ]]; then
  echo "usage: $0 list [--limit N] | export RUN_ID --output FILE"
  echo "Store runs with: secman-web-check scan TARGET --store-db (first: secman-web-check db install)"
  exit 0
fi
repo_dir="$(cd "$(dirname "$0")/.." && pwd)"
exec uv run --locked --project "$repo_dir" secman-web-check history "$@"
