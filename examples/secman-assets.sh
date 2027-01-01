#!/usr/bin/env bash
# Check every web asset SecMan knows (post-quantum TLS) and report back by asset ID.
set -euo pipefail
if [[ ${1:-} == --help || $# -eq 0 ]]; then
  echo "usage: $0 --env-file FILE | --secret-id ID [--dry-run] ...   (options of scripts/scan-recurring.sh)"
  exit 0
fi
exec "$(cd "$(dirname "$0")/.." && pwd)/scripts/scan-recurring.sh" "$@"
