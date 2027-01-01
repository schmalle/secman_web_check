#!/usr/bin/env bash
# Probe post-quantum TLS on every host Certificate Transparency lists for a domain.
# Only the domain is sent to crt.sh. Use domains you are authorized to scan.
set -euo pipefail
if [[ ${1:-} == --help || $# -eq 0 ]]; then
  echo "usage: $0 DOMAIN [scan options, e.g. --crtsh-max-targets 20 --push-to-secman --secman-direct]"
  exit 0
fi
domain=$1
shift
repo_dir="$(cd "$(dirname "$0")/.." && pwd)"
exec uv run --locked --project "$repo_dir" secman-web-check scan \
  --targets-from-crtsh "$domain" --pqc-only --fail-on none "$@"
