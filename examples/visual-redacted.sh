#!/usr/bin/env bash
# Two steps: capture screenshots locally, then analyse only crops you have redacted yourself.
set -euo pipefail
usage="usage: $0 capture TARGET OUTPUT_DIR
       $0 analyse TARGET OUTPUT_DIR CROP_DIR   (needs SECMAN_VISION_API_KEY)
Redact copies of OUTPUT_DIR/screenshots/*.png into CROP_DIR, keeping the file names."
if [[ ${1:-} == --help || $# -lt 3 ]]; then
  echo "$usage"
  exit 0
fi
repo_dir="$(cd "$(dirname "$0")/.." && pwd)"
scan=(uv run --locked --project "$repo_dir" secman-web-check scan "$2" --scan-mode visual
  --output-dir "$3" --fail-on none)
case $1 in
  capture) exec "${scan[@]}" --visual-no-ai ;;
  analyse)
    [[ $# -ge 4 ]] || { echo "$usage" >&2; exit 2; }
    exec "${scan[@]}" --visual-redacted-crops "$4"
    ;;
  *) echo "$usage" >&2; exit 2 ;;
esac
