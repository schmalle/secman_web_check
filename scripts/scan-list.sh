#!/usr/bin/env bash
set -euo pipefail

usage="usage: $0 [--pqc-only] [--summary] TARGET_FILE [-- SCAN_OPTIONS...]"
if [[ ${1:-} == --help ]]; then
  echo "$usage"
  echo "  --pqc-only  only probe post-quantum TLS key-exchange readiness (alias -pqc-only)"
  echo "  --summary   print aggregate counts instead of per-target results (alias -summary)"
  exit 0
fi
wrapper_options=()
targets_file=
while [[ $# -gt 0 && $1 != -- ]]; do
  case $1 in
    --pqc-only | -pqc-only) wrapper_options+=(--pqc-only) ;;
    --summary | -summary) wrapper_options+=(--summary) ;;
    -*)
      echo "$usage" >&2
      exit 2
      ;;
    *)
      if [[ -n $targets_file ]]; then
        echo "$usage" >&2
        exit 2
      fi
      targets_file=$1
      ;;
  esac
  shift
done
if [[ -z $targets_file || ! -r $targets_file ]]; then
  echo "$usage" >&2
  exit 2
fi
if [[ ${1:-} == -- ]]; then
  shift
fi
repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_dir"
exec uv run --locked secman-web-check scan --targets-file "$targets_file" \
  ${wrapper_options[@]+"${wrapper_options[@]}"} "$@"
