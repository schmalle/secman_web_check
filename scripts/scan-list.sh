#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib/secman-upload.sh
source "$repo_dir/scripts/lib/secman-upload.sh"

usage="usage: $0 [--pqc-only] [--summary] [SECMAN_OPTIONS...] TARGET_FILE [-- SCAN_OPTIONS...]"
if [[ ${1:-} == --help ]]; then
  echo "$usage"
  echo "  --pqc-only  only probe post-quantum TLS key-exchange readiness (alias -pqc-only)"
  echo "  --summary   print aggregate counts instead of per-target results (alias -summary)"
  secman_usage_text
  exit 0
fi
wrapper_options=()
targets_file=
while [[ $# -gt 0 && $1 != -- ]]; do
  secman_consume_option "$@"
  if ((secman_consumed)); then
    shift "$secman_consumed"
    continue
  fi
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
if [[ -z $targets_file ]]; then
  echo "$usage" >&2
  exit 2
fi
if [[ ! -r $targets_file ]]; then
  echo "$0: target file does not exist or is not readable: $targets_file" >&2
  exit 2
fi
if [[ ${1:-} == -- ]]; then
  shift
fi
secman_validate
secman_exec --targets-file "$targets_file" \
  ${wrapper_options[@]+"${wrapper_options[@]}"} "$@"
