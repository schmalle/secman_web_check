#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=lib/secman-upload.sh
source "$repo_dir/scripts/lib/secman-upload.sh"

usage="usage: $0 [SECMAN_OPTIONS...] TARGET [-- SCAN_OPTIONS...]"
if [[ ${1:-} == --help ]]; then
  echo "$usage"
  echo "Scan one target. Results stay local unless a SecMan upload option is given."
  secman_usage_text
  exit 0
fi
target=
while [[ $# -gt 0 && $1 != -- ]]; do
  secman_consume_option "$@"
  if ((secman_consumed)); then
    shift "$secman_consumed"
    continue
  fi
  case $1 in
    -*)
      echo "$usage" >&2
      exit 2
      ;;
    *)
      if [[ -n $target ]]; then
        echo "$usage" >&2
        exit 2
      fi
      target=$1
      ;;
  esac
  shift
done
if [[ -z $target ]]; then
  echo "$usage" >&2
  exit 2
fi
if [[ ${1:-} == -- ]]; then
  shift
fi
secman_validate
secman_exec "$target" "$@"
