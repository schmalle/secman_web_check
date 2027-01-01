#!/usr/bin/env bash
# Look after the local upload queue.
set -euo pipefail
usage="usage: $0 status | retry | retry-blocked | quarantine ID | purge [ID]
status needs nothing; the others need SECMAN_URL, retry also the user and password.
quarantine parks a request SecMan rejected; purge deletes quarantined requests."
repo_dir="$(cd "$(dirname "$0")/.." && pwd)"
queue=(uv run --locked --project "$repo_dir" secman-web-check delivery)
case ${1:---help} in
  status | retry) exec "${queue[@]}" "$1" ;;
  retry-blocked) exec "${queue[@]}" retry --resume-blocked ;;
  quarantine)
    [[ $# -eq 2 ]] || { echo "$usage" >&2; exit 2; }
    exec "${queue[@]}" quarantine --delivery-id "$2"
    ;;
  purge) exec "${queue[@]}" purge ${2:+--delivery-id "$2"} ;;
  *) echo "$usage" ;;
esac
