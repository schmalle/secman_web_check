# Shared SecMan upload options for scan-single.sh and scan-list.sh (sourced, not executed).
#
# Credential sources (pick one):
#   environment / command-line parameters (default)  --secman-url, --secman-*-scanner-id, ...
#   Proton Pass CLI                                  --env-file FILE   (pass:// references)
#   AWS Secrets Manager                              --secret-id ID [--region R]

secman_upload=0
secman_defer=0
secman_direct=0
secman_env_file=
secman_secret_id=
secman_region=
secman_cli_params=0

secman_usage_text() {
  cat <<'TEXT'

SecMan upload (off unless requested):
  --push-to-secman          upload atomic result snapshots to SecMan REST v1
  --defer-secman            queue the upload locally without contacting SecMan
                            (implies --push-to-secman; retry: secman-web-check delivery retry)
  --secman-direct           direct import (POST /api/integrations/v1/direct-runs): no scanner
                            registration or scanner IDs; needs an ADMIN or VULN token (only ADMIN
                            auto-creates unknown assets). Also allows --pqc-only uploads.
                            Needs --push-to-secman (or --defer-secman/--env-file/--secret-id).
                            Environment equivalent: SECMAN_DIRECT=1

Credentials -- choose ONE source:
  1. Environment or command-line parameters (default). Needs --push-to-secman.
       --secman-url URL                  HTTPS origin of SecMan (else SECMAN_URL)
       --secman-security-scanner-id ID   baseline WEB_SECURITY scanner (SECMAN_SECURITY_SCANNER_ID)
       --secman-extended-scanner-id ID   extended-check scanner       (SECMAN_EXTENDED_SCANNER_ID)
       --secman-visual-scanner-id ID     VISUAL scanner               (SECMAN_VISUAL_SCANNER_ID)
       --secman-scanner-id ID            single-mode fallback         (SECMAN_SCANNER_ID)
       --secman-username NAME            service user                 (SECMAN_USERNAME)
       --secman-password-file FILE       read the password from FILE  (SECMAN_PASSWORD)
     There is deliberately no --secman-password flag: argv is visible
     to every local user in `ps`. Use a 0600 file, or the environment variable.
  2. Proton Pass CLI:      --env-file FILE   file of pass://... references; implies upload
  3. AWS Secrets Manager:  --secret-id ID [--region REGION]; JSON secret; implies upload
     Do not combine the sources; command-line parameters are not mixed into 2 or 3.

Examples (scan-list.sh shown; scan-single.sh takes one TARGET instead of FILE):
  # Command-line parameters, password read from a file
  ./scripts/scan-list.sh --push-to-secman \
    --secman-url https://secman.example.org --secman-security-scanner-id 41 \
    --secman-username scanner-user --secman-password-file ~/.config/secman/password \
    targets.txt -- --fail-on none

  # Already exported SECMAN_* variables
  ./scripts/scan-list.sh --push-to-secman targets.txt -- --format json

  # Proton Pass (cp examples/secman-proton-pass.env .env; pass-cli login)
  ./scripts/scan-list.sh --env-file .env targets.txt -- --scan-mode both

  # AWS Secrets Manager (one JSON secret holding the SECMAN_* keys)
  ./scripts/scan-list.sh --secret-id prod/secman/web-check --region eu-central-1 \
    targets.txt -- --fail-on none

  # Direct import, no scanner IDs (user needs the ADMIN or VULN role)
  ./scripts/scan-list.sh --push-to-secman --secman-direct \
    --secman-url https://secman.example.org --secman-username scanner-user \
    --secman-password-file ~/.config/secman/password \
    targets.txt -- --pqc-only

  # Scan now, upload later
  ./scripts/scan-list.sh --defer-secman --secman-url https://secman.example.org targets.txt
  uv run --locked secman-web-check delivery retry

Details: docs/SECMAN.md. Unlisted scan options go after "--".
TEXT
}

secman_fail() {
  echo "error: $*" >&2
  exit 2
}

# secman_read_secret_file VAR FILE: export VAR from the first line of FILE.
secman_read_secret_file() {
  local variable=$1 file=$2 value
  [[ -f $file && -r $file ]] || secman_fail "secret file is not readable: $file"
  local mode
  mode=$(ls -ld "$file")
  [[ ${mode:4:6} == ------ ]] || secman_fail "secret file must not be readable by others (chmod 600): $file"
  IFS= read -r value <"$file" || [[ -n $value ]] || true
  [[ -n $value ]] || secman_fail "secret file is empty: $file"
  export "$variable=$value"
}

# secman_consume_option ARGS...: sets secman_consumed to the number of arguments
# used (0 when the first argument is not a SecMan option).
secman_consume_option() {
  secman_consumed=0
  local option=${1:-} variable=
  case $option in
    --push-to-secman) secman_upload=1 secman_consumed=1 ;;
    --defer-secman) secman_upload=1 secman_defer=1 secman_consumed=1 ;;
    --secman-direct) secman_direct=1 secman_consumed=1 ;;
    --env-file | --secret-id | --region | --secman-*)
      [[ $# -ge 2 && -n $2 ]] || secman_fail "$option requires a value"
      case $option in
        --env-file) secman_env_file=$2 ;;
        --secret-id) secman_secret_id=$2 ;;
        --region) secman_region=$2 ;;
        --secman-url) variable=SECMAN_URL ;;
        --secman-security-scanner-id) variable=SECMAN_SECURITY_SCANNER_ID ;;
        --secman-extended-scanner-id) variable=SECMAN_EXTENDED_SCANNER_ID ;;
        --secman-visual-scanner-id) variable=SECMAN_VISUAL_SCANNER_ID ;;
        --secman-scanner-id) variable=SECMAN_SCANNER_ID ;;
        --secman-username) variable=SECMAN_USERNAME ;;
        --secman-password-file) secman_read_secret_file SECMAN_PASSWORD "$2" ;;
        *) return 0 ;;
      esac
      if [[ -n $variable ]]; then
        export "$variable=$2"
      fi
      case $option in --env-file | --secret-id | --region) ;; *) secman_cli_params=1 ;; esac
      secman_consumed=2
      ;;
  esac
}

# secman_validate: cross-option checks; call once after parsing.
secman_validate() {
  if [[ -n $secman_env_file && -n $secman_secret_id ]]; then
    secman_fail "--env-file (Proton Pass) and --secret-id (AWS) are mutually exclusive"
  fi
  if [[ -n $secman_region && -z $secman_secret_id ]]; then
    secman_fail "--region requires --secret-id"
  fi
  if [[ -n $secman_env_file || -n $secman_secret_id ]]; then
    if ((secman_cli_params)); then
      secman_fail "--secman-* parameters cannot be combined with --env-file or --secret-id"
    fi
    secman_upload=1
  fi
  if ((secman_direct && !secman_upload)); then
    secman_fail "--secman-direct needs --push-to-secman (or --defer-secman)"
  fi
  if ((secman_cli_params && !secman_upload)); then
    secman_fail "--secman-* parameters need --push-to-secman (or --defer-secman)"
  fi
  if [[ -n $secman_env_file && ! -r $secman_env_file ]]; then
    secman_fail "Proton Pass env file is not readable: $secman_env_file"
  fi
}

# secman_exec SCAN_ARGS...: run `secman-web-check scan SCAN_ARGS` with the chosen source.
secman_exec() {
  local repo_dir
  repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
  local extra=()
  if [[ -n $secman_secret_id ]]; then
    # scan-with-aws-secrets.py always appends --push-to-secman itself.
    ((secman_defer)) && extra+=(--defer-secman)
    ((secman_direct)) && extra+=(--secman-direct)
    local aws=("$repo_dir/scripts/scan-with-aws-secrets.py" --secret-id "$secman_secret_id")
    [[ -n $secman_region ]] && aws+=(--region "$secman_region")
    exec "${aws[@]}" -- "$@" ${extra[@]+"${extra[@]}"}
  fi
  ((secman_upload)) && extra+=(--push-to-secman)
  ((secman_defer)) && extra+=(--defer-secman)
  ((secman_direct)) && extra+=(--secman-direct)
  if [[ -n $secman_env_file ]]; then
    local pass_cli="${SECMAN_PASS_CLI:-pass-cli}"
    command -v "$pass_cli" >/dev/null 2>&1 ||
      secman_fail "Proton Pass CLI not found: $pass_cli (set SECMAN_PASS_CLI to its path)"
    exec "$pass_cli" run --env-file "$secman_env_file" -- \
      uv run --locked --project "$repo_dir" secman-web-check scan "$@" ${extra[@]+"${extra[@]}"}
  fi
  exec uv run --locked --project "$repo_dir" secman-web-check scan "$@" ${extra[@]+"${extra[@]}"}
}
