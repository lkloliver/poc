#!/bin/sh
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
BIN="$ROOT/vuln-work/tools/wp4_security_pocs/bin"
LOG="$ROOT/vuln-work/WP4/logs"
ASAN_OPTIONS_VALUE="abort_on_error=1:detect_leaks=0"

mkdir -p "$LOG"

run_one()
{
  name=$1
  shift
  output="$LOG/security-$name.txt"
  (
    printf 'cwd=%s\n' "$ROOT"
    printf 'command=ASAN_OPTIONS=%s' "$ASAN_OPTIONS_VALUE"
    printf ' %s' "$@"
    printf '\n'
    ASAN_OPTIONS="$ASAN_OPTIONS_VALUE" "$@"
    rc=$?
    printf 'exit_code=%d\n' "$rc"
    exit "$rc"
  ) >"$output" 2>&1
  rc=$?
  printf '%s exit=%d log=%s\n' "$name" "$rc" "$output"
  return 0
}

run_one crypto-control "$BIN/crypto_token_cleanup_poc" control
run_one crypto-trigger "$BIN/crypto_token_cleanup_poc" trigger
run_one access-control "$BIN/access_control_release_poc" control
run_one access-trigger "$BIN/access_control_release_poc" trigger
run_one participant-token-valid "$BIN/participant_token_leak_poc" valid 10000
run_one participant-token-early "$BIN/participant_token_leak_poc" early 10000
run_one participant-token-partial "$BIN/participant_token_leak_poc" partial 10000
