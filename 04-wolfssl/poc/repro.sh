#!/usr/bin/env bash
# repro.sh -- one-entry-point reproduction of the wolfSSL name-constraint defect
# (malformed iPAddress / URI / dNSName / rfc822 constraint bases are parsed and
# stored but can never match, so an excludedSubtrees constraint is silently
# bypassed and a permittedSubtrees constraint rejects names it was meant to
# cover).  See README for the cell definitions.
#
# Usage:   WOLFSSL_SRC=/path/to/wolfssl-v5.9.4-stable ./repro.sh
# Env:     WOLFSSL_SRC  path to a wolfSSL source tree (v5.9.4-stable); required.
#          JOBS         parallel make jobs (default 8)
#
# What it does:
#   1. copies WOLFSSL_SRC twice under ./build and builds
#        build/a_default   ./configure                (default build)
#        build/b_openssl   ./configure --enable-opensslextra (compat layer)
#      (skipped when the tree is already built there)
#   2. compiles poc.c against each build (rpath-pinned, no install, no LD_LIBRARY_PATH needed)
#   3. runs the API cells: native layer on both builds, compat layer on b_openssl
#   4. runs the TLS cells with the stock examples/server + examples/client of each build
#   5. prints a summary table; exit 0 iff every defect cell shows "accept"/"handshake
#      completed" and every control cell behaves as stated.
#
# Only loopback is used; the script kills only the server PIDs it started itself.
set -u

SRC="${WOLFSSL_SRC:?set WOLFSSL_SRC to a wolfSSL v5.9.4-stable source tree}"
JOBS="${JOBS:-8}"
ROOT="$(cd "$(dirname "$0")" && pwd -P)"
B="$ROOT/build"
CERTS="$ROOT/certs"
PORT=19901                       # TLS ports 19901.. ; loopback only
WORK="$B/run"
mkdir -p "$WORK"

die() { echo "FATAL: $*" >&2; exit 2; }

[ -f "$SRC/configure" ] || die "WOLFSSL_SRC=$SRC has no configure script"
[ -f "$SRC/wolfcrypt/src/asn.c" ] || die "WOLFSSL_SRC=$SRC does not look like a wolfSSL source tree"

# ---------------------------------------------------------------- header info
echo "=== environment ==="
echo "date: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "host: $(uname -sr) $(uname -m)"
gcc --version | head -1
echo "wolfSSL source (WOLFSSL_SRC): $SRC"
grep -m1 'define LIBWOLFSSL_VERSION_STRING' "$SRC/wolfssl/version.h" 2>/dev/null || true
echo

# ------------------------------------------------------------- cert material
if [ ! -f "$CERTS/E1/root.pem" ]; then
    echo "certs/ missing -> regenerating with gen.py"
    ( cd "$ROOT" && python3 -I gen.py "$CERTS" ) || die "gen.py failed"
fi

# ------------------------------------------------------------------- builds
build_tree() {                                   # build_tree <name> <extra configure flags...>
    local name="$1"; shift
    local tree="$B/$name/wolfssl-src"
    if [ ! -f "$tree/src/.libs/libwolfssl.so" ]; then
        echo "=== building $name: ./configure $* ==="
        rm -rf "$B/$name"
        mkdir -p "$B/$name"
        cp -a "$SRC" "$tree" || die "copy of source tree failed"
        ( cd "$tree" || exit 2
          ./configure "$@" > "$B/$name/configure.log" 2>&1 || { tail -30 "$B/$name/configure.log"; die "configure $name failed"; }
          make -j"$JOBS" > "$B/$name/make.log" 2>&1 || { tail -30 "$B/$name/make.log"; die "make $name failed"; }
        ) || exit 2
    else
        echo "=== $name already built, reusing ($tree) ==="
    fi
    echo "configure flags used: $(grep -m1 'configure flags' "$B/$name/configure.log" 2>/dev/null || echo n/a)"
    echo "options.h: IGNORE_NAME_CONSTRAINTS defined: $(grep -c 'define IGNORE_NAME_CONSTRAINTS' "$tree/wolfssl/options.h") (0 = name constraints compiled in)"
    echo "options.h: OPENSSL_EXTRA defined:          $(grep -c '^#define OPENSSL_EXTRA' "$tree/wolfssl/options.h") (1 = compat layer present)"
    echo
}

build_tree a_default
build_tree b_openssl --enable-opensslextra

TA="$B/a_default/wolfssl-src"
TB="$B/b_openssl/wolfssl-src"

cc -O1 -g -I"$TA" -L"$TA/src/.libs" -Wl,-rpath,"$TA/src/.libs" \
   "$ROOT/poc.c" -lwolfssl -o "$WORK/poc_a" || die "poc compile (default) failed"
cc -O1 -g -I"$TB" -L"$TB/src/.libs" -Wl,-rpath,"$TB/src/.libs" \
   "$ROOT/poc.c" -lwolfssl -o "$WORK/poc_b" || die "poc compile (opensslextra) failed"

# --------------------------------------------------------------- API cells
API_CELLS="E1 E2 E3 E4 E5 P1 X1 X2 X3 X3b X0 X0d C0"
declare -A RES                       # RES["cell,column"]

verdict_of() {                       # verdict_of <run-output-file> -> normalized cell value
    grep '^POC ' "$1" | head -1 | sed 's/.*verdict=//; s/ err=.*//'
}

for c in $API_CELLS; do
    echo "  cell $c API:"
    "$WORK/poc_a" native "$CERTS/$c" > "$WORK/api.out" 2>&1
    sed 's/^/    raw a-native: /' "$WORK/api.out"
    RES["$c,a-native"]="$(verdict_of "$WORK/api.out")"
    "$WORK/poc_b" native "$CERTS/$c" > "$WORK/api.out" 2>&1
    sed 's/^/    raw b-native: /' "$WORK/api.out"
    RES["$c,b-native"]="$(verdict_of "$WORK/api.out")"
    "$WORK/poc_b" compat "$CERTS/$c" > "$WORK/api.out" 2>&1
    sed 's/^/    raw b-compat: /' "$WORK/api.out"
    RES["$c,b-compat"]="$(verdict_of "$WORK/api.out")"
done

# --------------------------------------------------------------- TLS cells
TLS_CELLS="E1 E2 E3 E4 C0"
TLS_CLI_OUT=                         # set by tls_run, read by the caller
tls_run() {                          # tls_run <tree> <cell>  (uses and advances $PORT)
    local tree="$1" cell="$2"
    local port=$PORT; PORT=$((PORT+1))
    TLS_CLI_OUT="$WORK/tls_${cell}_$port.out"
    local cli_out="$TLS_CLI_OUT"
    ( cd "$tree/examples/server" || exit 2
      timeout 20 env LD_LIBRARY_PATH="$tree/src/.libs" \
          ./server -p "$port" -c "$CERTS/$cell/server.pem" -k "$CERTS/key-leaf.pem" \
          > "$WORK/tls_srv_$port.out" 2>&1 ) &
    local spid=$!
    sleep 1
    ( cd "$tree/examples/client" || exit 2
      timeout 15 env LD_LIBRARY_PATH="$tree/src/.libs" \
          ./client -h 127.0.0.1 -p "$port" -A "$CERTS/$cell/root.pem" > "$cli_out" 2>&1 )
    local crc=$?
    kill "$spid" 2>/dev/null
    wait "$spid" 2>/dev/null
    if [ "$crc" -eq 0 ] && grep -q "I hear you fa shizzle" "$cli_out"; then
        echo "handshake-completed"
    else
        local ecode
        ecode=$(grep -o 'wolfSSL_connect error -[0-9]*' "$cli_out" | head -1)
        if [ -n "$ecode" ]; then
            echo "handshake-rejected(${ecode#wolfSSL_connect })"
        else
            echo "other(rc=$crc)"
        fi
    fi
}

tls_raw() {                          # tls_raw -> key lines of the last client output
    grep -E 'SSL version is|I hear you|wolfSSL_connect error' "$TLS_CLI_OUT" 2>/dev/null | head -3 | tr '\n' ' '
    echo
}

for c in $TLS_CELLS; do
    echo "  cell $c TLS:"
    RES["$c,tls-a"]="$(tls_run "$TA" "$c")"
    echo "    raw tls-a client: $(tls_raw)"
    RES["$c,tls-b"]="$(tls_run "$TB" "$c")"
    echo "    raw tls-b client: $(tls_raw)"
done

# ------------------------------------------------------------------- table
echo "=== summary (defect cell = 'accept'/'handshake-completed'; control cell as stated) ==="
printf "%-5s %-14.14s %-14.14s %-30.30s %-30.30s %-30.30s\n" cell native-a native-b compat-b tls-a tls-b
for c in $API_CELLS; do
    printf "%-5s %-14.14s %-14.14s %-30.30s %-30.30s %-30.30s\n" "$c" \
        "${RES[$c,a-native]:-MISSING}" "${RES[$c,b-native]:-MISSING}" "${RES[$c,b-compat]:-MISSING}" "-" "-"
done
for c in $TLS_CELLS; do
    printf "%-5s %-14.14s %-14.14s %-30.30s %-30.30s %-30.30s\n" "$c" "-" "-" "-" \
        "${RES[$c,tls-a]:-MISSING}" "${RES[$c,tls-b]:-MISSING}"
done
echo
echo "per-run raw verdict lines and client outputs are under $WORK"

# ------------------------------------------------------- expectation check
# defect: malformed base -> wolfSSL accepts the path / completes the handshake
# control: well-formed base -> reject with ASN_NAME_INVALID_E (-198); C0 passes
fail=0
expect() {                          # expect <cell,column> <regex> <what>
    local v="${RES[$1]:-}"; local re="$2"
    if ! echo "$v" | grep -q "$re"; then
        echo "MISMATCH: $1 = '$v' (expected $3)"; fail=1
    fi
}
for col in a-native b-native; do
    expect "E1,$col"  "reject rc=-198"  "reject -198 (well-formed 8B base)"
    expect "E2,$col"  "^accept"         "accept (5B base silently dropped)"
    expect "E3,$col"  "^accept"         "accept (16B base silently dropped)"
    expect "E4,$col"  "^accept"         "accept (4B bare-address base silently dropped)"
    expect "E5,$col"  "reject rc=-198"  "reject -198 (well-formed base alongside malformed still enforced)"
    expect "P1,$col"  "reject rc=-198"  "reject -198 (permitted 5B base -> matching name rejected too)"
    expect "X1,$col"  "^accept"         "accept (URI base with port silently dropped)"
    expect "X2,$col"  "^accept"         "accept (dNSName base with port silently dropped)"
    expect "X3,$col"  "^accept"         "accept (rfc822 base '@example.com' silently dropped)"
    expect "X3b,$col" "^accept"         "accept (rfc822 base with port silently dropped)"
    expect "X0,$col"  "reject rc=-198"  "reject -198 (well-formed URI base)"
    expect "X0d,$col" "reject rc=-198"  "reject -198 (well-formed dNSName base)"
    expect "C0,$col"  "^accept"         "accept (no overlap with the constraint)"
done
# compat layer: X509_verify_cert returns 0 on failure; the internal -198 shows up in
# X509_STORE_CTX_get_error (printed as internal_err=-198 on the verdict line)
for col in b-compat; do
    expect "E1,$col"  'reject rc=0 internal_err=-198'  "reject, get_error -198 (well-formed 8B base)"
    expect "E2,$col"  "^accept"         "accept (5B base silently dropped)"
    expect "E3,$col"  "^accept"         "accept (16B base silently dropped)"
    expect "E4,$col"  "^accept"         "accept (4B bare-address base silently dropped)"
    expect "E5,$col"  'reject rc=0 internal_err=-198'  "reject, get_error -198 (valid base still enforced)"
    expect "P1,$col"  'reject rc=0 internal_err=-198'  "reject, get_error -198 (permitted 5B base)"
    expect "X1,$col"  "^accept"         "accept (URI base with port silently dropped)"
    expect "X2,$col"  "^accept"         "accept (dNSName base with port silently dropped)"
    expect "X3,$col"  "^accept"         "accept (rfc822 base '@example.com' silently dropped)"
    expect "X3b,$col" "^accept"         "accept (rfc822 base with port silently dropped)"
    expect "X0,$col"  'reject rc=0 internal_err=-198'  "reject, get_error -198 (well-formed URI base)"
    expect "X0d,$col" 'reject rc=0 internal_err=-198'  "reject, get_error -198 (well-formed dNSName base)"
    expect "C0,$col"  "^accept"         "accept (no overlap with the constraint)"
done
for col in tls-a tls-b; do
    expect "E1,$col"  "handshake-rejected"  "handshake rejected (-198)"
    expect "E2,$col"  "^handshake-completed" "handshake completed (5B base bypassed)"
    expect "E3,$col"  "^handshake-completed" "handshake completed (16B base bypassed)"
    expect "E4,$col"  "^handshake-completed" "handshake completed (4B base bypassed)"
    expect "C0,$col"  "^handshake-completed" "handshake completed (control)"
done

if [ "$fail" -eq 0 ]; then
    echo "RESULT: all expectations met (defect reproduced in every column, controls behave)"
    exit 0
else
    echo "RESULT: MISMATCHES above"
    exit 1
fi
