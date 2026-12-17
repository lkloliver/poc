#!/bin/bash
# Crash in the CRL parser when a revoked-certificate entry overruns its declared length
#   MATRIXSSL_SRC=/path/to/matrixssl-4.7.0-open ./repro.sh
#   WORK=<dir>   optional build directory (default /tmp/mx-poc-24)
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
: "${MATRIXSSL_SRC:?set MATRIXSSL_SRC to the MatrixSSL 4.7.0-open source tree}"
WORK=${WORK:-/tmp/mx-poc-24}
"$HERE/build.sh" "$MATRIXSSL_SRC" "$WORK" > /dev/null || { echo "build failed, see $WORK/build.log"; exit 1; }
show() { # the probe output and the sanitizer report, reduced to stable lines
        grep -E ' -> |ERROR: AddressSanitizer|^(READ|WRITE) of size|is located|is a wild pointer|The signal is caused by|digest. \(line|^    #[0-9]+ 0x[0-9a-f]+ in |returned without' \
           | sed "s/^==[0-9]*==//; s/ on address 0x[0-9a-f]* at pc .*//; s/ on unknown address 0x[0-9a-f]* (pc .*//; s/ at 0x[0-9a-f]* thread T0//; s/^0x[0-9a-f]* is located/is located/; s/^Address 0x[0-9a-f]* is located/is located/; s/ \[0x[0-9a-f]*,0x[0-9a-f]*)//; s/^Address 0x[0-9a-f]* is a wild pointer inside of access range of size 0x[0-9a-f]*\./Address is a wild pointer/; s#$WORK/src/##g; s# ($WORK/# (#g; s#/tmp/mx-poc-24/##g; s/ (BuildId: [0-9a-f]*)//; s#+0x[0-9a-f]*##; s#/.*/mx_probe\.c#mx_probe.c#; s/^    \(#[0-9]*\) 0x[0-9a-f]* in /    \1 /" \
           | awk '/is located|wild pointer/ { done = 1 } /^    #[0-9]+ / { if (done || $2 == "main" || $2 ~ /^__/ || /asan_interceptors|\(mx_probe\)/) next; if (++n > 3) next; sub(/#[0-9]+/, "#" n - 1) } !seen[$0]++'; }
echo "== control: crl_revoked_ok.der"
ASAN_OPTIONS=detect_leaks=0 "$WORK/mx_probe" crl $HERE/crl_revoked_ok.der 2>&1 | show
echo
echo "== crl_revoked_wrap_loop.der"
ASAN_OPTIONS=detect_leaks=0 "$WORK/mx_probe" crl $HERE/crl_revoked_wrap_loop.der 2>&1 | show
echo
echo "== crl_revoked_wrap_ext.der"
ASAN_OPTIONS=detect_leaks=0 "$WORK/mx_probe" crl $HERE/crl_revoked_wrap_ext.der 2>&1 | show
echo

