#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
SRC="$ROOT"
BUILD="$SRC/build-asan"
OUT="$ROOT/vuln-work/tools/wp4_security_pocs/bin"
OBJ="$BUILD/src/security/builtin_plugins/tests/CMakeFiles/cunit_security_plugins.dir"
CC=${CC:-/usr/bin/cc}

mkdir -p "$OUT"

INCLUDES="
-I$SRC/src/security/builtin_plugins/access_control/src
-I$SRC/src/security/builtin_plugins/cryptographic/src
-I$BUILD/src/include
-I$SRC/src/security/api/include
-I$BUILD/src/security/api/include
-I$SRC/src/core/ddsi/src
-I$SRC/src/core/ddsi/include
-I$SRC/src/core/cdr/include
-I$SRC/src/security/core/include
-I$SRC/src/ddsrt/include
-I$SRC/src/ddsrt/src
-I$BUILD/src/ddsrt/include
-I$BUILD/src/core
-I$BUILD/src/core/include
-I$SRC/src/core/ddsc/include
-I$SRC/src/security/openssl/include
-I$SRC/src/security/builtin_plugins/tests
-I$BUILD/src/security/builtin_plugins/tests
-I$BUILD/src/ucunit
-I$BUILD/src/ucunit/include
-I$SRC/src/ucunit/include
-I$SRC/src/security/builtin_plugins/include
-I$BUILD/src/security/builtin_plugins/access_control/include
-I$BUILD/src/security/builtin_plugins/cryptographic/include
-I/opt/homebrew/include
"

CFLAGS="-g -std=gnu2x -arch arm64 -fno-omit-frame-pointer -fsanitize=address -Wno-missing-field-initializers -Wno-unused-function"
LIBS="-L$BUILD/lib -Wl,-rpath,$BUILD/lib -lucunit -ldds_security_ac -ldds_security_crypto -lddsc -L/opt/homebrew/lib -lssl -lcrypto"

# shellcheck disable=SC2086
$CC $CFLAGS $INCLUDES \
  "$ROOT/vuln-work/tools/wp4_security_pocs/crypto_token_cleanup_poc.c" \
  "$OBJ/common/src/loader.c.o" $LIBS -o "$OUT/crypto_token_cleanup_poc"

# shellcheck disable=SC2086
$CC $CFLAGS $INCLUDES \
  "$ROOT/vuln-work/tools/wp4_security_pocs/access_control_release_poc.c" \
  "$OBJ/common/src/loader.c.o" $LIBS -o "$OUT/access_control_release_poc"

# shellcheck disable=SC2086
$CC $CFLAGS $INCLUDES \
  "$ROOT/vuln-work/tools/wp4_security_pocs/participant_token_leak_poc.c" \
  $LIBS -o "$OUT/participant_token_leak_poc"
