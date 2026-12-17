#!/bin/bash
# Build Mbed TLS 4.3.0 with AddressSanitizer, then the probe program mb_careq_poc.
# The build is out of source; the source tree is not modified.
#
#   usage: build.sh <mbedtls-src-dir> <work-dir>
#
# Results: <work-dir>/build (the CMake build), <work-dir>/mb_careq_poc, <work-dir>/build.log
SRC=$(cd "$1" && pwd) || exit 1
W=$2
HERE=$(cd "$(dirname "$0")" && pwd)
ASAN="-fsanitize=address -fno-omit-frame-pointer -g -O1"
mkdir -p "$W"
if [ ! -f "$W/.built" ]; then
    rm -rf "$W/build"
    cmake -S "$SRC" -B "$W/build" -DCMAKE_C_COMPILER=clang -DCMAKE_C_FLAGS="$ASAN" \
          -DENABLE_TESTING=OFF -DENABLE_PROGRAMS=OFF -DGEN_FILES=OFF > "$W/build.log" 2>&1 \
        || { echo "cmake failed, see $W/build.log"; tail -20 "$W/build.log"; exit 1; }
    cmake --build "$W/build" -j"$(nproc)" >> "$W/build.log" 2>&1 \
        || { echo "library build failed, see $W/build.log"; tail -20 "$W/build.log"; exit 1; }
    touch "$W/.built"
fi
FLAGS="$W/build/library/CMakeFiles/mbedtls.dir/flags.make"
DEFS=$(grep '^C_DEFINES' "$FLAGS" | sed 's/C_DEFINES = //')
INCS=$(grep '^C_INCLUDES' "$FLAGS" | sed 's/C_INCLUDES = //')
# the input buffer size is an internal constant of the library: ask a program compiled like the library
clang $DEFS $INCS -I"$W/build/include" -I"$SRC/library" -I"$SRC/tf-psa-crypto" -I"$SRC/tf-psa-crypto/library" \
    "$HERE/buf_len.c" -o "$W/buf_len" 2>> "$W/build.log" \
    || { echo "geometry program build failed, see $W/build.log"; tail -20 "$W/build.log"; exit 1; }
"$W/buf_len" > "$W/mb_geometry.h"
clang $ASAN -DMBEDTLS_ALLOW_PRIVATE_ACCESS $INCS -I"$W/build/include" -I"$W" "$HERE/mb_careq_poc.c" \
    "$W/build/library/libmbedtls.a" "$W/build/library/libmbedx509.a" \
    "$W/build/tf-psa-crypto/core/libtfpsacrypto.a" -o "$W/mb_careq_poc" 2>> "$W/build.log" \
    || { echo "probe build failed, see $W/build.log"; tail -20 "$W/build.log"; exit 1; }
echo "built: $W/mb_careq_poc"
