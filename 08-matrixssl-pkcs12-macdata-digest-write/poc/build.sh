#!/bin/bash
# Build MatrixSSL 4.7.0-open with AddressSanitizer and the example client of the source tree,
# and, when mx_probe.c is present next to this script, the probe program.
# A copy of the source tree is built; the original is not touched.
#
#   usage: build.sh <matrixssl-src-dir> <work-dir>
#
# Results: <work-dir>/src (the built copy), <work-dir>/client, <work-dir>/build.log,
#          and <work-dir>/mx_probe when the probe was built
SRC=$(cd "$1" && pwd) || exit 1
W=$2
HERE=$(cd "$(dirname "$0")" && pwd)
ASAN="-fsanitize=address -fno-omit-frame-pointer -g -O1"
mkdir -p "$W"
if [ ! -f "$W/.built" ]; then
    rm -rf "$W/src"
    cp -r "$SRC" "$W/src" || exit 1
    ( cd "$W/src" && make clean > /dev/null 2>&1
      make -j"$(nproc)" CC=clang EXTRA_CFLAGS="$ASAN" ) > "$W/build.log" 2>&1
    ls "$W/src/matrixssl/libssl_s.a" "$W/src/crypto/libcrypt_s.a" "$W/src/core/libcore_s.a" > /dev/null 2>&1 || { echo "library build failed, see $W/build.log"; exit 1; }
    touch "$W/.built"
fi
INC="-I$W/src $(find "$W/src" -maxdepth 4 -name '*.h' -not -path '*/test/*' -not -path '*/apps/*' -not -path '*/configs/*' -printf ' -I%h\n' | sort -u | tr '\n' ' ')"
LIBS="$W/src/matrixssl/libssl_s.a $W/src/crypto/libcrypt_s.a $W/src/core/libcore_s.a"
if [ ! -f "$W/src/apps/ssl/client" ]; then
    # the apps are not linked when a sanitizer runtime is missing from the link line; link the example client by hand
    ( cd "$W/src/apps/ssl" && clang $ASAN -I. -I"$W/src/apps/common" $INC -DCIPHER_OPTION=ID_RSA -c client.c http.c XGetopt.c \
        && clang $ASAN -o client client.o http.o XGetopt.o "$W/src/apps/common/client_common_s.a" $LIBS -lpthread -lm ) >> "$W/build.log" 2>&1 \
        || { echo "example client build failed, see $W/build.log"; exit 1; }
fi
if [ -f "$HERE/mx_probe.c" ]; then      # the parser packages bring the probe; the TLS packages use the example client only
    clang $ASAN -maes $INC "$HERE/mx_probe.c" $LIBS -lpthread -lm -o "$W/mx_probe" 2>> "$W/build.log" || { echo "probe build failed, see $W/build.log"; exit 1; }
fi
cp "$W/src/apps/ssl/client" "$W/client"
echo "built: $W/mx_probe, $W/client"
