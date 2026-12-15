#!/bin/sh
set -eu

repo=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
build=${BUILD_DIR:-"$repo/build-clean"}
out="$repo/vuln-work/tools/wp2_proxy_growth/proxy_growth"

cc -g -std=gnu2x -arch arm64 -Wall -Wextra -Wconversion -Wunused \
  -Wstrict-prototypes -Wshadow -Wmissing-prototypes -fno-common \
  -I"$repo/src/core/ddsc/src" \
  -I"$repo/src/core/ddsi/include" \
  -I"$repo/src/core/ddsi/src" \
  -I"$repo/src/core/cdr/include" \
  -I"$repo/src/security/api/include" \
  -I"$build/src/security/api/include" \
  -I"$build/src/core" \
  -I"$build/src/core/include" \
  -I"$repo/src/core/ddsc/include" \
  -I"$repo/src/ddsrt/include" \
  -I"$repo/src/ddsrt/src" \
  -I"$build/src/ddsrt/include" \
  "$repo/vuln-work/tools/wp2_proxy_growth/proxy_growth.c" \
  -L"$build/lib" -Wl,-rpath,"$build/lib" -lddsc \
  -o "$out"

exec "$out" "${1:-5000}" "${2:-500}" "${3:-12}"
