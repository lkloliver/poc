#!/bin/sh
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
src=$(CDPATH= cd -- "$here/../../.." && pwd)
count=${1:-50000}

cmake -S "$here" -B "$here/build-asan" \
  -DCMAKE_BUILD_TYPE=Debug \
  -DENABLE_ASAN=ON \
  -DCYCLONEDDS_SOURCE="$src" \
  -DCYCLONEDDS_BUILD="$src/build-asan"
cmake --build "$here/build-asan" -j 4
ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 \
  "$here/build-asan/wp2_defrag_growth" "$count"
