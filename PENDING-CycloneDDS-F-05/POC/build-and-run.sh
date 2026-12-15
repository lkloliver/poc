#!/bin/sh
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
src=$(CDPATH= cd -- "$here/../../.." && pwd)
count=${1:-250000}

cmake -S "$here" -B "$here/build-release" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCYCLONEDDS_SOURCE="$src" \
  -DCYCLONEDDS_BUILD="$src/build-release"
cmake --build "$here/build-release" -j 4
"$here/build-release/wp2_defrag_growth" "$count"
