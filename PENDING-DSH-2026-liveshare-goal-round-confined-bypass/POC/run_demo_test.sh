#!/bin/bash
set -uo pipefail
CASE=/opt/cnvd-demo/dsh-c005
cd /opt/cnvd-demo/dsh
export CI=1 FORCE_COLOR=1
/opt/cnvd-demo/dsh-node/bin/node node_modules/vitest/vitest.mjs run packages/experimental/liveshare/tests/c005_recording.spec.ts -t "C-005 PROOF" --reporter=verbose > "$CASE/logs/demo.log" 2>&1
rc=$?
echo "$rc" > "$CASE/demo.exit"
grep --color=always -E 'C005_|✓|Test Files|Tests ' "$CASE/logs/demo.log" | tail -20
echo "vitest_exit=$rc"
exit "$rc"
