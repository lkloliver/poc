#!/bin/bash
set -uo pipefail
CASE=/opt/cnvd-demo/dsh-c005
cd /opt/cnvd-demo/dsh
export CI=1 FORCE_COLOR=1
/opt/cnvd-demo/dsh-node/bin/node node_modules/vitest/vitest.mjs run packages/experimental/liveshare/tests/viewer-access-policy.spec.ts -t "lets the reader manage the goal of every Session it can see, and no other" --reporter=verbose > "$CASE/logs/policy.log" 2>&1
rc=$?
echo "$rc" > "$CASE/policy.exit"
grep --color=always -E '✓|Test Files|Tests ' "$CASE/logs/policy.log" | tail -8
echo "vitest_exit=$rc"
exit "$rc"
