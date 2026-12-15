#!/bin/bash
# drun.sh <mode> [extra...] — simplified orchestrator (deterministic prefix).
set -u
H="$(cd "$(dirname "$0")" && pwd)"
MODE="$1"; shift || true
LOG=/tmp/d_${MODE}_run.log
pkill -x victim 2>/dev/null; pkill -x attack 2>/dev/null; sleep 1

VBIN=$H/target/release/victim; [ "${DBG:-0}" = "1" ] && VBIN=$H/target/debug/victim; ( ulimit -v 2097152; RUST_LOG=warn timeout 75 $VBIN 70 > "$LOG" 2>&1 & )
for i in $(seq 1 15); do grep -q VICTIM_UP "$LOG" 2>/dev/null && break; sleep 1; done
VPID=$(pgrep -x victim | head -1)
PORTS=$(ss -ulnp 2>/dev/null | grep "pid=$VPID" | grep -oE '0\.0\.0\.0:[0-9]+' | grep -oE '[0-9]+$' | grep -v '^29400$' | sort -n)
PU=$(echo "$PORTS" | head -1); PM=$(echo "$PORTS" | sed -n 2p)
echo "victim pid=$VPID user_port=$PU meta_port=$PM"

env PORT_USER=$PU PORT_META=$PM $H/target/release/attack "$MODE" "$@" > /tmp/d_${MODE}_att.log 2>&1 &
for i in $(seq 1 66); do pgrep -x attack >/dev/null || break; sleep 2; done
sleep 2
echo "=== attack output:"; tail -4 /tmp/d_${MODE}_att.log
echo "=== victim tail:"; grep -a TICK "$LOG" | tail -3
grep -aiE "panic|todo|overflow|divide" "$LOG" | head -4
pgrep -x victim >/dev/null && echo "victim ALIVE" || echo "victim DEAD (timeout or crash)"
pkill -x victim 2>/dev/null; pkill -x attack 2>/dev/null
