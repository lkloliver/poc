# PENDING: Invalid HEARTBEAT sequence numbers poison reliable-reader state (F-01) — Vulnerability Details

Cyclone DDS 0.10.0/11.0.1. Application form: `new_vul/cyclone-vuln/disclosure/F-01-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

Cyclone DDS accepts RTPS `HEARTBEAT.lastSN` and
`HEARTBEAT_FRAG.writerSN` values above the protocol/implementation maximum
`2^63-1`. In a domain without DDS Security, a network peer that can address an
already discovered reliable proxy writer can spoof that writer's GUID and send
the invalid submessage.

On Debug builds, a first HEARTBEAT with `lastSN=UINT64_MAX` wraps
`lastseq + 1` to zero and terminates the process at an assertion. On Release
builds, HEARTBEAT and HEARTBEAT_FRAG set the proxy writer's monotonic
`last_seq` to `UINT64_MAX`. A later well-formed heartbeat cannot lower it. The
same wrap in ACKNACK bitmap construction then turns a required NACK into an
empty ACK, preventing reliable recovery for that proxy-writer session.

No memory corruption was observed or is claimed.

## Root cause

- `validate_Heartbeat` in `src/core/ddsi/src/ddsi_receive.c:265` converts
  `firstSN` and `lastSN` with unchecked `ddsi_from_seqno` and checks only
  positivity/order.
- `validate_HeartbeatFrag` at line 286 checks only that the converted value is
  positive.
- `ddsi_validating_from_seqno` in `ddsi__misc.h:28` already expresses the wire
  invariant: valid sequence numbers are `1..2^63-1`.
- `handle_Heartbeat` computes `lastseq + 1` for the first heartbeat and asserts
  it did not become lower than `firstseq` (`ddsi_receive.c:1318-1328`).
- HEARTBEAT and HEARTBEAT_FRAG monotonically copy the accepted value to
  `pwr->last_seq` (`ddsi_receive.c:1331-1334`, `1483-1486`).
- `ddsi_reorder_nackmap` computes `maxseq + 1`; after wrap it clamps to
  `base - 1` and emits a zero-length bitmap (`ddsi_radmin.c:2403-2423`).

## Reachability and impact

The PoC creates the supported state required by the handlers: a discovered
proxy writer matched to a local RELIABLE reader. It then injects the complete
wire submessage through `ddsi_handle_rtps_message`. The clear-text attack is
rejected for endpoints protected by DDS Security; it applies to ordinary
non-secure DDS domains.

The attacker needs the remote writer GUID/prefix, which discovery traffic
normally exposes on the local DDS network. The failure is therefore scoped to
an adjacent DDS peer that can spoof a discovered writer, not an arbitrary
local API caller.

- Debug: process-wide assertion DoS.
- Release: persistent per-proxy-writer reliability-state corruption until that
  proxy writer is destroyed/recreated; missing data is incorrectly ACKed.

Suggested severity: medium availability/integrity-of-delivery issue. This is
not a confidentiality or memory-safety finding.

## Version assessment

- 11.0.1 (`e54e991f`): dynamically confirmed.
- 0.10.5 (`2cdd114c`): the same HEARTBEAT and HEARTBEAT_FRAG validator shapes
  are present; impact is inferred from shared reliability logic, not separately
  dynamically reproduced.
- `master` at `3a552631`: the same missing range validation is present.

## Evidence

- Debug assertion: `evidence/seqno-debug-heartbeat.txt`
- HEARTBEAT_FRAG state transition: `evidence/seqno-debug-heartbeatfrag.txt`
- Release state poisoning: `evidence/seqno-release-heartbeat.txt` and
  `evidence/seqno-release-heartbeatfrag.txt`
- ACKNACK differential: `evidence/seqno-release-control-acktrace.txt` versus
  `evidence/seqno-release-heartbeatfrag-acktrace.txt`

The control trace contains `F#1:1/1:1`; the poisoned trace contains
`F#1:1/0:`.
