# PENDING: Cyclone DDS 0.10.0/11.0.1 — Invalid HEARTBEAT sequence numbers poison reliable-reader state (F-01)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/cyclone-vuln/disclosure/F-01-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | F-01 |
| Affected product | Cyclone DDS 0.10.0/11.0.1 |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

CycloneDDS validates RTPS HEARTBEAT and HEARTBEAT_FRAG submessages for ordering but not for range: a lastSN of 2^64-1 passes validation although the RTPS valid domain is [1, 2^63-1], and the library's own range-checking helper is never called from either validator. A single forged HEARTBEAT bearing the GUID of a writer the victim has matched then wraps the gap-end computation to zero: debug builds abort on the following assertion, while release builds permanently pin the proxy writer's monotonic high-water mark to UINT64_MAX.

## Reproduction

The full command transcript and expected-decision notes are in
`../../WP1/logs/seqno-repro.txt`. The PoC source is
`poc/wp1_seqno_poc.c` and reuses Cyclone DDS's existing receive-packet fixture.

From the repository root:

```sh
cmake -S vuln-work/tools -B vuln-work/tools/build-debug \
  -DCMAKE_BUILD_TYPE=Debug \
  -DCYCLONEDDS_SOURCE="$PWD" \
  -DCYCLONEDDS_BUILD="$PWD/build-clean"
cmake --build vuln-work/tools/build-debug -j8

CYCLONEDDS_URI="file://$PWD/vuln-work/config/loopback.xml" \
  vuln-work/tools/build-debug/wp1_seqno_poc heartbeat
```

Expected result: abort at `ddsi_receive.c:1327`.

For the Release state and ACKNACK differential, build the Release library and
PoC exactly as recorded in `seqno-repro.txt`, then run modes `heartbeat`,
`heartbeatfrag`, and `control`. With `POC_TRACE=1`, compare the emitted ACKNACK
lines.

The fixture sets DDSI deaf/mute and passes packets in process. Any generated
ACKNACK is logged as dropped; no packet is transmitted outside loopback.

### Linux re-verification (2026-11-04)

Reproduced end to end on Linux (Ubuntu 24.04, GCC 13.3) against the 11.0.1
release tree at /root/CycloneDDS/cyclonedds. All five observations match the
archived macOS evidence: debug heartbeat aborts on the `gap_end_seq >=
firstseq` assertion (exit 134; this release tarball carries the assertion at
ddsi_receive.c:1325, two lines below the e54e991f baseline's :1327), debug
heartbeatfrag poisons last_seq 1 -> UINT64_MAX with no recovery after HB(2),
debug control advances 1 -> 2, release runs exit 0 with the same poisoning,
and the POC_TRACE differential emits `F#1:1/1:1` (control) versus
`F#1:1/0:` (poisoned).

Four adaptations were needed for Linux and for the release-tarball drift;
they are applied in the working copy at /root/CycloneDDS/cyclonedds/vuln-work
(the corpus copy stays untouched):

1. tools/CMakeLists.txt: link `libddsc.so`/`libucunit.so` instead of `.dylib`;
2. tools/CMakeLists.txt: add generated-header include dirs
   `${CYCLONEDDS_BUILD}/src/core/ddsc/include` and
   `${CYCLONEDDS_BUILD}/src/ddsrt/ddsrt-internal/include`;
3. config/loopback.xml: interface name `lo` instead of `lo0`;
4. wp1_seqno_poc.c (two fields renamed between e54e991f and the 11.0.1
   tarball): `gv.data_conn_uc[0]` and `gv.xmit_conns_meta[0]`.

### Demo modes for consequence demonstration (2026-11-05)

The PoC gained two modes that show the end-to-end consequence at application
level. Both drive the same scenario (writer published sample 1, the packet was
lost, the reliable reader must NACK to recover, the writer retransmits only
when NACKed):

- `demo-control`: the NACK is emitted (F#1:1/1:1), the retransmitted DATA is
  delivered (the fixture prints `Yay! 12 bytes`), the reader history flag
  `stored` ends true.
- `demo`: one spoofed heartbeat with lastSN=2^64-1 between the advertisement
  and the recovery window; the subsequent responses become empty ACKs
  (F#2:1/0: and F#3:1/0: after the legitimate re-advertisement), no
  retransmission happens, `stored` ends false, no error is surfaced.

Verified deterministic (two runs per branch) on the Release build. Note for
grep: the acknack counter increments per response, so match `F#` not `F#1`.
The recording storyboard lives in `recording-script.md` in this directory.

PoC narrative prints ([DEMO]/STATE/INJECT lines) were localized to Chinese on
2026-11-05 for the recording (fields like last_seq stay English to match the
report tables); library-origin evidence lines (acknack trace, nackmap warning,
assertion text) remain verbatim English.

A two-terminal live variant (`demo-live` plus `vuln-work/tools/attacker.sh`)
was added on 2026-11-05 for recordings: the victim PoC blocks on a FIFO
(/tmp/f01-attacker.cmd) and the attacker console sends advertise / attack /
readvertise / retransmit / status / quit commands, making the attack moment
explicit. Both choreographies (attack line and normal-recovery line) verified.

The live FIFO demo gained `coldattack` on 2026-11-06: it injects the poisoned
heartbeat as the proxy writer's first heartbeat, which is the exact condition
for the Debug assertion. Verified: fresh Debug victim + coldattack aborts with
exit 134 at ddsi_receive.c:1325; the same command on a Release victim poisons
silently (last_seq=UINT64_MAX, exit 0); running coldattack after any prior
heartbeat prints a guard warning and is refused.

## Files

| File | Purpose |
|---|---|
| `CVE-request.md` | Copy of the CVE application form |
| `POC/evidence/repro-linux-20261031.txt` | evidence / output |
| `POC/evidence/seqno-debug-heartbeat.txt` | evidence / output |
| `POC/evidence/seqno-debug-heartbeatfrag.txt` | evidence / output |
| `POC/evidence/seqno-release-control-acktrace.txt` | evidence / output |
| `POC/evidence/seqno-release-heartbeat.txt` | evidence / output |
| `POC/evidence/seqno-release-heartbeatfrag-acktrace.txt` | evidence / output |
| `POC/evidence/seqno-release-heartbeatfrag.txt` | evidence / output |
| `POC/poc/wp1_seqno_poc.c` | PoC source |
| `POC/loopback.xml` | configuration |
