# SUB-WOLFSSL working notes

T0=1797186814 DEADLINE=1797197614 (last update: 1797187586, ~2h47m left)
NOTE: agent was accidentally stopped at 1797187145 and resumed at 1797187586; no processes leaked, /usr/local was cleaned.

## Environment facts
- gcc 13.3.0 (Ubuntu 24.04), x86_64, 64 cores, Linux 5.14.0-1059-oem
- python3 cryptography 41.0.7, asn1crypto not needed finally (pure cryptography + hand DER), gdb present
- wolfSSL v5.9.4-stable source: tag v5.9.4-stable, commit 3c5eead44904df64e6a5a1f4ebdce377d35a849a (2026-09-25)
  Read-only original: /root/DC_260522/tools/wolfssl/build/wolfssl-v5.9.4-stable (untouched)
- My two built trees (configure + make -j32 + make, make install was UNINSTALLED from /usr/local; we link in-tree):
  /tmp/manual_hunt2/sub/wolfssl/build/a_default  ./configure                  (default)
  /tmp/manual_hunt2/sub/wolfssl/build/b_openssl  ./configure --enable-opensslextra
- IGNORE_NAME_CONSTRAINTS NOT defined in either options.h -> name-constraint code active in default build.
- Master snapshot for cross-check: /tmp/manual_hunt2/latest/install/wolfssl-master-1213 (opensslextra),
  source /tmp/manual_hunt2/latest/dl/wolfssl-master/x/wolfssl-master (no .git; master.tar.gz 2026-12-13 10:30,
  sha256 92c44aa09bdafc3d8dd49ccb972c43b878399af676d593ef30c0238b4f54a3fd; head at fetch time was 7d70cbd83f6b4ee7e23bdc0b0dada1219cfbbeb9 2026-12-12T20:42Z)
- poc binaries: work/poc_a (default), work/poc_b (opensslextra), work/poc_master (master install)
- stock examples: <tree>/examples/server/server, <tree>/examples/client/client (client is a libtool wrapper; real
  binary <tree>/examples/client/.libs/client for gdb); run with LD_LIBRARY_PATH=<tree>/src/.libs

## API results (poc <mode> <cell>, cells in poc/certs) — ALL 13 cells captured
native(a default), native(b opensslextra), compat(b), master native+compat:
  E1 reject -198 | E2 accept | E3 accept | E4 accept | E5 reject -198 | P1 reject -198
  X1 accept | X2 accept | X3 accept ('@example.com' reproduces) | X3b accept | X0 reject -198 | X0d reject -198 | C0 accept
Identical verdicts on all four columns. Compat get_error=-198 "Name Constraint error".
(So the defect is reachable in the DEFAULT ./configure build: parse side accepts, match side silently drops.)

## TLS results (stock examples, build a, done manually)
  E1: client fails "wolfSSL_connect error -198, Name Constraint error" (control works)
  E2/E3/E4: handshake completes, client rc=0, "I hear you fa shizzle!" (defect)
  C0: completes (control). Negotiated TLSv1.2 by default.
TLS on build b: NOT DONE YET (next step).

## GDB evidence (default build, stock client, E2 handshake)
- work/gdb_e2.txt: bt at wolfssl_local_MatchIpSubnet: wolfSSL_connect -> DoProcessReplyEx -> DoHandShakeMsgType
  -> ProcessPeerCerts -> ProcessPeerCertParse -> ParseCertRelative -> IsInExcludedList -> wolfssl_local_MatchIpSubnet
  (frames inlined at -O2; ProcessReply symbol exists, bt in work/gdb_e2b.txt)
- .so has no DWARF line info -> line-level gdb bp not possible; line numbers verified by reading built source tree.

## Line numbers verified in built tree a_default (5.9.4)  [TLS1.3 record path + defect points]
- src/ssl_api_rw.c:674 wolfSSL_read -> ReceiveData src/internal.c:29920 -> ProcessReply internal.c:26559
  (Ex 26564, DoProcessReplyEx 25588) -> DoTls13HandShakeMsg call internal.c:26342 (def tls13.c:16273,
  MsgType tls13.c:15814) -> DoTls13Certificate tls13.c:12334 -> ProcessPeerCerts call tls13.c:12351
- ProcessPeerCerts internal.c:18200 -> ParseCertRelative call internal.c:16981
- ParseCertRelative asn.c:25101 -> ConfirmNameConstraints call asn.c:25910 (def asn.c:20136)
- decode: DecodeNameConstraints def asn.c:22133 (dispatch asn.c:22940, DecodeSubtree asn.c:22014,
  DecodeSubtreeGeneralName def asn.c:21927 — stores ANY base length/tag, no validation)
- match: PermittedListOk asn.c:19941, IsInExcludedList asn.c:20044,
  wolfssl_local_MatchIpSubnet asn.c:19866 (DEFECT asn.c:19877 constraintSz != ipSz*2 -> return 0),
  wolfssl_local_MatchBaseName asn.c:19332 (rfc822 '@'-base DEFECT asn.c:19390 return 0),
  wolfssl_local_MatchUriNameConstraint asn.c:19663 (host extraction -> DNS-style suffix match)

## Line numbers verified in master snapshot tree (x/wolfssl-master)
- ssl_api_rw.c:657 wolfSSL_read -> ReceiveData internal.c:33348 -> ProcessReply internal.c:29707
  (Ex 29712, DoProcessReplyEx 28706) -> DoTls13HandShakeMsg call internal.c:29478 (def tls13.c:16899, MsgType 16424)
  -> DoTls13Certificate tls13.c:12714 -> ProcessPeerCerts call tls13.c:12735
- ProcessPeerCerts internal.c:20786 -> ParseCertRelative call internal.c:19388
- ParseCertRelative asn.c:26608 -> ConfirmNameConstraints call asn.c:27477 (def asn.c:21289)
- decode: DecodeNameConstraints def asn.c:23364 (dispatch 24216, DecodeSubtreeGeneralName 23158)
- match: PermittedListOk 21067, IsInExcludedList 21170, wolfssl_local_MatchIpSubnet 20992 (DEFECT 21003),
  MatchBaseName 20336 ('@' DEFECT 20403), MatchUriNameConstraint 20778

## FINAL STATUS (1797188140, ~2h35m before deadline) — DONE
- Deliverables complete in /tmp/manual_hunt2/sub/wolfssl/:
  poc/{README,repro.sh,gen.py,poc.c,certs/ (13 cells + keys),gdb-evidence/ (2 bt),transcript.txt}
  FINDINGS.md, clean-run.txt, NOTES.md
- Clean-room run: fresh copy /tmp/clean_room_wolfssl (deliverable files only, no build dir),
  `env -i PATH=... HOME=/root WOLFSSL_SRC=/root/DC_260522/tools/wolfssl/build/wolfssl-v5.9.4-stable bash ./repro.sh`
  -> built both trees from scratch, ran 13 API cells x3 columns + 5 TLS cells x2 columns,
  "RESULT: all expectations met", **exit 0**. Output saved verbatim as clean-run.txt and poc/transcript.txt
  (work/final_clean_run.txt). Clean copy left in place as run artifact (has its own build/, ~750M).
- poc/build residue deleted; in-place validation runs logged in work/inplace_run{,2,3,4}.log (all rc=0).
- No stray processes (checked ss/ps). /usr/local cleaned after the accidental default-prefix install.
- Summary table (from transcript): defect cells E2/E3/E4/X1/X2/X3/X3b accept everywhere,
  controls E1/E5/P1/X0/X0d reject -198 (compat: rc=0 internal_err=-198), C0 accepts; TLS: E1 rejected
  -198 both builds, E2/E3/E4 handshakes complete, C0 completes. Master snapshot column: same defect.
