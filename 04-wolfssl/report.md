# wolfSSL Vulnerability Report

Subject line for the e-mail:  [Vulnerability Report] Malformed NameConstraints bases are accepted at parse time and never match: excluded subtrees silently bypassed (wolfCrypt X.509, default build)

**Completion of every required field in this template is mandatory for CVE
consideration.** (template v2026-04-22; every field is filled in below)

---

## 1. Reporter Information

**Name or handle:** [NAME-OR-HANDLE]
**Organization (if any):** [OPTIONAL; delete if none]
**Contact email:** [CONTACT-EMAIL]
**Preferred credit text** (or "anonymous"): [CREDIT-TEXT]

**Discovery method**: source review of the X.509 name-constraint code in the
latest release, aided by an LLM-based coding agent, followed by differential
testing: the same certificate chains were verified with other X.509
implementations (OpenSSL, GnuTLS, NSS, Go, LibreSSL, mbedTLS, rustls-webpki),
and the divergent results were reduced to the minimal chains in the PoC.  The
PoC was re-run from a clean copy before this submission.

**Prior reports**: none.  This has not been reported to wolfSSL or to any
other party before.

---

## 2. Affected Components

**Product**: wolfSSL / wolfCrypt -- X.509 name-constraint validation during
certificate chain verification (`wolfcrypt/src/asn.c`).  Reachable through the
native API and through the OpenSSL compatibility layer.

**Versions tested**: 5.9.4 (tag v5.9.4-stable, commit
3c5eead44904df64e6a5a1f4ebdce377d35a849a) and a snapshot of master taken on
2026-12-13.  Both show the behaviour described below; the master line numbers
are given in Section 3 next to the 5.9.4 ones.

**Build configuration**: the defect is reachable in a default `./configure`
build (no options; `IGNORE_NAME_CONSTRAINTS` is not defined in the generated
options.h, so the name-constraint code is compiled in).  Also verified with
`./configure --enable-opensslextra` for the compatibility layer.
Environment: x86_64 Linux, gcc 13.3.0, default optimisation.  No other
`WOLFSSL_*` macro is needed.

---

## 3. Defect Location

**Source file**: `wolfcrypt/src/asn.c`

**Function names**: `DecodeSubtreeGeneralName()` (parse side);
`wolfssl_local_MatchIpSubnet()`, `wolfssl_local_MatchBaseName()`,
`wolfssl_local_MatchDnsNameConstraint()`,
`wolfssl_local_MatchUriNameConstraint()` (match side).

**Line numbers** (5.9.4 / master):

  wolfcrypt/src/asn.c:21927 / 23158    DecodeSubtreeGeneralName(): copies the
                                       GeneralSubtree base without checking
                                       its length or syntax
  wolfcrypt/src/asn.c:19877 / 21003     wolfssl_local_MatchIpSubnet():
                                       `if (constraintSz != ipSz * 2) return 0;`
  wolfcrypt/src/asn.c:19390 / 20403     wolfssl_local_MatchBaseName(): an rfc822
                                       base starting with '@' -> `return 0`
                                       (comment: "invalid")
  wolfcrypt/src/asn.c:20136 / 21289     ConfirmNameConstraints(): a constraint
                                       that returns 0 is treated as "no match"

**Defect type and technical description**: certificate validation bypass
(name constraints not enforced).  A critical NameConstraints extension is
supposed to be honoured or the certificate rejected; RFC 5280 section 4.2.1.10
also fixes the encoding of an iPAddress base at 8 or 32 octets.  wolfSSL
stores any base in `DecodeSubtreeGeneralName()` without validating it.  The
matching functions cannot compare a malformed base, and each of them signals
that by returning 0, the same value they return for "no match".  A malformed
base in `excludedSubtrees` therefore never matches anything and the leaf is
accepted; the same base in `permittedSubtrees` rejects every name of that
type.  The verifier neither enforces nor rejects the extension.

Shapes reproduced (constraint on a path-internal intermediate; all in the
default build, native API and TLS):

  excludedSubtrees base                          leaf SAN                       result
  iPAddress, 5 octets                            iPAddress 10.66.99.1          accepted (must reject)
  iPAddress, 16 octets                           iPAddress 10.66.99.1          accepted
  iPAddress, 4 octets (bare address, no mask)    iPAddress 10.66.99.1          accepted
  uniformResourceIdentifier "example.com:443"    URI https://example.com/      accepted
  dNSName "example.com:443"                      dNSName example.com           accepted
  rfc822Name "@example.com"                      rfc822Name user@example.com   accepted
  rfc822Name "example.com:443"                   rfc822Name user@example.com   accepted

Controls with the same chain: well-formed 8-octet iPAddress base, URI base
"example.com" and dNSName base "example.com" are enforced (verification
fails with -198, "Name Constraint error"); a URI base for an unrelated host
accepts the leaf.  A 5-octet base next to a well-formed one is dropped
individually, the well-formed one still applies.

---

## 4. Reachability from a wolfSSL Integration

**Documented integration**: TLS 1.2 / TLS 1.3 peer-certificate validation.
A client that loads a CA with `wolfSSL_CTX_load_verify_locations()` and
calls `wolfSSL_connect()` (or a server verifying client certificates)
receives the peer chain, including the intermediate that carries the
malformed constraint.  Verified with the stock `examples/server` and
`examples/client` of the 5.9.4 tree.  The same code is reached through the
OpenSSL compatibility layer (`X509_verify_cert()`).

**Byte-flow trace** (5.9.4, TLS 1.2 client; the TLS 1.3 record path enters
`ProcessPeerCerts` from `DoTls13Certificate`, tls13.c:12334):

  peer bytes via `wolfSSL_connect()` / `wolfSSL_read()`
  -> `ProcessReply`            src/internal.c:26559
  -> `DoProcessReplyEx`        src/internal.c:25588
  -> `DoHandShakeMsg`          src/internal.c:20987
  -> `DoHandShakeMsgType`      src/internal.c:20634   (call at 20881)
  -> `DoCertificate`           src/internal.c:19623
  -> `ProcessPeerCerts`        src/internal.c:18200   (call at 16981)
  -> `ParseCertRelative`       wolfcrypt/src/asn.c:25101
  -> `DecodeNameConstraints`   wolfcrypt/src/asn.c:22133
  -> `DecodeSubtreeGeneralName` wolfcrypt/src/asn.c:21927   (defect 1: base stored unchecked)
  -> `ConfirmNameConstraints`  wolfcrypt/src/asn.c:20136  (call at 25910)
  -> `IsInExcludedList`        wolfcrypt/src/asn.c:20044
  -> `wolfssl_local_MatchIpSubnet` wolfcrypt/src/asn.c:19866 (defect 2: line 19877 returns 0)

Compatibility layer: `wolfSSL_X509_verify_cert` src/x509_str.c:942 ->
`X509StoreVerifyCert` src/x509_str.c:569 -> `wolfSSL_CertManagerVerifyBuffer`
(src/x509_str.c:580) -> the same `ParseCertRelative` path.

---

## 5. Attacker Model

**Attacker position**: holder of the private key of a (sub-)CA certificate
that is issued by a CA trusted by the victim and carries a critical
NameConstraints extension with a malformed base -- a compromised or malicious
sub-CA, as in CVE-2026-5263.  The victim is any wolfSSL client or server that
trusts the issuing CA; the attacker presents its leaf certificate over the
network, unauthenticated.

**Prerequisites**: a CA-issued certificate that contains the malformed
constraint.  This happens when a CA profile encoder mis-encodes a constraint
(for example a bare 4-octet iPAddress, which is the same encoding as an
iPAddress SAN) or when the CA copies extension content from a CSR.  No
wolfSSL build option, API misuse or user interaction is required.

**New capability gained**: before exploitation the sub-CA's leaves for the
excluded names are rejected by wolfSSL (-198); afterwards they are accepted
as valid, i.e. the sub-CA can issue for names the issuing CA excluded, and
wolfSSL authenticates them.

**Realistic deployment context**: private / enterprise PKIs in which a
parent CA constrains sub-CAs with iPAddress or dNSName exclusions, and
wolfSSL-based clients, devices or gateways (industrial, IoT, automotive)
verify the issued certificates -- for example a sub-CA that is excluded from
a management or control-network address range.

---

## 6. Security Impact

- [ ] **Integrity**
- [x] **Authenticity** -- certificate validation bypass / name-constraint bypass
- [ ] **Confidentiality of secret material**
- [ ] **Availability**

**Justification**: the constraint in the intermediate is the only thing that
keeps the sub-CA inside the names its issuer allows.  Because the malformed
base is stored (Section 4, `DecodeSubtreeGeneralName`) and then reported as
"does not match" by the match functions, `ConfirmNameConstraints` passes a
leaf that the excluded subtree was meant to cover.  The attacker in Section 5
thereby obtains certificates that wolfSSL clients accept for names outside
its scope.

---

## 7. Working Proof-of-Concept

Attachment: `wolfssl-name-constraints-malformed-base.tar.gz` (source,
certificates, generator, transcript).

Build and run (nothing outside the package directory is written; the source
tree given as WOLFSSL_SRC is copied, never modified):

    tar xzf wolfssl-name-constraints-malformed-base.tar.gz
    cd poc
    WOLFSSL_SRC=/path/to/wolfssl-v5.9.4-stable ./repro.sh

The script builds two configurations from a copy of the tree
(`./configure` and `./configure --enable-opensslextra`), compiles `poc.c`
(public API only), and runs every cell with `wolfSSL_CertManagerVerifyBuffer()`
(native), `X509_verify_cert()` (compatibility layer) and the stock
`examples/server` + `examples/client` over TLS on 127.0.0.1.

Expected output (captured run against 5.9.4; `native-a` = default build,
`native-b` = --enable-opensslextra, `compat-b` = X509_verify_cert on that
build, `tls-a` / `tls-b` = stock examples):

    cell  native-a       native-b       compat-b                        tls-a                          tls-b
    E2    accept rc=1    accept rc=1    accept rc=1                     handshake-completed            handshake-completed
    E3    accept rc=1    accept rc=1    accept rc=1                     handshake-completed            handshake-completed
    E4    accept rc=1    accept rc=1    accept rc=1                     handshake-completed            handshake-completed
    X1    accept rc=1    accept rc=1    accept rc=1                     (API only)
    X2    accept rc=1    accept rc=1    accept rc=1                     (API only)
    X3    accept rc=1    accept rc=1    accept rc=1                     (API only)
    X3b   accept rc=1    accept rc=1    accept rc=1                     (API only)
    E1    reject rc=-198 reject rc=-198 reject rc=0 internal_err=-198    handshake-rejected(error -198) handshake-rejected(error -198)
    X0    reject rc=-198 reject rc=-198 reject rc=0 internal_err=-198    (API only)
    X0d   reject rc=-198 reject rc=-198 reject rc=0 internal_err=-198    (API only)
    C0    accept rc=1    accept rc=1    accept rc=1                     handshake-completed            handshake-completed

    E2/E3/E4: excluded iPAddress base of 5 / 16 / 4 octets, leaf iPAddress 10.66.99.1
    X1: excluded URI base "example.com:443"      X2: excluded dNSName base "example.com:443"
    X3: excluded rfc822 base "@example.com"     X3b: excluded rfc822 base "example.com:443"
    E1: well-formed 8-octet iPAddress base      X0 / X0d: well-formed URI / dNSName base
    C0: excluded URI base for an unrelated host

    RESULT: all expectations met (defect reproduced in every column, controls behave)
    exit status 0

Minimal manual check without the script, default build:

    certs/E2/root.pem = trust anchor, certs/E2/inter_1.pem = malformed intermediate,
    certs/E2/leaf.pem  = leaf with iPAddress SAN 10.66.99.1

    wolfSSL_CertManagerVerifyBuffer() / X509_verify_cert() on that chain -> accepted;
    the same chain with certs/E1/inter_1.pem (8-octet base) -> rejected, -198.

---

## 8. Related Work Check

**Search terms**: "name constraint", "nameConstraints", "MatchIpSubnet",
"DecodeSubtreeGeneralName", "GeneralSubtree", "excludedSubtrees",
"iPAddress constraint", "name constraint bypass"; issue and pull-request
lists of wolfSSL/wolfssl up to 2026-12-13; CVE list for wolfSSL.

**Examined**:

  - PR #11948 (merged 2026-11-23): name-constraint bases with an empty dNSName
    and with a quoted rfc822 local-part.  Different defect: it rejects those
    two base values; it does not add a length check for iPAddress bases or a
    syntax check for URI / dNSName / rfc822 bases, and it does not touch the
    match functions.  (5.9.4 predates it; master has it and is still affected.)
  - PR #10354 (CVE-2026-7532): iPAddress and registeredID GeneralNames are
    parsed and stored, for the `WOLFSSL_IP_ALT_NAME` build issue.  Different
    defect: build configuration, not base validation.
  - PR #10048 (CVE-2026-5263), PR #10687 (CVE-2026-89133), PR #10837
    (CVE-2026-89134): URI constraints not enforced, a chain-walking state
    machine problem, the CN-as-DNS fallback.  Same family, different code.
  - PR #12041 (open; file list and diff read on 2026-12-14): rewrite of the
    chain building in the OpenSSL compatibility layer.  Its change to
    `wolfcrypt/src/asn.c` adds a wrapper, `CheckCertNameConstraints()`, that
    calls the existing check for the compat layer; it does not modify
    `DecodeSubtreeGeneralName()` or the match functions.

**Novelty**: none of these validate the base of a GeneralSubtree, and none
changes the `return 0` in `wolfssl_local_MatchIpSubnet()` (asn.c:19877) or
`wolfssl_local_MatchBaseName()` (asn.c:19390) into an error.  I found no
open pull request, recent commit or advisory covering malformed bases.

---

## 9. Caller API Usage

**No.**  The PoC uses the documented sequence only: native --
`wolfSSL_CertManagerLoadCABuffer()` to load the trust anchor,
`wolfSSL_CertManagerVerifyBuffer()` / TLS with
`wolfSSL_CTX_load_verify_locations()` and `wolfSSL_connect()`;
compatibility layer -- `X509_STORE_load_locations()`, the intermediate in the
untrusted stack of `X509_STORE_CTX`, `X509_verify_cert()`.  No verification
callback alters the result and no option is disabled.

---

## 10. Severity Self-Assessment

**Reporter-proposed severity**: Medium

**CVSS 3.1 vector string**: `AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N`

**Justification**: exploitation needs a CA-issued certificate that carries the
malformed constraint, so the attacker is a sub-CA rather than an ordinary
network peer (AC:H); what is gained is acceptance of leaf certificates outside
the names the issuer excluded.  This matches the Medium rating wolfSSL gave
the neighbouring issues CVE-2026-89133 and CVE-2026-89134.

---

## 11. Disclosure Coordination

**Requested embargo period**: at wolfSSL's discretion; I will follow your
advisory schedule and will not publish before the fix is released.

**Downstream coordination**: none that I am aware of; no other vendor is
affected by this code.

**Public disclosure plans**: I intend to add the reproducer to my public PoC
repository after the fix and advisory are published.  No talk, post or paper
is planned.

---

## 12. Suggested Fix

Validate each GeneralSubtree base where it is decoded
(`DecodeSubtreeGeneralName()`, or `DecodeSubtree()` before it): an iPAddress
base must be 8 or 32 octets; URI, dNSName and rfc822Name bases must have the
syntax RFC 5280 section 4.2.1.10 prescribes.  A critical extension with an
invalid base should fail the certificate (`ASN_NAME_INVALID_E`), as RFC 5280
section 4.2 requires for critical extensions that cannot be processed.  In
addition, the match functions could return an error instead of 0 for a base
they cannot compare, so that `ConfirmNameConstraints()` does not read it as
"no match".
