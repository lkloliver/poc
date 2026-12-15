# PENDING: OpenDDS 3.33/3.34 — Security-enabled SPDP pre-authentication accounting is unbounded (F-25)

| Item | Details |
|---|---|
| CVE ID | None - application not approved (2026-11) |
| Application form | `new_vul/opendds/disclosure/F-25-cveform.md` |
| Application status | Not approved (2026-11) - reviewer: functioning as intended |
| Findings covered | F-25 |
| Affected product | OpenDDS 3.33/3.34 |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Not approved: the reviewer treated the default-zero concurrent-authentication quota as a documented, operator-configurable protection; no CVE was assigned.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

OpenDDS's DDS Security implementation includes a concurrent authentication cap (MaxParticipantsInAuthentication), the DDS Security specification's protection against discovery flooding. The mechanism works, but it ships with the default 0, which the documentation defines as no limit, so the protection is off unless the operator finds and sets an undocumented setting. With DDS Security enabled, each forged SPDP participant announcement carrying an IdentityToken that validates as PENDING creates a retained pre-authentication entry with no bound; an unauthenticated peer sends announcements at will and memory grows linearly until the process is exhausted.

## Reproduction

### Environment
- Security-enabled 3.34.0 build (PKIDH + governance). The original reproduction used a security-configured participant with certificates and governance files; the archived tree carried the full chain, of which POC/ retains repro-3x.txt (3/3), evidence.txt (first-round quantification), variants.txt, and the reproducer sources (sec_sitting.cpp, master_t5.sh, sec-unicast.ini).
- Current environment note: the security build path was not rebuilt in the 2026-10 re-verification; all source lines were re-verified on 3.34.0 and upstream master (evidence-batch-verify-20261028.txt at the audit root), and the behavioral numbers below are the archived record.

### Reproduction sketch (from the archived harness)
```bash
# victim: security-enabled participant (identity certs + governance), SPDP unicast
./sec_sitting -DCPSConfigFile sec-unicast.ini ... &
# attacker: plain UDP announcer sending SPDP DATA(p) with fresh GUIDs and forged
# IdentityTokens (enough DER structure to pass pre_check_auth as PENDING)
./master_t5.sh <victim-spdp-port>        # 3 rounds, unique GUIDs
watch -n1 'grep VmRSS /proc/$(pgrep sec_sitting)/status'
```

### Expected output (archived record)
- 3/3 runs: pre-authentication accounting grows linearly with announcements, no rejection at any point (repro-3x.txt); the repository-side counter and the participants map grow together per accepted forged token.
- The quota guard is provably idle during the run: the default 0 disables the :815-824 check entirely (config-store dump shows MAX_PARTICIPANTS_IN_AUTHENTICATION unset or 0).
- Control from the same harness: announcements whose tokens fail structure checks are rejected before accounting (the guard that does work is pre_check_auth's FAILED path, not the quota).

## Files

| File | Purpose |
|---|---|
| `CVE-request.md` | Copy of the CVE application form |
| `POC/POC/evidence.txt` | evidence / output |
| `POC/POC/master_t5.sh` | injector / reproduction script |
| `POC/POC/repro-3x.txt` | evidence / output |
| `POC/POC/sec-unicast.ini` | configuration |
| `POC/POC/sec_sitting.cpp` | PoC source |
| `POC/POC/variants.txt` | evidence / output |
