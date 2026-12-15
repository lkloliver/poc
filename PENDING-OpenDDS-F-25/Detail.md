# PENDING: Security-enabled SPDP pre-authentication accounting is unbounded (F-25) — Vulnerability Details

OpenDDS 3.33/3.34. Application form: `new_vul/opendds/disclosure/F-25-cveform.md`.

> CVE status: application not approved (2026-11); no CVE ID assigned.

## Summary

OpenDDS's DDS Security implementation includes a concurrent authentication cap (MaxParticipantsInAuthentication), the DDS Security specification's protection against discovery flooding. The mechanism works, but it ships with the default 0, which the documentation defines as no limit, so the protection is off unless the operator finds and sets an undocumented setting. With DDS Security enabled, each forged SPDP participant announcement carrying an IdentityToken that validates as PENDING creates a retained pre-authentication entry with no bound; an unauthenticated peer sends announcements at will and memory grows linearly until the process is exhausted.

## Vulnerability Details

### 1. Specific Location of Vulnerable Code

With DDS Security enabled, the participant insert reaches a security-specific branch that keeps pre-authentication state with its own counter, and the guard that exists to bound it ships disabled:

```cpp
// ./dds/DCPS/RTPS/Spdp.cpp, security branch of handle_participant_data:
//   :863      participants_.insert(guid, DiscoveredParticipant(...))
//   :864-868  identity/permissions/security tokens copied verbatim
//   :871      const ValidationResult_t vr = pre_check_auth(p.first, sec_except);
//   :872-876  if (is_security_enabled() && ... && vr == VALIDATION_FAILED) erase and return
//             (any result OTHER than FAILED falls through, PENDING included)
//   :877      ++n_participants_in_authentication_;
//
// the guard (same file):
//   :815-824  if (max_participants_in_authentication_ &&
//                n_participants_in_authentication_ >= max_participants_in_authentication_)
//                return;                      // reject
//   default value 0 = no limit: RtpsDiscoveryConfig.cpp:138-146
//   documented "only available when OpenDDS is compiled with DDS Security enabled,
//   default 0 (no limit)": devguide run_time_configuration.rst:1478-1482
```

The decrement sites (:5030 purge, :5047 set_auth_state) only release slots when authentication resolves or the entry dies, so unauthenticated announcements hold their slots for the lease window. Verified on the 3.34.0 tree and unchanged on master 2026-10-26; the quota landed 2021-09 (first released in 3.19) as the DDS Security specification's concurrent-authentication cap and has carried the zero default ever since.

### 2. Direct Cause of the Vulnerability

A forged IdentityToken with enough structure to pass pre_check_auth as PENDING creates one retained pre-authentication entry per announcement, with no default bound, inside the security layer itself. The archived record on a security-enabled 3.34.0 build shows 3/3 independent runs of forged-token announcements growing the pre-authentication accounting linearly with no rejection at any point (first-round quantification in the same directory). The window semantics match the non-security plane: entries leave when the handshake resolves (it never does) or the lease expires, so a sustained announcement stream keeps the accounting full for as long as the attacker chooses.

The decisive property is where this lives: the deployment enabled DDS Security, which is the vendor's documented answer to discovery attacks ("If an application is subject to any of these security objectives, then it should use the DDS Security features"), and the flood defense that exists for exactly this case, with a specification pedigree, implemented in the tree, remained off because enabling it is a separate configuration step whose documented default is zero.

### 3. Indirect Causes of the Vulnerability

1. The mechanism was built as the security answer to peer floods (the DDS Security specification's concurrent-authentication cap, implemented September 2021) and then shipped with the no-limit default so existing deployments would not break; the result is a security feature whose enabling is opt-in even inside security builds.
2. The documentation never urges setting it: the knob's entire documentation is the default-zero line quoted above, and no security deployment guide requires it.
3. The same codebase gives MaxLeaseDuration a nonzero default (300 s), proving nonzero conservative defaults are house practice rather than a technical obstacle; the security-relevant knob is the one left at zero.
4. The security build path (certificate chain, governance configuration) was not rebuilt in the current environment, so the behavioral record cited is the archived three-run one; source-level verification of every line above was redone 2026-10-28 on 3.34.0 and upstream master.

## Vulnerability Exploitation

### Exploitation Conditions

A security-enabled OpenDDS deployment (PKIDH authentication and governance active) whose SPDP plane is network reachable. One ordinary UDP participant announcement per entry carrying a forged IdentityToken that validates as PENDING; no handshake completed, no credential ever presented. The victim's security layer is what retains the state.

### Severity

Remote unauthenticated memory exhaustion inside DDS Security itself, the one configuration whose stated protection against discovery attacks is DDS Security. Draft CVSS 3.1: AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H = 7.5. Recommended fix, one line of policy: a nonzero conservative default for MaxParticipantsInAuthentication in Security builds, with the security deployment documentation stating it, matching the MaxLeaseDuration nonzero-default precedent.
