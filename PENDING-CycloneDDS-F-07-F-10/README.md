# PENDING: Cyclone DDS 0.10.0/11.0.1 — Crypto-token cleanup complementary pair (F-07 + F-10)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/cyclone-vuln/disclosure/F-07-F-10-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | F-07, F-10 |
| Affected product | Cyclone DDS 0.10.0/11.0.1 |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

Two complementary ownership-accounting defects in one file of CycloneDDS's DDS Security cryptographic plugin key exchange, both present since the plugin's first commit in 2019 and unchanged in the current master.

## Reproduction

### F-07

```sh
cd /Volumes/czr/dds-new/cyclonedds/source
vuln-work/tools/wp4_security_pocs/build.sh
vuln-work/tools/wp4_security_pocs/run.sh
```

The valid two-token control exits 0.  The malformed two-token trigger exits
134 under ASan with `heap-use-after-free` in
`DDS_Security_KeyMaterial_AES_GCM_GMAC_deinit`; three additional runs also
exit 134.  Evidence is in `WP4/logs/security-crypto-*.txt` and
`security-trigger-repeats.txt`.

---

### F-10

```sh
cd /Volumes/czr/dds-new/cyclonedds/source
vuln-work/tools/wp4_security_pocs/build.sh
vuln-work/tools/wp4_security_pocs/run.sh
```

Expected 10,000-call summaries:

```text
valid:   live_delta=0
early:   live_delta=0
partial: live_delta=640000
```

The three-repeat log must show the same 640,000-byte delta on every partial
run.  Evidence is in `WP4/logs/security-participant-token-*.txt`.

## Files

| File | Purpose |
|---|---|
| `CVE-request.md` | Copy of the CVE application form |
| `POC/access_control_release_poc.c` | PoC source |
| `POC/build.sh` | injector / reproduction script |
| `POC/crypto_token_cleanup_poc.c` | PoC source |
| `POC/participant_token_leak_poc.c` | PoC source |
| `POC/run.sh` | injector / reproduction script |
| `POC/loopback.xml` | configuration |
