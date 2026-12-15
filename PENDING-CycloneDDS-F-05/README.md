# PENDING: Cyclone DDS 0.10.0/11.0.1 — Unbounded sparse fragment ranges for one sample (F-05)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/cyclone-vuln/disclosure/F-05-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | F-05 |
| Affected product | Cyclone DDS 0.10.0/11.0.1 |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

CycloneDDS's reliable fragment reassembly bounds the number of incomplete samples but not the number of sparse intervals inside one sample. A matched reliable writer sends one-byte DATA_FRAG fragments at non-adjacent fragment numbers; the default configuration accepts fragment size 1, and every non-adjacent fragment adds an interval node to the sample's interval tree with no count, size, or interval-number check. The only configured knob bounds incomplete samples, and the attack keeps the sample count at exactly one, so the cap never engages.

## Reproduction

From the repository root:

```sh
vuln-work/tools/wp2_defrag_growth/build-and-run.sh 250000
vuln-work/tools/wp2_defrag_growth/build-and-run-asan.sh 50000
```

The direct internal harness models the defragmenter owned by one matched
reliable proxy writer. It detects the exact state being tested without adding
unrelated discovery traffic. Expected checkpoints and cleanup decisions are
described in `../../WP2/logs/defrag-summary.txt`.

## Files

| File | Purpose |
|---|---|
| `CVE-request.md` | Copy of the CVE application form |
| `POC/build-and-run-asan.sh` | injector / reproduction script |
| `POC/build-and-run.sh` | injector / reproduction script |
| `POC/CMakeLists.txt` | evidence / output |
| `POC/defrag_growth.c` | PoC source |
| `POC/loopback.xml` | configuration |
