# PENDING: Cyclone DDS 0.10.0/11.0.1 — Access-control remote-reader double-free UAF (F-06)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/cyclone-vuln/disclosure/F-06-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | F-06 |
| Affected product | Cyclone DDS 0.10.0/11.0.1 |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

In CycloneDDS's DDS Security built-in access-control plugin, check_remote_datareader obtains the remote-rights object from the plugin's hash table, a lookup that takes a reference, and then on a permissions class-version mismatch releases the object inside the branch and jumps to the function's common exit, which releases it again. The double release consumes both the lookup reference and the table's ownership reference; the object is freed while its address remains in the table, and the next ordinary table operation dereferences the freed object inside the equality comparison, producing a deterministic use-after-free read.

## Reproduction

```sh
cd /Volumes/czr/dds-new/cyclonedds/source
vuln-work/tools/wp4_security_pocs/build.sh
vuln-work/tools/wp4_security_pocs/run.sh
```

The compatible control exits 0.  The access-control trigger exits 134 under
ASan and reports `heap-use-after-free` in `access_control_object_equal`, reached
from `return_permissions_handle`; three additional trigger runs also exit 134.

Raw logs: `WP4/logs/security-access-control.txt`,
`WP4/logs/security-access-trigger.txt`, and
`WP4/logs/security-trigger-repeats.txt`.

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
