# PENDING: Cyclone DDS 0.10.0/11.0.1 — Infinite-lease SPDP identities create uncapped proxy state (F-04)

| Item | Details |
|---|---|
| CVE ID | Pending (not assigned) |
| Application form | `new_vul/cyclone-vuln/disclosure/F-04-cveform.md` |
| Application status | Prepared; submission pending (form marked 待提交) |
| Findings covered | F-04 |
| Affected product | Cyclone DDS 0.10.0/11.0.1 |
| Vulnerability details | `Detail.md` |
| Proof of concept | `POC/` |

> Placeholder entry for a pending CVE application: the directory name deliberately carries no CVE ID.
> The original form is copied to `CVE-request.md`; PoC artifacts are under `POC/`. Paths inside the reproduction commands refer to the audit tree.

CycloneDDS admits unbounded remote proxy-participant state. Each legal SPDP alive sample carrying a unique participant GUID and lease_duration = DDS_DURATION_INFINITE passes discovery and creates a proxy participant with no admission cap of any kind; the lease arithmetic saturates to never-expiring, so every such identity becomes a permanent proxy that outlives any configured lease duration. Local participant creation has a hard cap with an OUT_OF_RESOURCES error beyond it; the remote path has no equivalent, and the Internal/MaxParticipants setting is documented as local-only.

## Reproduction

From the repository root:

```sh
vuln-work/tools/wp2_proxy_growth/build-and-run.sh 5000 500 12 \
  > vuln-work/WP2/logs/proxy-5000.txt 2>&1
awk -f vuln-work/tools/wp2_proxy_growth/summarize.awk \
  vuln-work/WP2/logs/proxy-5000.txt \
  > vuln-work/WP2/logs/proxy-5000-summary.txt
```

The fixture makes the stack deaf and mute before submitting complete RTPS
messages in process, so normal parser/discovery/entity/lease/GC code executes
without transmitting crafted traffic. Expected terminal metrics are documented
in `../../tools/wp2_proxy_growth/analysis.md`.

## Files

| File | Purpose |
|---|---|
| `CVE-request.md` | Copy of the CVE application form |
| `POC/build-and-run.sh` | injector / reproduction script |
| `POC/proxy_growth.c` | PoC source |
| `POC/summarize.awk` | artifact |
| `POC/loopback.xml` | configuration |
