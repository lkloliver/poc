# PENDING: Infinite-lease SPDP identities create uncapped proxy state (F-04) — Vulnerability Details

Cyclone DDS 0.10.0/11.0.1. Application form: `new_vul/cyclone-vuln/disclosure/F-04-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

In the default open DDS domain, a sender can submit valid SPDP alive samples
with unique participant GUIDs and an infinite lease. Each identity creates a
remote proxy participant with no remote-cardinality limit and no idle expiry.
This is a persistent availability issue, not memory corruption.

The production receive/discovery fixture accepted 5,000 unique 164-byte
samples. Allocator-live memory grew by 3,128.75 bytes per proxy (R2
0.99996034), RSS by 3,223.38 bytes per proxy (R2 0.99985619), and the peak
allocator-live delta was 15,642,240 bytes. This is approximately 19.08 times
the input-byte cost. All 5,000 proxies remained after 12 seconds without input,
past the configured 10-second default lease.

Matching dispose+unregister samples reduce the entity count to zero and
reclaim 96.15% of allocator-live growth; teardown reclaims the remainder. The
failure is therefore missing admission/expiry for attacker-selected infinite
remote leases, not a broken destructor.

## Root cause and scope

- `ddsi_discovery_spdp.c:568-639` creates an unknown proxy participant after
  normal SPDP validation without a remote-proxy cardinality check.
- The advertised lease is passed directly to proxy creation.
- `ddsi_proxy_participant.c:358-368` maps an infinite lease to expiry never.
- `Internal/MaxParticipants` is enforced only on local participant creation.

The attacker must be able to send discovery traffic on an accepted DDS
interface. The finding applies to unauthenticated/open domains; no claim is
made against a domain where DDS Security authentication defines a different
trust boundary. Per-object cost is modest, but growth has no product-side
terminal bound and persists after traffic stops.

## Version assessment

- 11.0.1: dynamically confirmed.
- 0.10.5: shared discovery/lease design appears affected; not dynamically
  repeated.
- Current master `3a552631`: the creation path still lacks a remote proxy
  cardinality bound and still accepts the received lease.

Suggested severity: medium availability for open DDS deployments.
