# PENDING: Unbounded sparse fragment ranges for one sample (F-05) — Vulnerability Details

Cyclone DDS 0.10.0/11.0.1. Application form: `new_vul/cyclone-vuln/disclosure/F-05-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

A matched reliable remote writer can keep one sample incomplete while sending
mutually non-contiguous one-byte `DATA_FRAG` fragments. The configured
`DefragReliableMaxSamples=16` bounds sample records, not fragment intervals or
retained receive messages inside a sample. There is no timer-based aging for
that incomplete sequence.

The directed 11.0.1 run retained 250,000 intervals while the sample count
remained exactly one. After input stopped for 250 ms, all 250,000 remained.
Allocator-live memory grew from 1,076,128 to 40,483,744 bytes, approximately
157.6 bytes for each one-byte fragment in the internal fixture; RSS grew from
2,048,000 to 36,962,304 bytes. A 50,000-fragment ASan run showed no invalid
access, so this is resource exhaustion rather than memory corruption.

`ddsi_defrag_notegap` (used by GAP and the relevant advancing HEARTBEAT path)
removes every retained interval, and proxy-writer deletion through
`ddsi_defrag_free` also cleans it. An uncooperative writer can avoid both by
keeping the same sample incomplete and not advancing its unavailable range.

## Root cause and reachability

- Default lax conformance accepts `fragmentSize=1`.
- Default `MaxSampleSize` is 2,147,483,647 bytes.
- `defrag_limit_samples` counts sample records only.
- Each new non-adjacent range allocates and inserts another
  `ddsi_defrag_iv`; there is no per-sample interval/byte cap.
- `clean_defrag` removes only sequence numbers older than reorder's next
  expected sequence; it does not age the active incomplete sample.

The attacker needs a discovered/matched reliable writer identity on an
accepted DDS interface. DDS Security can narrow that trust boundary. The
finding does not claim arbitrary pre-discovery traffic or a cleanup leak after
writer removal.

## Version assessment

- 11.0.1: dynamically confirmed.
- 0.10.5: same sample-only limit and uncapped interval insertion shape,
  statically confirmed.
- Current master `3a552631`: same shape, statically confirmed.

Suggested severity: low-to-medium availability. Packet cost is nontrivial, but
retention is persistent and product-side growth has no interval bound.
