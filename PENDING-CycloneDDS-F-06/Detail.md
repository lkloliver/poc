# PENDING: Access-control remote-reader double-free UAF (F-06) — Vulnerability Details

Cyclone DDS 0.10.0/11.0.1. Application form: `new_vul/cyclone-vuln/disclosure/F-06-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

In CycloneDDS's DDS Security built-in access-control plugin, check_remote_datareader obtains the remote-rights object from the plugin's hash table, a lookup that takes a reference, and then on a permissions class-version mismatch releases the object inside the branch and jumps to the function's common exit, which releases it again. The double release consumes both the lookup reference and the table's ownership reference; the object is freed while its address remains in the table, and the next ordinary table operation dereferences the freed object inside the equality comparison, producing a deterministic use-after-free read.

## Root cause

`check_remote_datareader` obtains a retained remote permissions object from the
access-control table.  If the token has the expected plugin class name but an
incompatible major version, the branch releases that object and jumps to the
common exit, which releases it a second time.  The lookup reference and the
table's ownership reference are both consumed, freeing the object while its
address remains in the hash table.

The next ordinary handle lookup or return dereferences the freed object in
`access_control_object_equal`.  The ASan probe records a 72-byte
heap-use-after-free.  The compatible-version control exits normally.

## Reachability and impact

The direct built-in plugin call is the same boundary reached by secure remote
reader discovery after remote permissions validation.  The remote token class
id is retained without rejecting the major-version mismatch earlier.  A peer
must complete authentication and permissions validation and then advertise a
reader on a read-protected topic.  Impact is process crash or access-control
state corruption; no confidentiality bypass is claimed.

## Versions

The double release is present in 0.10.5, 11.0.1 and inspected
`origin/master` `3a5526315e64ac1d2a52e6ac1ae7f3e861c593d3`.
