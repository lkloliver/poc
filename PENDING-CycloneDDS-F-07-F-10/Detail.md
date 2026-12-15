# PENDING: Crypto-token cleanup complementary pair (F-07 + F-10) — Vulnerability Details

Cyclone DDS 0.10.0/11.0.1. Application form: `new_vul/cyclone-vuln/disclosure/F-07-F-10-cveform.md`.

> CVE status: pending — no CVE ID assigned. Rename this directory when an ID is issued.

## Summary

Two complementary ownership-accounting defects in one file of CycloneDDS's DDS Security cryptographic plugin key exchange, both present since the plugin's first commit in 2019 and unchanged in the current master.

## Finding F-07

### Root cause

`set_remote_datawriter_crypto_tokens` declares a two-element
`remote_key_mat` stack array without initialization.  With two outer-valid
tokens, failure while deserializing token 0 stops the loop before element 1 is
initialized, but cleanup still deinitializes both elements according to the
original token count.  The deinitializer follows uninitialized pointer/length
fields and clears/frees arbitrary stale storage.

The ASan probe first executes the valid two-token control to make stale stack
pointers deterministic, then supplies a one-byte inner key-material value for
token 0.  Cleanup writes a previously freed 32-byte buffer and reports a
heap-use-after-free in `DDS_Security_KeyMaterial_AES_GCM_GMAC_deinit`.  The
valid two-token control exits normally; the trigger reproduces three times.

### Reachability and impact

The plugin boundary is called by Volatile Secure remote writer crypto-token
message dispatch.  A peer must already participate in the secure domain and
have the relevant remote writer crypto handle.  Impact is crash or memory
corruption during malformed-token rejection; no crypto bypass is claimed.

### Versions

The uninitialized array and full-count cleanup are present in 0.10.5, 11.0.1
and inspected master `3a5526315e64ac1d2a52e6ac1ae7f3e861c593d3`.

---

## Finding F-10

### Root cause

`set_remote_participant_crypto_tokens` returns immediately when key-material
deserialization or validation fails.  It deinitializes the temporary key
material only on the fully successful path.  A token truncated after valid
salt and sender-key sequences therefore retains both allocations.

The directed allocator-live probe removes only the final four-byte
receiver-specific sequence length from an otherwise valid 88-byte token.
Ten thousand calls retain exactly 640,000 bytes (64 bytes/call).  A complete
valid-token control and a one-byte early-failure control each retain zero
bytes; three independent partial-failure runs have the same slope.

### Reachability and impact

The tested plugin interface is the production boundary used by Volatile
Secure participant crypto-token dispatch.  The peer must participate in a
secure domain and have the relevant remote participant handle.  Repeated
malformed tokens can cause linear persistent memory growth.  No memory
corruption or cryptographic bypass is claimed.

The success-only cleanup remains in 0.10.5, 11.0.1 and inspected master.
