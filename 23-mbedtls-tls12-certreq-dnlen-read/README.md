# Mbed TLS 4.3.0: out-of-bounds read in the TLS 1.2 client when parsing the certificate_authorities list of CertificateRequest
The files named below are in `poc/`; the material to send is in `../send/23-mbedtls-tls12-certreq-dnlen-read/`.

## What this reproduces

A TLS 1.2 server sends a CertificateRequest whose certificate_authorities list ends with one
byte too many for the client's counting loop.  The loop that prints the CA names (compiled in
whenever `MBEDTLS_DEBUG_C` is defined, which the default configuration does) subtracts that last
byte from an unsigned length, the length wraps around, the bounds check passes, and the name is
parsed from one byte past the end of the message with a window of up to 64 KB.  The bytes there
are what the input buffer still holds from the previous, full-size ServerHello record.  With the
flight of this PoC the parser steps exactly onto the end of the input buffer:

    ERROR: AddressSanitizer: heap-buffer-overflow
    READ of size 1
        #0 mbedtls_asn1_get_tag   tf-psa-crypto/utilities/asn1parse.c:69
        #1 x509_get_attr_type_value   library/x509.c:433
        #2 mbedtls_x509_get_name   library/x509.c:538
        #3 ssl_parse_certificate_request   library/ssl_tls12_client.c:2300
        #4 mbedtls_ssl_handshake_client_step   library/ssl_tls12_client.c:2982
     is located 0 bytes after 16765-byte region   (the buffer that mbedtls_ssl_setup allocates)

## Root cause

`library/ssl_tls12_client.c`, ssl_parse_certificate_request():

        dn = buf + mbedtls_ssl_hs_hdr_len(ssl) + 3 + n - dn_len;
        for (size_t i = 0, dni_len = 0; i < dn_len; i += 2 + dni_len) {
            unsigned char *p = dn + i + 2;
            ...
            dni_len = MBEDTLS_GET_UINT16_BE(dn + i, 0);
            if (dni_len > dn_len - i - 2 ||                          /* line 2297 */
                mbedtls_asn1_get_tag(&p, p + dni_len, &asn1_len, ...) != 0 ||
                mbedtls_x509_get_name(&p, p + asn1_len, &name) != 0) { ... }

The loop condition allows `i == dn_len - 1`: one byte of the list is left, two are read.  For
that last byte `dn_len - i - 2` is `SIZE_MAX`, so `dni_len > dn_len - i - 2` is false for every
value, and the parse starts at `dn + i + 2`, one byte past the list.

The CertificateRequest of the PoC: `dn_len = 13 * 1245 + 1`, i.e. 1245 well-formed 11-byte
RDNs each with a 2-byte length, then one byte `0xFF`.  On the last iteration that byte and the
first stale byte behind the message form `dni_len`, and the stale bytes are shaped as
`30 82 .. | 31 82 .. | 30 82 .. | 06 01 2B | 13 82 yy yy`, a name whose last value reaches
exactly to the end of the input buffer.

## Files

  repro.sh         entry point (bash)
  build.sh         builds Mbed TLS 4.3.0 with AddressSanitizer and the probe
  mb_careq_poc.c   the probe: a TLS 1.2 client (mbedtls_ssl_handshake_step) with the server flight
                   delivered through the send/recv callbacks
  buf_len.c        printed by build.sh into mb_geometry.h: the input buffer size of this build
  gen_certs.sh     makes certs/ (openssl)
  certs/           certificate and key of the server side (the ServerKeyExchange is really signed)
  transcript.txt   captured run

## How to run

    MBEDTLS_SRC=/path/to/mbedtls-4.3.0 ./poc/repro.sh

  MBEDTLS_SRC   source tree of the 4.3.0 release archive (default configuration)
  WORK          optional build directory (default /tmp/mb-poc); the build is reused on later runs

No network is used.  The probe stops with the AddressSanitizer report.

## Expected output (4.3.0)

See `transcript.txt`.

## Discovery

Manual review of the handshake message parsers of the latest release, aided by an LLM-based coding
agent, followed by a run of the client against a scripted malicious server under AddressSanitizer.
