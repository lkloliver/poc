# MatrixSSL 4.7.0-open: a forged certificate carrying a copy of a trusted CA's signatureValue passes validation

## Summary

`psX509AuthenticateCert()` (reached through `matrixValidateCerts()`, the entry
point used by the TLS stack and by MatrixSSL's own `certValidate` tool) accepts
any certificate whose `signatureValue` is byte-identical to the `signatureValue`
of a certificate in the trusted store, provided the certificate's issuer DN
differs from every trusted certificate's subject DN.  No signature is verified
in that case; the certificate is treated as a trusted copy of an intermediate.

The attacker needs no CA private key and no cooperation from any CA: the
signatureValue of every root CA certificate is public.  The attacker copies it
into a self-made certificate, puts an unrelated DN in the issuer field, and
obtains a certificate that the library reports as authenticated (and, as the top
of a chain, makes everything below it trusted as well).

Affected: 4.7.0-open (the last public release, July 2023); the code is
byte-identical in 4.6.0-open.

## Root cause

crypto/keyformat/x509.c (4.7.0-open), `psX509AuthenticateCert()`:

    6030    if (Memcmp(sc->issuer.hash, ic->subject.hash, SHA1_HASH_SIZE) != 0)
    6032  #define ALLOW_INTERMEDIATES_AS_ROOTS
    ...
    6058        if (sc->signatureLen == ic->signatureLen
    6059            && memcmpct(sc->signature, ic->signature, sc->signatureLen) == 0)
    6060        {
    6061            /* Skip some of the signature and issuer checks */
    6062            goto L_INTERMEDIATE_ROOT;
    6063        }

The comment above the code (lines 6034-6057) describes the intended case: the
application has loaded an *intermediate* as its trusted certificate, the peer
sends that same intermediate at the top of its chain, and the library notices
that "a copy of intermediate is itself in the issuer list" so that "we have
validated to a trusted root and do not need to verify the signature on the
intermediate".  A copy is identified only by equal signature bytes; the
issuer/subject DN is explicitly *not* equal in this case (the branch is inside
"issuer hash != subject hash"), and the public key is never compared.

The jump to `L_INTERMEDIATE_ROOT` (line 6237) skips, for the certificate being
authenticated:

  * the CRL revocation check (line 6079),
  * the signature verification, `psVerifySig()` (line 6138),
  * the authorityKeyIdentifier / subjectKeyIdentifier comparison (line 6158),
  * the issuer keyUsage keyCertSign check (line 6226).

and leaves `authStatus` untouched, so it becomes `PS_CERT_AUTH_PASS` (line 6252).

## Files

  repro.sh         entry point (bash)
  gen.py           generates certs/ (python3 + cryptography + asn1crypto); output committed
  certs/           ca.pem, the forged certificates, controls, private keys, annex material
  poc.c            calls matrixValidateCerts() directly and prints issuer DNs and signature bytes
  transcript.txt   captured run against 4.7.0-open

Inputs:

  leaf_ok.pem              honest leaf signed by the CA                          accepted
  forged_single.pem        issuer "CN=Unrelated Issuer", attacker's public key,
                           signatureValue = copy of the CA's                 -> accepted (DEFECT)
  forged_chain.pem         [leaf signed by the ATTACKER, forged CA certificate with
                           the copied signatureValue at the top]            -> accepted (DEFECT)
  ctrl_single_realsig.pem  like forged_single, with a real signature made by the
                           attacker's own key                                -> rejected
  ctrl_chain_realsig.pem   [leaf, CA certificate signed by the attacker]      -> rejected
  ctrl_chain_trunc.pem     copied signatureValue shortened by one byte        -> rejected
  ctrl_chain_dnmatch.pem   copied signatureValue but issuer DN = CA's subject
                           DN (normal signature verification runs)           -> rejected

## How to run

    MATRIXSSL_SRC=/path/to/matrixssl-4.7.0-open ./repro.sh

  MATRIXSSL_SRC            source tree of 4.7.0-open.  If it is already built
                           (default `make`), it is used as is; otherwise a copy
                           is built in a temporary directory.
  OPENSSL_BIN              optional OpenSSL 3.x/4.x binary for the TLS server side
                           (default: openssl from PATH)
  OPENSSL_LD_LIBRARY_PATH  optional LD_LIBRARY_PATH for that binary

Only 127.0.0.1 and local files are used.  Exit status 0 = behaviour as
described here.  Sections: 1 certValidate, 2 library API, 3 TLS (MatrixSSL's
own apps/ssl/client against an OpenSSL server), 4 IPv6 SAN (annex), 5 verdicts.

## Expected output (4.7.0-open)

    == 1. certValidate -c ca.pem -s www.rel.example <chain>
    leaf_ok                PASS
    forged_single          PASS
    forged_chain           PASS
    ctrl_single_realsig    FAIL (authStatus FAIL Distinguished Name Match)
    ctrl_chain_realsig     FAIL (authStatus FAIL Distinguished Name Match)
    ctrl_chain_trunc       FAIL (authStatus FAIL Distinguished Name Match)
    ctrl_chain_dnmatch     FAIL (authStatus FAIL Signature Validation)

TLS: with OpenSSL `s_server` presenting the same inputs, `apps/ssl/client -C
ca.pem` reports "SUCCESS: Validated cert for: www.rel.example" for
forged_single and forged_chain on TLS 1.2 and TLS 1.3, and terminates the
connection for the four controls.

## Annex: IPv6 iPAddress SAN (section 4)

`certValidate -c ca.pem -s 127.0.0.1` accepts a leaf whose only SAN is the IPv6
address 7f00:1::1234: the first four octets (7f 00 00 01) are compared as an
IPv4 address (matrixssl.c, the expectedName / iPAddress comparison).
