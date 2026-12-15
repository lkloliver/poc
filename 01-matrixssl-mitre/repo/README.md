# MatrixSSL 4.7.0-open: a forged certificate carrying a copy of a trusted CA's signatureValue passes validation

Technical details and reproducer.  The CVE description is the short form;
everything else is here.


Where
-----
psX509AuthenticateCert(), crypto/keyformat/x509.c (4.7.0-open).  The code is
byte-identical in 4.6.0-open.

    6030    if (Memcmp(sc->issuer.hash, ic->subject.hash, SHA1_HASH_SIZE) != 0)
    6032  #define ALLOW_INTERMEDIATES_AS_ROOTS
    ...
    6058        if (sc->signatureLen == ic->signatureLen
    6059            && memcmpct(sc->signature, ic->signature, sc->signatureLen) == 0)
    6060        {
    6061            /* Skip some of the signature and issuer checks */
    6062            goto L_INTERMEDIATE_ROOT;
    6063        }
    ...
    6237  L_INTERMEDIATE_ROOT:
    ...
    6252        sc->authStatus = PS_CERT_AUTH_PASS;

The feature is meant for an application that has loaded an intermediate CA
certificate as its trusted certificate while the peer sends that same
certificate at the top of its chain.  Its comment (lines 6034-6057) says:
"if we check to see if a copy of intermediate is itself in the issuer list,
then we have validated to a trusted root and do not need to verify the
signature on the intermediate".  A "copy" is recognised only by equal
signature bytes.  The test sits in the branch for "issuer DN differs from the
trusted certificate's subject DN", and the public key is never compared.

The jump to L_INTERMEDIATE_ROOT skips, for the certificate being checked:
  - the CRL revocation check            (line 6079)
  - the signature verification          (psVerifySig, line 6138)
  - the key identifier comparison       (line 6158)
  - the issuer keyUsage keyCertSign check (line 6226)
and the certificate ends with authStatus = PS_CERT_AUTH_PASS.

Impact
------
The signatureValue of every root CA certificate is public.  An attacker copies
it into a self-made certificate, chooses the public key and puts an unrelated
name in the issuer field, and obtains a certificate that MatrixSSL reports as
authenticated; as the top of a chain it makes everything below it trusted as
well.  No CA private key is needed and no CA has to cooperate.

The function is reached through matrixValidateCerts(), the entry point of the
TLS stack for both the client and the server role, on TLS 1.2 and TLS 1.3.

Proof
-----
MatrixSSL 4.7.0-open, default build.  Trust store = one root CA ("MX PoC
Root").  The attacker owns an unrelated RSA key and no CA key.

    $ certValidate -c ca.pem -s www.rel.example <chain>          (MatrixSSL's own tool)

    honest leaf signed by the CA                                   PASS
    forged certificate: issuer "CN=Unrelated Issuer", attacker's key,
      signatureValue = copy of the CA's                            PASS     <- should FAIL
    chain [leaf signed by the ATTACKER, forged CA certificate
      with the copied signatureValue on top]                       PASS     <- should FAIL

    controls:
    the same forged certificate with a real signature made by the
      attacker's own key                                           FAIL (Distinguished Name Match)
    chain [leaf, CA certificate really signed by the attacker]     FAIL (Distinguished Name Match)
    copied signatureValue shortened by one byte                    FAIL (Distinguished Name Match)
    copied signatureValue, but issuer DN = the CA's subject DN     FAIL (Signature Validation)

Library level, matrixValidateCerts() on the forged chain:

    [0] subject="www.rel.example" issuer="Forged Sub"      signatureValue = 17 3d 39 0f ...
        signatureValue identical to trusted[0]: no;  issuer == trusted[0] subject: no
    [1] subject="Forged Sub"      issuer="Unrelated Issuer"  signatureValue = a8 54 af b8 ...
        signatureValue identical to trusted[0]: YES; issuer == trusted[0] subject: no
    matrixValidateCerts() -> 0  (chain ACCEPTED)
      chain[0] authStatus=1 (1 = PASS)
      chain[1] authStatus=1 (1 = PASS)

TLS level: OpenSSL s_server presents the same inputs, MatrixSSL's own
apps/ssl/client with "-C ca.pem" reports

    SUCCESS: Validated cert for: www.rel.example

for the forged certificate and for the forged chain on TLS 1.2 and TLS 1.3,
and terminates the connection for the four controls.

Reproducer
----------
    MATRIXSSL_SRC=/path/to/matrixssl-4.7.0-open ./poc/repro.sh

The directory `poc/` holds the generator (gen.py), the certificates, poc.c,
repro.sh and a captured run (transcript.txt).  Only 127.0.0.1
is used.  Exit status 0 when the behaviour above is reproduced.

Discovery
---------
Manual review of the certificate verification code of the latest release,
aided by an LLM-based coding agent, followed by differential testing of the
same chains against OpenSSL, GnuTLS, LibreSSL, Go and BearSSL (all reject
them) and reduction to the minimal inputs above.  Not reported to the vendor:
the open-source project was discontinued in July 2023 and its repository was
removed, so there is no vendor security contact for this code.  Whether the
commercial successor (Rambus TLS Toolkit) shares the code is unknown to me.
