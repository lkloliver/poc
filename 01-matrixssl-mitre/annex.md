# Annex: other issues found in the same code (MatrixSSL 4.7.0-open)

These are listed for completeness.  Only the issue in the main description is
requested as a CVE from this package; the rest are provided in case MITRE or
a vendor wants the full picture.  All were reproduced on 4.7.0-open and on
4.6.0-open.  (The raw logs under evidence/ also contain a run of the empty
trust store behaviour, which has its own package next to this one.)

## A. IPv6 iPAddress SAN compared as IPv4 (reproducer: PoC section 5)

matrixssl/matrixssl.c:2603-2617 (the `GN_IP` case of the expectedName check)
formats the first four octets of an iPAddress SAN as an IPv4 dotted string and
compares it with the expected name.  The length of the SAN is not checked (the
parser, crypto/keyformat/x509.c:3150-3156, only requires at least four
octets).  A leaf whose only SAN is the IPv6 address 7f00:1::1234 therefore
passes an IPv4 check for 127.0.0.1:

    certValidate -c ca.pem -s 127.0.0.1 ip6/leaf6_a.pem     -> PASS
    certValidate -c ca.pem -s 127.0.0.1 ip6/leaf6_b.pem     -> FAIL (SAN 2001:db8::1)
    certValidate -c ca.pem -s 127.0.0.1 ip6/leaf4.pem       -> PASS (SAN 127.0.0.1, positive control)

Also seen at the TLS level with the example client connecting to 127.0.0.1.
Precondition: a certificate carrying such a SAN (possible in a private PKI;
public CAs do not normally issue it), so this is not requested as a CVE.

## B. Global CRL cache poisoning by a chain that fails validation

When an application follows the pattern of the example client
(apps/ssl/client.c:2240-2333: CRLs obtained from peers are put into the
global CRL cache unauthenticated and authenticated later against the peer
chain), a validation attempt that is bound to fail can leave
`authenticated = 1` on an attacker-signed CRL in the global cache
(crypto/keyformat/crl.c:586-589, 780-835: the not-yet-verified `cert->next`
is used as the authenticator).  Later connections of the same process to
legitimate servers of that CA fail with "Cert was revoked by an
authenticated CRL" (FAIL_REVOKED) on TLS 1.2 and TLS 1.3.  Precondition: the
application uses that CRL pattern and the victim CA is an intermediate.
Evidence (harness and logs, not part of repro.sh): evidence/mx47_reverify.txt
("poison" block), evidence/47-mx2_client_*.txt, evidence/harness-src/.

## C. psCRL_RemoveAll() on an empty cache (robustness)

crypto/keyformat/crl.c:218-235 dereferences the list head without a NULL
check; called on an empty cache the process dies with SIGSEGV (exit 139).
No attacker input; the sibling psCRL_DeleteAll() has the check.

## D. psVerifySig(): the ECC branch ignores the declared signature algorithm

crypto/pubkey/pubkey_verify.c:142-185: only the SM2 case looks at
`signatureAlgorithm`.  A certificate signed with ECDSA by an EC key but
declaring sha256WithRSAEncryption or sha1WithRSAEncryption passes
`certValidate` and the TLS handshake (TLS 1.2 and 1.3); all other libraries
tested reject it.  No forgery is possible (the signature still has to be made
by the issuer's key), so this is an algorithm-identifier consistency issue.

## E. RSA verification overwrites the certificate's signature bytes

crypto/pubkey/rsa_pub.c:305 ("this function writes over the 'in' buffer"):
after an RSA verification the certificate's `signature` field holds the
recovered PKCS#1 block.  The "same certificate" exception in
crypto/keyformat/x509.c:6166-6180 compares signature bytes after that
verification and can then never be true for RSA.  Effect: when the peer sends
its chain including the root (a common RSA root with a subjectKeyIdentifier
and no authorityKeyIdentifier), the handshake is rejected with "Subject and
Issuer Key Id mismatch error" on TLS 1.2 and TLS 1.3; sending [leaf,
intermediate] succeeds.  A false rejection; EC roots are not affected.
Evidence: evidence/mx_ski_probe.txt, evidence/mxski_tls.txt,
evidence/harness-src/mx_ski_probe.c.
