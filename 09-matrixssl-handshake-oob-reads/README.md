# MatrixSSL 4.7.0-open: Out-of-bounds reads in the TLS 1.2 client's parsing of handshake messages



Where
-----
A handshake message that arrives in more than one record is assembled in a buffer of exactly the
message size (`fragMessage = psMalloc(ssl->hsPool, ssl->fragTotal)`, matrixssl/sslDecode.c:2546), so
every read at the end of the message is a read past a heap allocation.  Seven places in the TLS 1.2
client read a length byte, a tag byte or a structure header without checking that the message has any
byte left:

parseCertificateRequest (matrixssl/hsDecode.c:2603)
    The certificate_authorities list declares a length L and holds one entry that also declares L and
    exactly L bytes.  The counting loop subtracts `len -= (2 + certLen)` (2612), which wraps, and the
    next entry length `certLen = GETSHORT(c)` is read at the end of the message.

ServerHelloExt (matrixssl/extDecode.c:1227)
    An ec_point_formats extension with an empty data field, as the last extension of the ServerHello:
    `if (*c++ != (extLen - 1))` reads the list length byte.

parseCertificate (matrixssl/hsDecode.c:2992)
    The certificate list declares three bytes more than it holds.  The loop `while (certChainLen >= 3)`
    (2988) runs once more and reads the next 3-byte certificate length at the end of the message.

parse_single_cert (crypto/keyformat/x509.c:1083)
    A certificate that ends right after its SubjectPublicKeyInfo:
    `if (*p != (ASN_SEQUENCE | ASN_CONSTRUCTED))` reads the tag of the first optional field.

ocspParseBasicResponse (crypto/keyformat/x509.c:6818, 6829, 6845)
    The signature field of a stapled BasicOCSPResponse is missing (the tag byte at 6818 is read past
    the end), or it is an empty BIT STRING `03 00` (the unused-bits byte at 6829), or it is `03 00 00`:
    `glen--` (6834) wraps the uint16_t to 0xFFFF and 6845 reads from p + 0xFFFF.

psOcspParseResponse (crypto/keyformat/x509.c:6976)
    A ResponseBytes structure that ends after the responseType OID: the tag of the response OCTET
    STRING is read past the end.

getAsnEnumerated (crypto/keyformat/asn1.c:306)
    A zero-length ENUMERATED as the responseStatus of the OCSP response (`30 02 0A 00`): the length
    check at 296 passes and `if (*p & 0x80)` reads the first value byte.

Impact
------
Out-of-bounds reads of single bytes past a heap buffer in a TLS 1.2 client, by the server it
connects to; for the BIT STRING `03 00 00` the wrapped length makes the client read 65535 bytes past
the buffer, and the read ends in a crash when that address is not mapped.  The bytes are not written
anywhere and the handshake fails afterwards.  The ServerHello case needs only a TLS 1.2 connection;
the Certificate cases are parsed before the server's certificate is validated; the OCSP cases need a
client that requested OCSP stapling; the CertificateRequest case is reached after the client accepted
the server's certificate.

Proof
-----
MatrixSSL 4.7.0-open, default configuration, AddressSanitizer; the example client of the
distribution against the fake server of the reproducer over a real TCP connection on 127.0.0.1, each
message sent in two records:

    message                                               read (AddressSanitizer)            site
    CertificateRequest: CA name list wrapping              READ of size 1                     hsDecode.c:2603
    ServerHello: empty ec_point_formats at the end         READ of size 1                     extDecode.c:1227
    Certificate: list length three bytes too large         READ of size 1                     hsDecode.c:2992
    Certificate: certificate ending after its public key   READ of size 1                     x509.c:1083
    CertificateStatus: empty signature BIT STRING          READ of size 1                     x509.c:6829
    CertificateStatus: signature BIT STRING missing        READ of size 1                     x509.c:6818
    CertificateStatus: BIT STRING 03 00 00               READ of size 1, wild pointer        x509.c:6845
    CertificateStatus: no response OCTET STRING            READ of size 1                     x509.c:6976
    CertificateStatus: empty ENUMERATED responseStatus     READ of size 1                     asn1.c:306

The three control flights (a well-formed handshake, a well-formed stapled response, the cut
certificate in one record) complete without a report.  The certificate and the OCSP responses handed
to psX509ParseCert and psOcspParseResponse with their exact length give the same reports.

Reproducer
----------
`poc/` contains:

  fake_server.py               the TLS 1.2 server side (no TLS library needed)
  certs/                       CA and server certificate for 127.0.0.1
  gen_certs.py                 makes certs/ (openssl; output committed)
  ocsp_ok.der                  control input: a signed OCSP response for the server certificate
  cert_spki_end.der            a self-signed certificate cut off after its public key
  ocsp_empty_signature.der     the response with an empty signature BIT STRING
  ocsp_no_signature.der        the response without the signature field
  ocsp_empty_signature_00.der  the response with the BIT STRING 03 00 00
  ocsp_no_response_octets.der  a 20-byte response without the response OCTET STRING
  ocsp_empty_status.der        a four-byte response with an empty responseStatus
  gen_*.py, common.py          regenerate the inputs (output committed)
  repro.sh                     entry point (bash)
  transcript.txt               captured run
  build.sh                     builds a copy of MatrixSSL 4.7.0-open with AddressSanitizer

    MATRIXSSL_SRC=/path/to/matrixssl-4.7.0-open ./poc/repro.sh

  MATRIXSSL_SRC   source tree of 4.7.0-open (the default configuration is used)
  WORK            optional build directory (default /tmp/mx-poc-09); the build is reused on later runs

Only files and 127.0.0.1 are used.  Exit status 0 when the run completed; the sanitizer report is in the output.

Output of the run of 2026-12-17 (4.7.0-open, default configuration, AddressSanitizer):

    == control: the handshake continues
    client exit status 0
    SUCCESS: Validated cert for: 127.0.0.1.
    
    == control: a well-formed stapled OCSP response is parsed
    client exit status 0
    SUCCESS: Validated cert for: 127.0.0.1.
    
    == control: a certificate that ends after its public key, sent in one record, is rejected
    client exit status 0
    0 bytes received
    
    == CertificateRequest: the CA name list declares the length of its only entry
    client exit status 1
    ERROR: AddressSanitizer: heap-buffer-overflow
    READ of size 1
        #0 parseCertificateRequest matrixssl/hsDecode.c:2603:23
        #1 parseSSLHandshake matrixssl/sslDecode.c:2911:14
        #2 matrixSslDecodeTls12AndBelow matrixssl/sslDecode.c:1500:14
    is located 0 bytes after 1076-byte region
    
    == ServerHello: an empty ec_point_formats extension at the end
    client exit status 1
    ERROR: AddressSanitizer: heap-buffer-overflow
    READ of size 1
        #0 ServerHelloExt matrixssl/extDecode.c:1227:13
        #1 parseServerHelloExtensions matrixssl/extDecode.c:1005:19
        #2 parseServerHello matrixssl/hsDecode.c:1765:14
    is located 0 bytes after 59-byte region
    
    == Certificate: the list declares three bytes more than it holds
    client exit status 1
    ERROR: AddressSanitizer: heap-buffer-overflow
    READ of size 1
        #0 parseCertificate matrixssl/hsDecode.c:2992:19
        #1 parseSSLHandshake matrixssl/sslDecode.c:2775:14
        #2 matrixSslDecodeTls12AndBelow matrixssl/sslDecode.c:1500:14
    is located 0 bytes after 825-byte region
    
    == Certificate: a certificate that ends after its public key
    client exit status 1
    ERROR: AddressSanitizer: heap-buffer-overflow
    READ of size 1
        #0 parse_single_cert crypto/keyformat/x509.c:1083:9
        #1 psX509ParseCert crypto/keyformat/x509.c:1488:14
        #2 parseCertificate matrixssl/hsDecode.c:3010:25
    is located 0 bytes after 456-byte region
    
    == CertificateStatus: the signature BIT STRING is empty
    client exit status 1
    ERROR: AddressSanitizer: heap-buffer-overflow
    READ of size 1
        #0 ocspParseBasicResponse crypto/keyformat/x509.c:6829:9
        #1 psOcspParseResponse crypto/keyformat/x509.c:7000:19
        #2 parseCertificateStatus matrixssl/hsDecode.c:2343:10
    is located 0 bytes after 239-byte region
    
    == CertificateStatus: the signature BIT STRING is missing
    client exit status 1
    ERROR: AddressSanitizer: heap-buffer-overflow
    READ of size 1
        #0 ocspParseBasicResponse crypto/keyformat/x509.c:6818:9
        #1 psOcspParseResponse crypto/keyformat/x509.c:7000:19
        #2 parseCertificateStatus matrixssl/hsDecode.c:2343:10
    is located 0 bytes after 237-byte region
    
    == CertificateStatus: the BIT STRING is 03 00 00
    client exit status 1
    ERROR: AddressSanitizer: heap-buffer-overflow
    READ of size 1
        #0 ocspParseBasicResponse crypto/keyformat/x509.c:6845:13
        #1 psOcspParseResponse crypto/keyformat/x509.c:7000:19
        #2 parseCertificateStatus matrixssl/hsDecode.c:2343:10
    Address is a wild pointer
    
    == CertificateStatus: the response has no response OCTET STRING
    client exit status 1
    ERROR: AddressSanitizer: heap-buffer-overflow
    READ of size 1
        #0 psOcspParseResponse crypto/keyformat/x509.c:6976:14
        #1 parseCertificateStatus matrixssl/hsDecode.c:2343:10
        #2 parseSSLHandshake matrixssl/sslDecode.c:2789:14
    is located 0 bytes after 28-byte region
    
    == CertificateStatus: the responseStatus is an empty ENUMERATED
    client exit status 1
    ERROR: AddressSanitizer: heap-buffer-overflow
    READ of size 1
        #0 getAsnEnumerated crypto/keyformat/asn1.c:306:9
        #1 psOcspParseResponse crypto/keyformat/x509.c:6920:9
        #2 parseCertificateStatus matrixssl/hsDecode.c:2343:10
    is located 0 bytes after 12-byte region


Affected versions
-----------------
MatrixSSL open-source releases 3.8.3-open through 4.7.0-open; 3.8.3-open is the oldest public release.  Every open-source release tree from 3-8-4-open to 4-7-0-open was rebuilt with AddressSanitizer; the flights were run against its example client and the inputs were also handed to the parser functions.  By site: the ServerHello, Certificate and certificate-end reads reproduce from 3-8-4-open to 4-7-0-open, and 3-8-3-open has the same code; the CertificateRequest read reproduces from 4-0-0-open to 4-7-0-open, the older releases having no counting loop; the OCSP reads reproduce from 3-9-0-open to 4-7-0-open with the responses handed to psOcspParseResponse and from 4-0-0-open to 4-7-0-open with the flights, the 3.8.x releases having no OCSP response parser in the default configuration.

Discovery
---------
Manual review of the handshake message parsers of the latest release, aided by an LLM-based coding agent, and the example client of the distribution run against a scripted TLS 1.2 server under AddressSanitizer.
