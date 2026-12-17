# MatrixSSL 4.7.0-open: Heap buffer overflow in the TLS 1.2 client via a long supported_signature_algorithms list in CertificateRequest



Where
-----
The client parses the CertificateRequest message of a TLS 1.2 server in
parseCertificateRequest() (matrixssl/hsDecode.c:2492).  The length of the supported_signature_algorithms
list is checked against the bytes left in the message only (2553-2560), and every entry is then stored:

        while (len >= 2)
        {
            uint32_t val = HASH_SIG_MASK(c[0], c[1]);
            keySelect->peerSigAlgs[nSigAlg++] = val;      /* hsDecode.c:2566 */
            ssl->peerSigAlg |= val;
            c += 2;
            len -= 2;
        }

peerSigAlgs is `uint16_t peerSigAlgs[32]` (matrixssl/matrixsslApiTypes.h:249; the limit
TLS_MAX_SIGNATURE_ALGORITHMS is 32, matrixssl/matrixsslApiLimits.h:66).  Nothing compares nSigAlg with
that limit.  The server-side parser of the same list (tlsParseSignatureAlgorithms, extDecode.c:119-122)
has the check; this copy does not.

The array sits at offset 2434 of the 8080-byte ssl_t object, so with up to 2823 entries the words land
on the fields and pointers behind the array inside the session object; from 2824 entries on the write
leaves the heap allocation.  HASH_SIG_MASK (matrixssl/matrixssllib.h:530) turns each pair of bytes into
one of 16 different 16-bit values; the number of entries, and therefore the length and the stopping
point of the overwrite, is chosen by the server.  A single handshake message holds at most 65535
bytes, so up to 32760 entries (65520 bytes) are written.

The state machine accepts a CertificateRequest in the position of ServerHelloDone
(matrixssl/sslDecode.c:2094-2105), which is where the fake server of the reproducer puts it.  The
code is compiled in the default configuration (USE_CLIENT_SIDE_SSL, USE_CLIENT_AUTH, not
USE_ONLY_PSK_CIPHER_SUITE).

Impact
------
A client that has TLS 1.2 enabled and reaches the CertificateRequest step (the server's certificate
chain must have been accepted first) is crashed by the server: from 100 entries on the client dies
with SIGSEGV.  Up to 2823 entries the words land on the fields and pointers behind the array inside
the session object; from 2824 entries on the write leaves the 8080-byte heap allocation.  The
written words have 16 possible values each and the number of entries is chosen by the server, so the
length and the end position of the overwrite are under its control.

Proof
-----
MatrixSSL 4.7.0-open, default configuration, AddressSanitizer; the example client of the
distribution (`-V 3`, CA loaded) against the fake server of the reproducer over a real TCP connection
on 127.0.0.1:

    supported_signature_algorithms entries    result
    32                                       handshake continues          (control)
    100, 256, 1000                           SEGV in matrixSslChooseClientKeys (matrixssl/tlsSelectKeys.c:252),
                                             called from parseCertificateRequest: a pointer of the session
                                             object was overwritten
    2823                                     SEGV in free (matrixssl/sslDecode.c:1506): the pointer to the
                                             handshake buffer was overwritten
    2824, 8000                               heap-buffer-overflow WRITE of size 2, hsDecode.c:2566,
                                             0 bytes after the 8080-byte session object

Without sanitizer (the default gcc build of 4.7.0-open) 100 to 8000 entries end in SIGSEGV and
32000 entries in an abort.

Reproducer
----------
`poc/` contains:

  fake_server.py               the TLS 1.2 server side (no TLS library needed)
  certs/                       CA and server certificate for 127.0.0.1
  gen_certs.py                 makes certs/ (openssl; output committed)
  repro.sh                     entry point (bash)
  transcript.txt               captured run
  build.sh                     builds a copy of MatrixSSL 4.7.0-open with AddressSanitizer

    MATRIXSSL_SRC=/path/to/matrixssl-4.7.0-open ./poc/repro.sh

  MATRIXSSL_SRC   source tree of 4.7.0-open (the default configuration is used)
  WORK            optional build directory (default /tmp/mx-poc-07); the build is reused on later runs

Only files and 127.0.0.1 are used.  Exit status 0 when the run completed; the sanitizer report is in the output.

Output of the run of 2026-12-17 (4.7.0-open, default configuration, AddressSanitizer):

    == control: the handshake continues
    client exit status 0
    SUCCESS: Validated cert for: 127.0.0.1.
    
    == a CertificateRequest with 8000 signature algorithms
    client exit status 1
    ERROR: AddressSanitizer: heap-buffer-overflow
    WRITE of size 2
        #0 parseCertificateRequest matrixssl/hsDecode.c:2566:47
        #1 parseSSLHandshake matrixssl/sslDecode.c:2911:14
        #2 matrixSslDecodeTls12AndBelow matrixssl/sslDecode.c:1500:14
    is located 0 bytes after 8080-byte region


Affected versions
-----------------
MatrixSSL open-source releases 4.0.0-open through 4.7.0-open.  The flight of the reproducer was run against the example client of every open-source release tree rebuilt with AddressSanitizer and reproduces the report on 4-0-0-open to 4-7-0-open.  3-9-5-open and earlier accumulate the list into a mask and have no fixed-size array.

Discovery
---------
Manual review of the handshake message parsers of the latest release, aided by an LLM-based coding agent, and the example client of the distribution run against a scripted TLS 1.2 server under AddressSanitizer.
