# MatrixSSL 4.7.0-open: Out-of-bounds read in the PEM certificate list parser via overlapping BEGIN and END markers



Where
-----
psPemCertBufToList() finds the four markers with independent searches and does not check
their order (crypto/keyformat/pem_decode_mem.c:326-356):

        if (((start = (unsigned char *) Strstr((char *) chFileBuf, "-----BEGIN")) != NULL) &&
            ((start = (unsigned char *) Strstr((char *) chFileBuf, "CERTIFICATE-----")) != NULL) &&
            ((end = (unsigned char *) Strstr((char *) start, "-----END")) != NULL) &&
            ((endTmp = (unsigned char *) Strstr((char *) end, "CERTIFICATE-----")) != NULL))
        {
            start += l;                                          /* l = 16 */
            ...
            current->len = (uint16_t) (end - start);              /* 349 */
            ...
        rc = psBase64decode(start, current->len, ...);            /* 374 */

For the text

    -----BEGIN CERTIFICATE-----END CERTIFICATE-----<newline>
    QUJDRA<newline>
    -----END CERTIFICATE-----<newline>

`start` is the byte after "CERTIFICATE-----" of the BEGIN line, and "-----END" is found in that same
line: the five dashes that follow CERTIFICATE plus the word END.  So `end` is five bytes before
`start`, `end - start` is -5, and the cast to uint16_t makes it 65531.  psBase64decode then reads
65531 bytes starting at `start` (crypto/keyformat/base64.c:84).

The function is used for CA certificates and certificate chains loaded by name or from memory
(matrixSslLoadKeysMem -> matrixSslAddTrustAnchors, matrixssl/matrixsslKeys.c:128).

Impact
------
Read of up to 65531 bytes past an 81-byte heap buffer while loading a trust anchor.  The decoded
bytes are not returned to the attacker.

Proof
-----
MatrixSSL 4.7.0-open, default configuration, AddressSanitizer, the probe of the reproducer:

    input and entry point                              result
    the 81-byte text above, as the CA buffer of matrixSslLoadKeysMem
                                                      heap-buffer-overflow READ of size 1, base64.c:84,
                                                      0 bytes after 81-byte region
    the same text handed to psPemCertBufToList        heap-buffer-overflow READ of size 1, base64.c:84,
                                                      0 bytes after 81-byte region

The same file loaded by name (the example client with `-C`, i.e. psX509ParseCertFile) gives the
same report at base64.c:84.

Reproducer
----------
`poc/` contains:

  overlap.pem                  input
  gen.py, common.py            regenerate the inputs (output committed)
  repro.sh                     entry point (bash)
  transcript.txt               captured run
  build.sh                     builds a copy of MatrixSSL 4.7.0-open with AddressSanitizer
  mx_probe.c                   the probe program: hands an input to a parser with exactly the length of the input

    MATRIXSSL_SRC=/path/to/matrixssl-4.7.0-open ./poc/repro.sh

  MATRIXSSL_SRC   source tree of 4.7.0-open (the default configuration is used)
  WORK            optional build directory (default /tmp/mx-poc-20); the build is reused on later runs

Only files are used.  Exit status 0 when the run completed; the sanitizer report is in the output.

Output of the run of 2026-12-17 (4.7.0-open, default configuration, AddressSanitizer):

    == - - overlap.pem
    ERROR: AddressSanitizer: heap-buffer-overflow
    READ of size 1
        #0 psBase64decode crypto/keyformat/base64.c:84:13
        #1 psPemCertBufToList crypto/keyformat/pem_decode_mem.c:374:14
        #2 psX509ParseCertData crypto/keyformat/x509.c:253:11
    is located 0 bytes after 81-byte region
    
    == the same text handed to psPemCertBufToList
    ERROR: AddressSanitizer: heap-buffer-overflow
    READ of size 1
        #0 psBase64decode crypto/keyformat/base64.c:84:13
        #1 psPemCertBufToList crypto/keyformat/pem_decode_mem.c:374:14
    is located 0 bytes after 81-byte region


Affected versions
-----------------
MatrixSSL open-source releases 4.0.0-open through 4.7.0-open.  The input of the reproducer reproduces the report on every open-source release tree from 4-0-0-open to 4-7-0-open, rebuilt with AddressSanitizer; 3-9-5-open and earlier do not have this function.

Discovery
---------
Manual review of the parser code of the latest release, aided by an LLM-based coding agent, and the input handed to the library with its exact length under AddressSanitizer.
