# MatrixSSL 4.7.0-open: Out-of-bounds read in the PEM decoders: input searched as a NUL-terminated string



Where
-----
Three PEM functions of crypto/keyformat/pem_decode_mem.c take (buffer, length) and then use
Strstr on the buffer as if it were a C string:

    psPemCheckOk (90-93):
        if (((start = Strstr((char *) pemBuf, "-----BEGIN")) != NULL) &&
            ((start = Strstr((char *) pemBuf, "PRIVATE KEY-----")) != NULL) &&
            ((end = Strstr(start, "-----END")) != NULL) &&
            (Strstr(end, "PRIVATE KEY-----") != NULL))
    psPemDecode (196-197):
        if (Strstr((char *) keyBuf, "Proc-Type:") &&
            Strstr((char *) keyBuf, "4,ENCRYPTED"))
    psPemCertBufToList (329-331):
        ((start = (unsigned char *) Strstr((char *) chFileBuf, "-----BEGIN")) != NULL) &&
        ((start = (unsigned char *) Strstr((char *) chFileBuf, "CERTIFICATE-----")) != NULL) &&
        ((end = (unsigned char *) Strstr((char *) start, "-----END")) != NULL) &&

pemBufLen, keyBufLen and len are not used for these searches.  A PEM text that has no END line makes
the search for "-----END" run past the end of the buffer.

The memory-loading entry points reach all three: matrixSslLoadKeysMem() -> matrixSslLoadKeyMaterialMem
-> matrixSslAddTrustAnchors (matrixssl/matrixsslKeys.c:128) -> psX509ParseCertData ->
psPemCertBufToList for the certificate and CA buffers, and -> sslLoadKeyPair (matrixsslKeys.c:386) ->
psPemTryDecode -> psPemCheckOk for the key buffer.  The case needs a buffer that has no terminator at
the length passed in; buffers that the library itself loads from a file have one (psGetFileBuf
allocates the file size plus one and zeroes it).

Impact
------
Unbounded read past a heap buffer holding PEM text that lacks a marker, in an application that
loads the text from memory without a terminator.  The search stops at the first zero byte in
adjoining memory.  If the search finds marker text beyond the buffer, the following Base64 decode
works on data outside the buffer.

Proof
-----
MatrixSSL 4.7.0-open, default configuration, AddressSanitizer, the probe of the reproducer
(each buffer is a heap block of exactly the size of the text, without a terminator):

    input and entry point                                   result (AddressSanitizer)
    a PEM certificate without END line, as the CA buffer
    of matrixSslLoadKeysMem                                 READ of size 1067, psPemCertBufToList
                                                            pem_decode_mem.c:331, 0 bytes after the 1077-byte region
    a complete PEM certificate, handed to psPemTryDecode    READ of size 1104, psPemCheckOk pem_decode_mem.c:91,
                                                            0 bytes after the 1103-byte region

Reproducer
----------
`poc/` contains:

  cert_no_end.pem              input
  cert_text.pem                input
  gen.py, common.py            regenerate the inputs (output committed)
  repro.sh                     entry point (bash)
  transcript.txt               captured run
  build.sh                     builds a copy of MatrixSSL 4.7.0-open with AddressSanitizer
  mx_probe.c                   the probe program: hands an input to a parser with exactly the length of the input

    MATRIXSSL_SRC=/path/to/matrixssl-4.7.0-open ./poc/repro.sh

  MATRIXSSL_SRC   source tree of 4.7.0-open (the default configuration is used)
  WORK            optional build directory (default /tmp/mx-poc-19); the build is reused on later runs

Only files are used.  Exit status 0 when the run completed; the sanitizer report is in the output.

Output of the run of 2026-12-17 (4.7.0-open, default configuration, AddressSanitizer):

    == - - cert_no_end.pem
    ERROR: AddressSanitizer: heap-buffer-overflow
    READ of size 1067
        #0 psPemCertBufToList crypto/keyformat/pem_decode_mem.c:331:39
        #1 psX509ParseCertData crypto/keyformat/x509.c:253:11
        #2 matrixSslAddTrustAnchors matrixssl/matrixsslKeys.c:128:15
    is located 0 bytes after 1077-byte region
    
    == a complete PEM certificate in a heap block of exactly its size, handed to psPemTryDecode
    ERROR: AddressSanitizer: heap-buffer-overflow
    READ of size 1104
        #0 psPemCheckOk crypto/keyformat/pem_decode_mem.c:91:23
        #1 psPemTryDecode crypto/keyformat/pem_decode_mem.c:52:13
    is located 0 bytes after 1103-byte region


Affected versions
-----------------
MatrixSSL open-source releases 4.0.0-open through 4.7.0-open.  The inputs of the reproducer reproduce the report on every open-source release tree from 4-0-0-open to 4-7-0-open, rebuilt with AddressSanitizer; 3-9-5-open and earlier do not have these functions.

Discovery
---------
Manual review of the parser code of the latest release, aided by an LLM-based coding agent, and the input handed to the library with its exact length under AddressSanitizer.
