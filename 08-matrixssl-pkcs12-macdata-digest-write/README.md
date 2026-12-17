# MatrixSSL 4.7.0-open: Stack buffer overflow in PKCS#12 loading via an oversized MacData digest



Where
-----
psPkcs12ParseMem() (crypto/keyformat/pkcs.c:1430) parses the MacData of the PFX with a 32-byte
stack buffer:

    unsigned char digest[SHA256_HASH_SIZE];          /* pkcs.c:1442 */
    ...
    if ((*p++ != ASN_OCTET_STRING) ||                            /* 1546 */
        getAsnLength(&p, (int32) (end - p), &tmplen) < 0)        /* 1547: against the bytes left in the file */
    {
        psTraceCrypto("Octet digest password integrity parse failure\n");
        rc = PS_PARSE_FAIL;
        goto ERR_PARSE;
    }
    Memcpy(digest, p, tmplen);                       /* pkcs.c:1553 */

tmplen is the length of the digest OCTET STRING, a 16-bit value; it is only checked against the bytes
left in the file, never against sizeof(digest).  The copy of the macSalt that follows has a limit
(`if (tmplen > 20)`, 1562-1567); the digest copy has none.  In 4-3-0-open and earlier the buffer is
digest[SHA1_HASH_SIZE].

The entry point is the public API matrixSslLoadPkcs12Mem() / matrixSslLoadPkcs12()
(matrixssl/matrixsslKeys.c:928), compiled in by default (USE_PKCS12).  The integrity mode of the safe
bags decides whether a password is needed: with a plaintext Data-mode ContentInfo in authSafe there is
nothing to decrypt, and the MAC that uses the password is verified only after the digest has been
copied.

Impact
------
In the default gcc build (_FORTIFY_SOURCE) the process aborts on the copy as soon as the digest is
longer than the buffer.  In a build without _FORTIFY_SOURCE and stack protector (clang) the digest
bytes run over the saved return address of psPkcs12ParseMem: from 600 bytes on the process dies with
SIGSEGV when the function returns.  No password and no valid MAC are needed.  The attacker is
whoever supplies the .p12 file (a client identity package that an application imports).

Proof
-----
MatrixSSL 4.7.0-open, default configuration, AddressSanitizer, the probe of the reproducer calling
matrixSslLoadPkcs12Mem with files built by gen.py:

    MacData digest        result
    20 bytes              returns -41 (MAC mismatch), no report        (control)
    40 bytes              stack-buffer-overflow WRITE of size 40, pkcs.c:1553
    16384 bytes           stack-buffer-overflow WRITE of size 16384, pkcs.c:1553

Without sanitizer: the default gcc build of every release from 3-8-6-open to 4-7-0-open (with
_FORTIFY_SOURCE) terminates with `buffer overflow detected` for the 40-byte digest.  A clang build of
4-7-0-open without _FORTIFY_SOURCE and stack protector returns -41 for digests of up to 512 bytes
and dies with SIGSEGV from 600 bytes on; under the debugger the fault is at the return of
psPkcs12ParseMem, with the saved return address replaced by digest bytes.

Reproducer
----------
`poc/` contains:

  ovf_digest40.p12             input
  ovf_digest16384.p12          input
  ctl_digest20.p12             control input
  gen.py, common.py            regenerate the inputs (output committed)
  repro.sh                     entry point (bash)
  transcript.txt               captured run
  build.sh                     builds a copy of MatrixSSL 4.7.0-open with AddressSanitizer
  mx_probe.c                   the probe program: hands an input to a parser with exactly the length of the input

    MATRIXSSL_SRC=/path/to/matrixssl-4.7.0-open ./poc/repro.sh

  MATRIXSSL_SRC   source tree of 4.7.0-open (the default configuration is used)
  WORK            optional build directory (default /tmp/mx-poc-08); the build is reused on later runs

Only files are used.  Exit status 0 when the run completed; the sanitizer report is in the output.

Output of the run of 2026-12-17 (4.7.0-open, default configuration, AddressSanitizer):

    == control: ctl_digest20.p12
    matrixSslLoadPkcs12Mem -> -41
    returned without a sanitizer report
    
    == ovf_digest40.p12
    ERROR: AddressSanitizer: stack-buffer-overflow
    WRITE of size 40
        #0 psPkcs12ParseMem crypto/keyformat/pkcs.c:1553:9
        #1 matrixSslLoadPkcs12Mem matrixssl/matrixsslKeys.c:928:10
    is located in stack of thread T0 at offset 1200 in frame
        [1168, 1200) 'digest' (line 1442)
    
    == ovf_digest16384.p12
    ERROR: AddressSanitizer: stack-buffer-overflow
    WRITE of size 16384
        #0 psPkcs12ParseMem crypto/keyformat/pkcs.c:1553:9
        #1 matrixSslLoadPkcs12Mem matrixssl/matrixsslKeys.c:928:10
    is located in stack of thread T0 at offset 1200 in frame
        [1168, 1200) 'digest' (line 1442)


Affected versions
-----------------
MatrixSSL open-source releases 3.8.6-open through 4.7.0-open; 3-8-4-open and 3-8-3-open have no PKCS#12 loader in the default build.  The unchecked copy is in the source of every release from 3-8-6-open, and the default build (gcc, _FORTIFY_SOURCE) of every release from 3-8-6-open to 4-7-0-open performs the copy and terminates with `buffer overflow detected`.

Discovery
---------
Manual review of the parser code of the latest release, aided by an LLM-based coding agent, and the input handed to the library with its exact length under AddressSanitizer.
