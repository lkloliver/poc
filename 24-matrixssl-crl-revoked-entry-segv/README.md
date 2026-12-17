# MatrixSSL 4.7.0-open: Crash in the CRL parser when a revoked-certificate entry overruns its declared length



Where
-----
psX509ParseCRL() walks the list of revoked certificates (crypto/keyformat/crl.c:1076-1131):

        while (glen > 0)
        {
            revStart = p;
            if (getAsnSequence32(&p, (uint32) (end - p), &ilen, 0) < 0)   /* 1079: length of the entry */
            { ... }
            start = p;
            if ((rc = getSerialNum(pool, &p, ilen, &curr->serial,       /* 1086: bounded by ilen */
                    &curr->serialLen)) < 0)
            { ... }
            /* revocationDate */
            if ((end - p) < 1 || ((*p != ASN_UTCTIME) &&              /* 1095: bounded by end only */
                    (*p != ASN_GENERALIZEDTIME)))
            { ... }
            timetag = *p;
            p++;
            if (getAsnLength(&p, (uint32) (end - p), &timelen) < 0 || ...)
            { ... }
            ...
            /* skipping crlEntryExtensions */
            p += ilen - (uint32) (p - start);                           /* 1124 */
            if (glen < (uint32) (p - revStart))
            { ... }
            glen -= (uint32) (p - revStart);

The serial number is bounded by the entry length ilen; the two header bytes of the revocation date
are consumed as well and are not.  With ilen equal to the length of the serial number, p - start is
ilen + 2 at line 1124, the uint32 subtraction wraps to 0xFFFFFFFE, and p moves about 4 GB past the
buffer.  The check that follows casts the difference to uint32 as well, sees ilen + 2, and lets the
loop continue: with bytes left in the list the next entry is read at that position (1079); when the
list is used up, the extension parser is entered with it (1148).  The parser is the exported entry
point psX509ParseCRL() (crypto/cryptoApi.h).

Impact
------
The process crashes with a segmentation fault while parsing the CRL.  Nothing is written.

Proof
-----
MatrixSSL 4.7.0-open, default configuration, AddressSanitizer, the probe of the reproducer calling
psX509ParseCRL with CRLs built by gen.py (one revoked entry: a 3-byte serial number and a
revocation date):

    revoked entry / list                       result
    entry declares 18 bytes, list 20           parsed, returns 0                  (control)
    entry declares 3 bytes, list 20            SEGV: read in getAsnSequence32 (asn1.c:197), called at crl.c:1079
    entry declares 3 bytes, list 5             SEGV: read in getExplicitExtensions (x509.c:4130), called at crl.c:1148

In both crashes the faulting address is 85 bytes into the 392-byte input plus 2^32.

Reproducer
----------
`poc/` contains:

  crl_revoked_wrap_loop.der    input
  crl_revoked_wrap_ext.der     input
  crl_revoked_ok.der           control input
  gen.py, common.py            regenerate the inputs (output committed)
  repro.sh                     entry point (bash)
  transcript.txt               captured run
  build.sh                     builds a copy of MatrixSSL 4.7.0-open with AddressSanitizer
  mx_probe.c                   the probe program: hands an input to a parser with exactly the length of the input

    MATRIXSSL_SRC=/path/to/matrixssl-4.7.0-open ./poc/repro.sh

  MATRIXSSL_SRC   source tree of 4.7.0-open (the default configuration is used)
  WORK            optional build directory (default /tmp/mx-poc-24); the build is reused on later runs

Only files are used.  Exit status 0 when the run completed; the sanitizer report is in the output.

Output of the run of 2026-12-17 (4.7.0-open, default configuration, AddressSanitizer):

    == control: crl_revoked_ok.der
    psX509ParseCRL -> 0
    returned without a sanitizer report
    
    == crl_revoked_wrap_loop.der
    ERROR: AddressSanitizer: SEGV
    The signal is caused by a READ memory access.
        #0 getAsnSequence32 crypto/keyformat/asn1.c:197:28
        #1 psX509ParseCRL crypto/keyformat/crl.c:1079:21
    
    == crl_revoked_wrap_ext.der
    ERROR: AddressSanitizer: SEGV
    The signal is caused by a READ memory access.
        #0 getExplicitExtensions crypto/keyformat/x509.c:4130:9
        #1 psX509ParseCRL crypto/keyformat/crl.c:1148:13


Affected versions
-----------------
MatrixSSL open-source releases 3.9.0-open through 4.7.0-open.  Both inputs of the reproducer crash on every open-source release tree from 3-9-0-open to 4-7-0-open, rebuilt with AddressSanitizer.  In 3-8-6-open to 3-8-7b-open the same line skips the whole entry after the serial number and cannot wrap.

Discovery
---------
A fuzzing run of the CRL parser by an LLM-based coding agent produced crashing inputs; manual review located the cause at crl.c:1124, and the CRLs of the reproducer were built for that cause.
