/* Probe for MatrixSSL parsers.
 * The input file is read into a heap block of exactly its size and handed to the parser
 * together with that length (no slack, no terminator), which is what the callers inside
 * the library do with handshake data.
 *
 * Usage: mx_probe cert|crl|ocsp|pem|pemlist|rsapub <file>
 *        mx_probe rsapubmem <file>       (a PEM public key passed as the key of an identity)
 *        mx_probe p12 <file> [import-password]
 *        mx_probe keys <cert-file|-> <key-file|-> <ca-file|->
 *          matrixSslLoadKeysMem with each given buffer in its own exact-size heap block
 *
 * Compile-time switches for older releases (not needed for 4.7.0-open):
 *   -DOLD_FILE_API      the release has matrixSslLoadPkcs12 (file path) only
 *   -DMX_NO_PEM_API     the release has no psPemTryDecode / psPemCertBufToList
 *   -DMX_NO_RSA_PUB_API the release has no psRsaParsePubKeyMem
 *   -DMX_NO_CRL         the release has no CRL parser
 *   -DMX_NO_OCSP        the release has no OCSP response parser
 *   -DMX_NO_P12         the release has no PKCS#12 loader
 *   -DMX_NO_KEYS_MEM    the release has no matrixSslLoadKeysMem
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "matrixssl/matrixsslApi.h"

extern int32 psX509ParseCert(psPool_t *pool, const unsigned char *pp, uint32 size,
        psX509Cert_t **outcert, int32 flags);
extern void psX509FreeCert(psX509Cert_t *cert);

static unsigned char *slurp(const char *path, long *len)
{
    FILE *f = fopen(path, "rb");
    unsigned char *buf;
    if (f == NULL) { perror(path); exit(2); }
    fseek(f, 0, SEEK_END); *len = ftell(f); fseek(f, 0, SEEK_SET);
    buf = malloc((size_t)*len);            /* exactly the file size */
    if (buf == NULL || fread(buf, 1, (size_t)*len, f) != (size_t)*len) { fprintf(stderr, "read failed\n"); exit(2); }
    fclose(f);
    return buf;
}

int main(int argc, char **argv)
{
    long n;
    unsigned char *buf;
    int32 rc;

    if (argc < 3 || (strcmp(argv[1], "keys") == 0 && argc != 5)) { fprintf(stderr, "usage: %s cert|crl|ocsp|pem|pemlist|rsapub|p12 <file> [password] | keys <cert|-> <key|-> <ca|->\n", argv[0]); return 2; }
    if (strcmp(argv[1], "keys") == 0) {
        buf = NULL; n = 0;
    } else {
        buf = slurp(argv[2], &n);
        printf("%s: %ld bytes at %p..%p\n", argv[2], n, buf, buf + n);
    }
    fflush(stdout);

    if (strcmp(argv[1], "cert") == 0) {
        psX509Cert_t *cert = NULL;
        rc = psX509ParseCert(NULL, buf, (uint32)n, &cert, 0);
        printf("psX509ParseCert -> %d\n", rc);
        if (cert != NULL) psX509FreeCert(cert);
#ifndef MX_NO_CRL
    } else if (strcmp(argv[1], "crl") == 0) {
        psX509Crl_t *crl = NULL;
        rc = psX509ParseCRL(NULL, &crl, buf, (int32)n);
        printf("psX509ParseCRL -> %d\n", rc);
        if (crl != NULL) psX509FreeCRL(crl);
#endif
#ifndef MX_NO_OCSP
    } else if (strcmp(argv[1], "ocsp") == 0) {
        psOcspResponse_t response;
        unsigned char *c = buf;
        memset(&response, 0, sizeof(response));
        rc = psOcspParseResponse(NULL, (int32)n, &c, buf + n, &response);
        printf("psOcspParseResponse -> %d\n", rc);
        psX509FreeCert(response.OCSPResponseCert);
#endif
#ifndef MX_NO_PEM_API
    } else if (strcmp(argv[1], "pem") == 0) {
        unsigned char *der = NULL;
        psSizeL_t derLen = 0;
        rc = psPemTryDecode(NULL, buf, (psSizeL_t)n, PEM_TYPE_ANY, NULL, &der, &derLen);
        printf("psPemTryDecode -> %d (derLen %lu)\n", rc, (unsigned long)derLen);
        free(der);
    } else if (strcmp(argv[1], "pemlist") == 0) {
        psList_t *list = NULL, *e;
        rc = psPemCertBufToList(NULL, buf, (psSizeL_t)n, &list);
        printf("psPemCertBufToList -> %d\n", rc);
        for (e = list; e != NULL; e = e->next) free(e->item);
        psFreeList(list, NULL);
#endif
#ifndef MX_NO_RSA_PUB_API
    } else if (strcmp(argv[1], "rsapub") == 0) {
        /* A PEM public key file is a NUL-terminated text: keep the terminator, hand over the
           text length only. */
        psRsaKey_t key;
        unsigned char *text = malloc((size_t)n + 1);
        memset(&key, 0, sizeof(key));
        memcpy(text, buf, (size_t)n); text[n] = '\0';
        rc = psRsaParsePubKeyMem(NULL, text, (psSizeL_t)n, "", &key);
        printf("psRsaParsePubKeyMem -> %d\n", rc);
        free(text);
#endif
#ifndef MX_NO_KEYS_MEM
    } else if (strcmp(argv[1], "keys") == 0 && argc == 5) {
        /* The public loader for key material held in memory: certificate, private key and
           CA buffers, each passed with its length. */
        sslKeys_t *keys = NULL;
        unsigned char *cert = NULL, *priv = NULL, *ca = NULL;
        long certLen = 0, privLen = 0, caLen = 0;
        if (strcmp(argv[2], "-") != 0) cert = slurp(argv[2], &certLen);
        if (strcmp(argv[3], "-") != 0) priv = slurp(argv[3], &privLen);
        if (strcmp(argv[4], "-") != 0) ca = slurp(argv[4], &caLen);
        if (matrixSslOpen() < PS_SUCCESS || matrixSslNewKeys(&keys, NULL) < PS_SUCCESS) { printf("init failed\n"); return 1; }
        rc = matrixSslLoadKeysMem(keys, cert, (int32)certLen, priv, (int32)privLen, ca, (int32)caLen, NULL);
        printf("matrixSslLoadKeysMem -> %d\n", rc);
        fflush(stdout);
        matrixSslDeleteKeys(keys);
        matrixSslClose();
        free(cert); free(priv); free(ca);
#endif
#ifndef MX_NO_RSA_PUB_API
    } else if (strcmp(argv[1], "rsapubmem") == 0) {
        /* The public loader, given a public key where a private key is expected. */
        sslKeys_t *keys = NULL;
        unsigned char *text = malloc((size_t)n + 1);
        memcpy(text, buf, (size_t)n); text[n] = '\0';
        if (matrixSslOpen() < PS_SUCCESS || matrixSslNewKeys(&keys, NULL) < PS_SUCCESS) { printf("init failed\n"); return 1; }
        rc = matrixSslLoadRsaKeysMem(keys, NULL, 0, text, (int32)n, NULL, 0);
        printf("matrixSslLoadRsaKeysMem -> %d\n", rc);
        fflush(stdout);
        matrixSslDeleteKeys(keys);
        matrixSslClose();
        free(text);
#endif
#ifndef MX_NO_P12
    } else if (strcmp(argv[1], "p12") == 0) {
        sslKeys_t *keys = NULL;
        const char *pass = argc > 3 ? argv[3] : "password";
        if (matrixSslOpen() < PS_SUCCESS || matrixSslNewKeys(&keys, NULL) < PS_SUCCESS) { printf("init failed\n"); return 1; }
#ifdef OLD_FILE_API
        rc = matrixSslLoadPkcs12(keys, (const unsigned char *)argv[2], (const unsigned char *)pass,
                                 (int32)strlen(pass), NULL, 0, 0);
        printf("matrixSslLoadPkcs12 -> %d\n", rc);
#else
        rc = matrixSslLoadPkcs12Mem(keys, buf, (int32)n, (const unsigned char *)pass, (int32)strlen(pass), NULL, 0, 0);
        printf("matrixSslLoadPkcs12Mem -> %d\n", rc);
#endif
        fflush(stdout);
        matrixSslDeleteKeys(keys);
        matrixSslClose();
#endif
    } else {
        fprintf(stderr, "unknown mode %s\n", argv[1]);
        return 2;
    }
    printf("returned without a sanitizer report\n");
    free(buf);
    return 0;
}
