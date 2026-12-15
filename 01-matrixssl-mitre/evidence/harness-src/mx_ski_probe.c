/* mx_ski_probe — does authenticating a certificate overwrite its signature bytes?
 *   Two independent parses of the same self-signed root: sc (the "peer" copy) is authenticated with ic (the "trusted" copy).
 *   Prints the first bytes of sc->signature before and after, the return code and authStatus.
 *   usage: mx_ski_probe <root.pem> */
#include <stdio.h>
#include <string.h>
#include "matrixssl/matrixsslApi.h"
#include "crypto/cryptoApi.h"

static psX509Cert_t *load(const char *path)
{
    psX509Cert_t *c = NULL;
    if (psX509ParseCertFile(NULL, path, &c, 0) <= 0) { printf("LOAD-FAIL %s\n", path); exit(1); }
    return c;
}

static void head(const char *label, psX509Cert_t *c)
{
    int i;
    printf("%s sigLen=%u bytes:", label, (unsigned)c->signatureLen);
    for (i = 0; i < 8 && (unsigned)i < c->signatureLen; i++) printf(" %02x", c->signature[i]);
    printf("\n");
}

int main(int argc, char **argv)
{
    psX509Cert_t *sc, *ic, *found = NULL;
    int32 rc;
    if (argc < 2) { printf("usage\n"); return 2; }
    matrixSslOpen();
    sc = load(argv[1]);
    ic = load(argv[1]);
    printf("key type (1 RSA, 3 ECC): %d; sc SKI len=%u AKI len=%u; ic SKI len=%u AKI len=%u\n", sc->publicKey.type,
           (unsigned)sc->extensions.sk.len, (unsigned)sc->extensions.ak.keyLen,
           (unsigned)ic->extensions.sk.len, (unsigned)ic->extensions.ak.keyLen);
    head("before:", sc);
    rc = psX509AuthenticateCert(NULL, sc, ic, &found, NULL, NULL);
    head("after: ", sc);
    printf("psX509AuthenticateCert rc=%d authStatus=%d (1 PASS, -34 FAIL_SIG, -37 FAIL_AUTHKEY)\n", rc, sc->authStatus);
    return 0;
}
