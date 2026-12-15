/* mx2_seq — replay, at the library level and with printouts after every step, the sequence the official sample
 * client (apps/ssl/client.c, certCb) performs with a CRL fetched from the peer's distribution point:
 *   psCRL_Update(crl, 1) -> authenticate against the loaded CAs -> fall back to the peer chain itself
 *   -> psCRL_determineRevokedStatus -> validate the peer chain; then validate an honest chain.
 *
 *   mx2_seq <certdir> [anchors.pem] [normal|peerfirst]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "matrixssl/matrixsslApi.h"
#include "crypto/cryptoApi.h"

static char g_dir[512];

static const char *authstr(int32_t s)
{
    switch (s) {
    case PS_FALSE: return "PASS?";
    case PS_CERT_AUTH_PASS: return "PASS";
    case PS_CERT_AUTH_FAIL_BC: return "FAIL_BC";
    case PS_CERT_AUTH_FAIL_DN: return "FAIL_DN";
    case PS_CERT_AUTH_FAIL_SIG: return "FAIL_SIG";
    case PS_CERT_AUTH_FAIL_REVOKED: return "FAIL_REVOKED";
    case PS_CERT_AUTH_FAIL: return "FAIL";
    case PS_CERT_AUTH_FAIL_EXTENSION: return "FAIL_EXT";
    case PS_CERT_AUTH_FAIL_PATH_LEN: return "FAIL_PATHLEN";
    case PS_CERT_AUTH_FAIL_AUTHKEY: return "FAIL_AUTHKEY";
    default: return "?";
    }
}

static const char *crlstr(int32_t s)
{
    switch (s) {
    case CRL_CHECK_EXPECTED: return "EXPECTED";
    case CRL_CHECK_NOT_EXPECTED: return "NOT_EXPECTED";
    case CRL_CHECK_PASSED_AND_AUTHENTICATED: return "PASSED_AUTH";
    case CRL_CHECK_PASSED_BUT_NOT_AUTHENTICATED: return "PASSED_NOTAUTH";
    case CRL_CHECK_REVOKED_AND_AUTHENTICATED: return "REVOKED_AUTH";
    case CRL_CHECK_REVOKED_BUT_NOT_AUTHENTICATED: return "REVOKED_NOTAUTH";
    case CRL_CHECK_CRL_EXPIRED: return "CRL_EXPIRED";
    default: return "?";
    }
}

static psX509Cert_t *load_chain(const char *file)
{
    char path[1024];
    psX509Cert_t *c = NULL;
    int32 rc;
    snprintf(path, sizeof(path), "%s/%s", g_dir, file);
    rc = psX509ParseCertFile(NULL, path, &c, 0);
    if (rc <= 0) { printf("LOAD-FAIL %s rc=%d\n", file, rc); exit(1); }
    return c;
}

static psX509Crl_t *parse_crl(const char *file)
{
    char path[1024];
    unsigned char buf[16384];
    psX509Crl_t *crl = NULL;
    FILE *f;
    int n;
    snprintf(path, sizeof(path), "%s/%s", g_dir, file);
    f = fopen(path, "rb");
    if (!f) { printf("CRL-OPEN-FAIL %s\n", file); exit(1); }
    n = (int)fread(buf, 1, sizeof(buf), f);
    fclose(f);
    if (psX509ParseCRL(NULL, &crl, buf, n) < 0) { printf("CRL-PARSE-FAIL\n"); exit(1); }
    return crl;
}

static void validate(const char *label, psX509Cert_t *chain, psX509Cert_t *anchors)
{
    psX509Cert_t *found = NULL, *c;
    int32 rc, i;
    rc = matrixValidateCerts(NULL, chain, anchors, NULL, &found, NULL, NULL);
    printf("  %-26s validate rc=%d\n", label, rc);
    for (c = chain, i = 0; c != NULL; c = c->next, i++)
        printf("      [%d] auth=%s revoked=%s\n", i, authstr(c->authStatus), crlstr(c->revokedStatus));
}

int main(int argc, char **argv)
{
    psX509Cert_t *anchors, *att, *good, *ic;
    psX509Crl_t *crl;
    int32 rc, i;

    if (argc < 2) { printf("usage\n"); return 2; }
    snprintf(g_dir, sizeof(g_dir), "%s", argv[1]);
    if (matrixSslOpen() < 0) { printf("OPEN-FAIL\n"); return 1; }

    anchors = load_chain(argc > 2 ? argv[2] : "root_r.pem");
    att = load_chain("chain_poison.pem");
    good = load_chain("chain_good.pem");
    crl = parse_crl("crl_att.der");

    psCRL_Update(crl, 1);
    printf("after psCRL_Update:                 authenticated=%d\n", crl->authenticated);
    if (argc > 3 && !strcmp(argv[3], "peerfirst")) {
        for (ic = att, i = 0; ic != NULL; ic = ic->next, i++) {
            rc = psX509AuthenticateCRL(ic, crl, NULL);
            printf("authenticate with peer chain[%d]:    rc=%d (%s) authenticated=%d\n", i, rc, authstr(rc),
                   crl->authenticated);
        }
    }
    for (ic = anchors; ic != NULL; ic = ic->next) {
        rc = psX509AuthenticateCRL(ic, crl, NULL);
        printf("authenticate with trusted CA:       rc=%d (%s) authenticated=%d\n", rc, authstr(rc), crl->authenticated);
    }
    if (!(argc > 3 && !strcmp(argv[3], "peerfirst"))) {
        for (ic = att, i = 0; ic != NULL; ic = ic->next, i++) {
            rc = psX509AuthenticateCRL(ic, crl, NULL);
            printf("authenticate with peer chain[%d]:    rc=%d (%s) authenticated=%d\n", i, rc, authstr(rc),
                   crl->authenticated);
        }
    }
    rc = psCRL_determineRevokedStatus(att);
    printf("determineRevokedStatus(att chain):  rc=%d crl authenticated=%d\n", rc, crl->authenticated);
    validate("attacker chain", att, anchors);
    printf("  crl authenticated=%d\n", crl->authenticated);
    validate("honest chain (same process)", good, anchors);
    printf("  crl authenticated=%d\n", crl->authenticated);

    psCRL_DeleteAll();
    psX509FreeCert(anchors);
    psX509FreeCert(att);
    psX509FreeCert(good);
    matrixSslClose();
    return 0;
}
