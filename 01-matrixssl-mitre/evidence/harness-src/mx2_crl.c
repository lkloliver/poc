/* mx2_crl: API-level harness for MX-DEEP2 CRL sticky-authentication experiments.
   usage: mx2_crl <scenario> <certdir>
   scenarios:
     sanity          validate honest chain, no CRL loaded
     realauth        load crl_real.der (attacker-free), validate honest chain
     unauth          load crl_att.der, validate honest chain  (CRL stays unauthenticated)
     poison          load crl_att.der, validate attacker chain, THEN honest chain (sticky DoS)
     neces_crlsign   poison attempt with fake_i lacking cRLSign, then honest chain
     neces_dn        poison attempt with DN-mismatched fake_i, then honest chain
     neces_single    poison attempt with single-cert attacker chain, then honest chain
     expired         load crl_att_exp.der (nextUpdate long past), validate honest chain
     linger          load crl_linger.der (nextUpdate 2h past), validate honest chain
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
    case PS_FALSE: return "PS_FALSE(0)";
    case PS_CERT_AUTH_PASS: return "PASS";
    case PS_CERT_AUTH_FAIL_BC: return "FAIL_BC(-32)";
    case PS_CERT_AUTH_FAIL_DN: return "FAIL_DN(-33)";
    case PS_CERT_AUTH_FAIL_SIG: return "FAIL_SIG(-34)";
    case PS_CERT_AUTH_FAIL_REVOKED: return "FAIL_REVOKED(-35)";
    case PS_CERT_AUTH_FAIL: return "FAIL(-36)";
    case PS_CERT_AUTH_FAIL_EXTENSION: return "FAIL_EXT(-37)";
    case PS_CERT_AUTH_FAIL_PATH_LEN: return "FAIL_PATHLEN(-38)";
    case PS_CERT_AUTH_FAIL_AUTHKEY: return "FAIL_AUTHKEY(-39)";
    default: return "?";
    }
}

static const char *crlstr(int32_t s)
{
    switch (s) {
    case CRL_CHECK_EXPECTED: return "EXPECTED(5)";
    case CRL_CHECK_NOT_EXPECTED: return "NOT_EXPECTED(6)";
    case CRL_CHECK_PASSED_AND_AUTHENTICATED: return "PASSED_AUTH(7)";
    case CRL_CHECK_PASSED_BUT_NOT_AUTHENTICATED: return "PASSED_NOTAUTH(8)";
    case CRL_CHECK_REVOKED_AND_AUTHENTICATED: return "REVOKED_AUTH(9)";
    case CRL_CHECK_REVOKED_BUT_NOT_AUTHENTICATED: return "REVOKED_NOTAUTH(10)";
    case CRL_CHECK_CRL_EXPIRED: return "CRL_EXPIRED(11)";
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

static psX509Crl_t *load_crl(const char *file)
{
    char path[1024];
    unsigned char buf[16384];
    psX509Crl_t *crl = NULL;
    int n;
    int32 rc;
    FILE *f;
    snprintf(path, sizeof(path), "%s/%s", g_dir, file);
    f = fopen(path, "rb");
    if (!f) { printf("CRL-OPEN-FAIL %s\n", file); exit(1); }
    n = (int)fread(buf, 1, sizeof(buf), f);
    fclose(f);
    rc = psX509ParseCRL(NULL, &crl, buf, n);
    if (rc < 0) { printf("CRL-PARSE-FAIL %s rc=%d\n", file, rc); exit(1); }
    if (!psCRL_Insert(crl)) { printf("CRL-INSERT-FAIL\n"); exit(1); }
    return crl;
}

/* validate a chain against trust anchors; print per-cert status */
static int32 validate(const char *label, psX509Cert_t *chain, psX509Cert_t *anchors)
{
    psX509Cert_t *found = NULL, *c;
    int32 rc, i;
    rc = matrixValidateCerts(NULL, chain, anchors, NULL, &found, NULL, NULL);
    printf("%-22s validate rc=%d (%s)\n", label, rc,
           rc == PS_SUCCESS ? "PS_SUCCESS" : "fail");
    for (c = chain, i = 0; c != NULL; c = c->next, i++) {
        printf("    [%d] authStatus=%s revokedStatus=%s\n", i,
               authstr(c->authStatus), crlstr(c->revokedStatus));
    }
    return rc;
}

int main(int argc, char **argv)
{
    psX509Cert_t *anchors, *good, *poison, *single;
    psX509Crl_t *crl = NULL;
    const char *sc;

    if (argc < 3) { printf("usage: mx2_crl <scenario> <certdir>\n"); return 2; }
    sc = argv[1];
    snprintf(g_dir, sizeof(g_dir), "%s", argv[2]);

    if (matrixSslOpen() < 0) { printf("OPEN-FAIL\n"); return 1; }

    anchors = load_chain("root_r.pem");
    good = load_chain("chain_good.pem");

    if (!strcmp(sc, "sanity")) {
        validate("honest-noCRL", good, anchors);
    }
    else if (!strcmp(sc, "realauth")) {
        crl = load_crl("crl_real.der");
        printf("before: crl_real authenticated=%d expired=%d\n",
               crl->authenticated, crl->expired);
        validate("honest+realCRL", good, anchors);
        printf("after:  crl_real authenticated=%d expired=%d\n",
               crl->authenticated, crl->expired);
    }
    else if (!strcmp(sc, "unauth")) {
        crl = load_crl("crl_att.der");
        printf("before: crl_att authenticated=%d\n", crl->authenticated);
        validate("honest+attCRL", good, anchors);
        printf("after:  crl_att authenticated=%d\n", crl->authenticated);
    }
    else if (!strcmp(sc, "poison")) {
        poison = load_chain("chain_poison.pem");
        crl = load_crl("crl_att.der");
        printf("before: crl_att authenticated=%d\n", crl->authenticated);
        validate("attacker-chain", poison, anchors);
        printf("mid:    crl_att authenticated=%d (sticky state after failed conn)\n",
               crl->authenticated);
        validate("honest-after-poison", good, anchors);
        printf("after:  crl_att authenticated=%d\n", crl->authenticated);
    }
    else if (!strcmp(sc, "neces_crlsign")) {
        poison = load_chain("chain_poison_nocs.pem");
        crl = load_crl("crl_att.der");
        validate("poison-nocRLSign", poison, anchors);
        printf("mid:    crl_att authenticated=%d\n", crl->authenticated);
        validate("honest-after", good, anchors);
    }
    else if (!strcmp(sc, "neces_dn")) {
        poison = load_chain("chain_poison_other.pem");
        crl = load_crl("crl_att.der");
        validate("poison-DNother", poison, anchors);
        printf("mid:    crl_att authenticated=%d\n", crl->authenticated);
        validate("honest-after", good, anchors);
    }
    else if (!strcmp(sc, "neces_single")) {
        single = load_chain("leaf_x.pem");
        crl = load_crl("crl_att.der");
        validate("poison-single", single, anchors);
        printf("mid:    crl_att authenticated=%d\n", crl->authenticated);
        validate("honest-after", good, anchors);
    }
    else if (!strcmp(sc, "expired")) {
        crl = load_crl("crl_att_exp.der");
        validate("honest+expiredCRL", good, anchors);
        printf("after:  crl_att_exp expired=%d authenticated=%d\n",
               crl->expired, crl->authenticated);
    }
    else if (!strcmp(sc, "linger")) {
        crl = load_crl("crl_linger.der");
        validate("honest+lingeringCRL", good, anchors);
    }
    else {
        printf("unknown scenario\n"); return 2;
    }

    psCRL_DeleteAll();
    psX509FreeCert(anchors);
    psX509FreeCert(good);
    matrixSslClose();
    return 0;
}
