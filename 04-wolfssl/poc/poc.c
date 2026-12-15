/* poc.c -- wolfSSL name-constraint reproduction, API layer (SUB-WOLFSSL).
 *
 * Usage:  poc <mode> <case-dir>
 *   mode = "native" : wolfSSL_CertManagerVerifyBuffer (native API, any build)
 *   mode = "compat" : X509_STORE_CTX / X509_verify_cert (compat layer; needs
 *                     a build configured with --enable-opensslextra)
 *
 * The case dir holds root.pem (trust anchor), inter_1.pem (intermediate carrying
 * the critical NameConstraints) and leaf.pem (leaf with the SANs).
 * Intermediates are injected with CertManagerLoadCABuffer (native) resp. the
 * untrusted STACK_OF(X509) (compat), matching how a TLS client receives
 * [leaf, intermediate] from the server.
 *
 * Output (one verdict line on stdout, diagnostics prefixed with two spaces):
 *   POC <mode> <dir> verdict=accept|reject rc=<n> err="<text>"
 * Exit code: 0 if the program ran to completion (the verdict itself is parsed
 * by repro.sh from stdout).
 *
 * Build (see repro.sh):  cc poc.c -I<WOLFSSL_SRC> -L<WOLFSSL_SRC>/src/.libs
 *                        -Wl,-rpath,<WOLFSSL_SRC>/src/.libs -lwolfssl -o poc
 */
#include <wolfssl/options.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef OPENSSL_EXTRA
#include <wolfssl/openssl/x509.h>
#include <wolfssl/openssl/x509_vfy.h>
#include <wolfssl/openssl/pem.h>
#endif

static unsigned char *load_file(const char *path, long *out_len)
{
    FILE *f = fopen(path, "rb");
    unsigned char *buf;
    long len;

    if (!f) { perror(path); return NULL; }
    fseek(f, 0, SEEK_END);
    len = ftell(f);
    if (len <= 0) { fclose(f); return NULL; }
    fseek(f, 0, SEEK_SET);
    buf = (unsigned char *)malloc((size_t)len);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1, (size_t)len, f) != (size_t)len) { free(buf); fclose(f); return NULL; }
    fclose(f);
    *out_len = len;
    return buf;
}

/* native verify callback: report every failure with depth + internal error code */
static int verify_cb(int ok, WOLFSSL_X509_STORE_CTX *store_ctx)
{
    if (ok == 0) {
        char desc[96] = {0};
        int err = store_ctx ? store_ctx->error : 0;
        wc_ErrorString(err, desc);
        printf("  verify-cb ok=0 depth=%d err=%d %s\n",
               store_ctx ? store_ctx->error_depth : -1, err, desc);
    }
    return ok ? 1 : 0;
}

static int run_native(const char *dir)
{
    char path[1024];
    WOLFSSL_CERT_MANAGER *cm = NULL;
    unsigned char *buf = NULL;
    long len = 0;
    int rc, verdict = 1;
    char desc[96] = {0};
    long n;

    wolfSSL_Init();
    cm = wolfSSL_CertManagerNew();
    if (!cm) { printf("POC native %s verdict=error rc=0 err=\"CertManagerNew\"\n", dir); return 1; }
    wolfSSL_CertManagerSetVerify(cm, verify_cb);

    snprintf(path, sizeof path, "%s/root.pem", dir);
    if (wolfSSL_CertManagerLoadCA(cm, path, NULL) != SSL_SUCCESS) {
        printf("POC native %s verdict=error rc=0 err=\"load root failed\"\n", dir);
        wolfSSL_CertManagerFree(cm); wolfSSL_Cleanup(); return 1;
    }
    /* intermediate(s): injected like the untrusted chain a TLS server sends */
    for (n = 1;; n++) {
        snprintf(path, sizeof path, "%s/inter_%ld.pem", dir, n);
        if (access(path, R_OK) != 0) break;          /* no more intermediates */
        buf = load_file(path, &len);
        if (!buf) break;
        rc = wolfSSL_CertManagerLoadCABuffer(cm, buf, (int)len, WOLFSSL_FILETYPE_PEM);
        free(buf); buf = NULL;
        if (rc != SSL_SUCCESS) {
            printf("POC native %s verdict=error rc=0 err=\"load inter failed\"\n", dir);
            wolfSSL_CertManagerFree(cm); wolfSSL_Cleanup(); return 1;
        }
    }
    snprintf(path, sizeof path, "%s/leaf.pem", dir);
    buf = load_file(path, &len);
    if (!buf) { printf("POC native %s verdict=error rc=0 err=\"load leaf\"\n", dir);
                wolfSSL_CertManagerFree(cm); wolfSSL_Cleanup(); return 1; }

    rc = wolfSSL_CertManagerVerifyBuffer(cm, buf, (int)len, WOLFSSL_FILETYPE_PEM);
    free(buf);
    wc_ErrorString(rc == SSL_SUCCESS ? 0 : rc, desc);
    printf("POC native %s verdict=%s rc=%d err=\"%s\"\n", dir,
           rc == SSL_SUCCESS ? "accept" : "reject", rc, desc);
    verdict = 0;
    wolfSSL_CertManagerFree(cm);
    wolfSSL_Cleanup();
    return verdict;
}

#ifdef OPENSSL_EXTRA
static X509 *load_pem_cert(const char *path)
{
    FILE *f = fopen(path, "rb");
    X509 *cert;
    if (!f) { perror(path); return NULL; }
    cert = PEM_read_X509(f, NULL, NULL, NULL);
    fclose(f);
    return cert;
}

static int run_compat(const char *dir)
{
    char path[1024];
    X509 *leaf = NULL, *mid = NULL;
    X509_STORE *store = NULL;
    X509_STORE_CTX *ctx = NULL;
    STACK_OF(X509) *untrusted = NULL;
    long n;
    int rc, err;

    snprintf(path, sizeof path, "%s/leaf.pem", dir);
    leaf = load_pem_cert(path);
    if (!leaf) { printf("POC compat %s verdict=error rc=0 err=\"load leaf\"\n", dir); return 1; }

    store = X509_STORE_new();
    if (!store) { printf("POC compat %s verdict=error rc=0 err=\"store new\"\n", dir); return 1; }
    snprintf(path, sizeof path, "%s/root.pem", dir);
    if (X509_STORE_load_locations(store, path, NULL) != 1) {
        printf("POC compat %s verdict=error rc=0 err=\"load root\"\n", dir); return 1;
    }
    untrusted = sk_X509_new_null();
    for (n = 1;; n++) {
        snprintf(path, sizeof path, "%s/inter_%ld.pem", dir, n);
        if (access(path, R_OK) != 0) break;          /* no more intermediates */
        mid = load_pem_cert(path);
        if (!mid) break;
        sk_X509_push(untrusted, mid);
    }
    ctx = X509_STORE_CTX_new();
    if (!ctx || X509_STORE_CTX_init(ctx, store, leaf, untrusted) != 1) {
        printf("POC compat %s verdict=error rc=0 err=\"ctx init\"\n", dir); return 1;
    }
    rc = X509_verify_cert(ctx);
    if (rc == 1) {
        err = X509_STORE_CTX_get_error(ctx);
        printf("POC compat %s verdict=accept rc=1 err=\"%s\"\n", dir,
               X509_verify_cert_error_string(err));
    } else {
        char es[96] = {0};
        err = X509_STORE_CTX_get_error(ctx);   /* wolfSSL keeps the internal code (-198 ...) */
        wc_ErrorString(err, es);
        printf("  compat get_error=%d str=\"%s\" X509_verify_cert_error_string=\"%s\"\n",
               err, es, X509_verify_cert_error_string(err));
        printf("POC compat %s verdict=reject rc=%d internal_err=%d err=\"%s\"\n", dir, rc,
               err, X509_verify_cert_error_string(err));
    }
    X509_STORE_CTX_free(ctx);
    sk_X509_free(untrusted);
    X509_STORE_free(store);
    X509_free(leaf);
    return 0;
}
#endif /* OPENSSL_EXTRA */

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: poc <native|compat> <case-dir>\n");
        return 2;
    }
    if (strcmp(argv[1], "native") == 0)
        return run_native(argv[2]);
    if (strcmp(argv[1], "compat") == 0) {
#ifdef OPENSSL_EXTRA
        return run_compat(argv[2]);
#else
        fprintf(stderr, "compat layer not compiled in this build (configure without --enable-opensslextra)\n");
        return 2;
#endif
    }
    fprintf(stderr, "unknown mode %s\n", argv[1]);
    return 2;
}
