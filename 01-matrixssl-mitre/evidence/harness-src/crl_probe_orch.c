/* MX-DEEP1 CRL cache probes: RemoveAll on empty cache, Insert-order behavior.
   Links against locally built MatrixSSL static libs. */
#include <stdio.h>
#include <stdlib.h>
#include "matrixssl/matrixsslApi.h"
#include "psUtil.h"

int main(int argc, char **argv)
{
    int mode = argc > 1 ? atoi(argv[1]) : 0;
    if (matrixSslOpen() < 0)
    {
        fprintf(stderr, "matrixSslOpen failed\n");
        return 1;
    }
    printf("mode=%d: calling psCRL_RemoveAll with empty g_CRL\n", mode);
    fflush(stdout);
    psCRL_RemoveAll();
    printf("survived psCRL_RemoveAll (empty cache)\n");
    matrixSslClose();
    return 0;
}
