/* Printed by build.sh into mb_geometry.h: the size of the TLS input buffer of this build.
   Compiled with the include paths and defines of the library itself. */
#include <stdio.h>
#include "ssl_misc.h"
int main(void)
{
    printf("#define MB_IN_BUFFER_LEN %u\n", (unsigned) MBEDTLS_SSL_IN_BUFFER_LEN);
    return 0;
}
