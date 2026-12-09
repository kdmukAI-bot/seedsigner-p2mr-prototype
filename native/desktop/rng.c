#include <sys/random.h>

#include "p2mr_signer.h"

int p2mr_platform_random(void *ctx, unsigned char *out, size_t len) {
    (void)ctx;
    while (len > 0) {
        ssize_t got = getrandom(out, len, 0);
        if (got <= 0) {
            return -1;
        }
        out += got;
        len -= (size_t)got;
    }
    return 0;
}
