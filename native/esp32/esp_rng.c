#include "esp_random.h"

#include "p2mr_signer.h"

int p2mr_platform_random(void *ctx, unsigned char *out, size_t len) {
    (void)ctx;
    esp_fill_random(out, len);
    return 0;
}
