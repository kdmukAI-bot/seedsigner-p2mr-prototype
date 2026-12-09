/* Stands in for ESP-IDF's header so that the firmware's secp256k1 binding builds here. */
#include <stdlib.h>

#include "p2mr_signer.h"

static inline void esp_fill_random(void *buf, size_t len) {
    if (p2mr_platform_random(NULL, buf, len) != 0) {
        abort();
    }
}
