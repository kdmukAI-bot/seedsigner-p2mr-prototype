/*
 * slhdsa-c's sha2_256_compress() on the ESP32's SHA unit, through the calls ESP-IDF's own
 * mbedTLS driver uses. mbedTLS itself can't do this job: slhdsa-c starts most of its hashes
 * from a saved state, which mbedTLS has no call for.
 *
 * `v` is eight state words and then a 64-byte block, all as big-endian bytes, which is also
 * the byte order of the unit's registers. The state is updated in place.
 */
#include <stdbool.h>
#include <stdint.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "sha/sha_core.h"
#include "soc/soc_caps.h"

#include "sha256_hold.h"
#include "slh_dsa/sha2_api.h"

#if !SOC_SHA_SUPPORT_RESUME
#error "This chip's SHA unit can't start from a saved state"
#endif

/* Only the holder's own task ever finds itself here, so this needs no lock of its own */
static volatile TaskHandle_t s_holder = NULL;

void p2mr_sha256_hold(void) {
    esp_sha_acquire_hardware();
    s_holder = xTaskGetCurrentTaskHandle();
}

void p2mr_sha256_release(void) {
    s_holder = NULL;
    esp_sha_release_hardware();
}

void sha2_256_compress(void *v) {
    uint8_t *state = v;
    const bool held = s_holder == xTaskGetCurrentTaskHandle();
    if (!held) {
        esp_sha_acquire_hardware();
    }
    esp_sha_set_mode(SHA2_256);
    esp_sha_write_digest_state(SHA2_256, state);
    esp_sha_block(SHA2_256, state + 32, false);
    esp_sha_read_digest_state(SHA2_256, state);
    if (!held) {
        esp_sha_release_hardware();
    }
}
