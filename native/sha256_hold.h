#pragma once

/*
 * The ESP32 has one SHA unit, behind a lock. Taking the lock for every hash would cost a
 * large part of what the unit saves, so the long operations hold it from start to finish.
 * Code that runs while the unit is held must not use SHA through mbedTLS: it would wait
 * forever for the lock. Elsewhere (P2MR_HARDWARE_SHA256 not defined) these do nothing.
 */
#ifdef P2MR_HARDWARE_SHA256
void p2mr_sha256_hold(void);
void p2mr_sha256_release(void);
#else
static inline void p2mr_sha256_hold(void) {}
static inline void p2mr_sha256_release(void) {}
#endif
