#pragma once

/*
 * The ESP32 has one SHA unit, behind a lock. Taking the lock for every hash would cost a
 * large part of what the unit saves, so whoever calls into slh_dsa/ takes it first, and
 * holds it from start to finish. slh_dsa/ hashes without checking that the unit is held.
 *
 * Code that runs while the unit is held must not use SHA through mbedTLS, or take the unit
 * again: it would wait forever for the lock. Where slh_dsa/ hashes in software
 * (P2MR_HARDWARE_SHA256 not defined), these do nothing.
 */
#ifdef P2MR_HARDWARE_SHA256
void p2mr_sha256_hold(void);
void p2mr_sha256_release(void);
#else
static inline void p2mr_sha256_hold(void) {}
static inline void p2mr_sha256_release(void) {}
#endif
