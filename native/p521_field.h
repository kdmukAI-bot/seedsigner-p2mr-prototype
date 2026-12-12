/*
 * Faster big-number arithmetic for mbedTLS's P-521 code (p521_field.c). The build must
 * link with the --wrap options that p521_field.c lists.
 */
#ifndef P2MR_P521_FIELD_H
#define P2MR_P521_FIELD_H

#include <mbedtls/ecp.h>
#include <stdint.h>

/* mbedtls_ecp_group_load() for P-521, then the group's reduction modulo p replaced with a
 * faster one that gives the same results */
int p2mr_p521_group_load(mbedtls_ecp_group *grp);

/*
 * For public data only (verification): variable time.
 *
 * p2mr_p521_mul_public(): R = m * P, as mbedtls_ecp_mul() computes it, for m from 1 to
 * n - 1 and a valid affine P; R is affine.
 * p2mr_p521_pre_new(): multiples of a valid affine P, computed ahead, or
 * MBEDTLS_ERR_ECP_INVALID_KEY for a P that isn't valid. p2mr_p521_mul_public_pre() then
 * computes the same R with half the doublings; p2mr_p521_pre_free() frees them.
 * p2mr_p521_mul_g_public(): R = m * G, the same way, from a fixed table.
 * p2mr_p521_decode_even(): the point with the X of 66 big-endian bytes and an even Y, as
 * the compressed encoding with prefix 2 decodes; fails if X is p or more, or if no point
 * has that X.
 */
typedef struct p2mr_p521_pre p2mr_p521_pre_t;

int p2mr_p521_mul_public(const mbedtls_ecp_group *grp, mbedtls_ecp_point *R,
                         const mbedtls_mpi *m, const mbedtls_ecp_point *P);
int p2mr_p521_pre_new(p2mr_p521_pre_t **pre, const mbedtls_ecp_group *grp,
                      const mbedtls_ecp_point *P);
void p2mr_p521_pre_free(p2mr_p521_pre_t *pre);
int p2mr_p521_mul_public_pre(const mbedtls_ecp_group *grp, mbedtls_ecp_point *R,
                             const mbedtls_mpi *m, const p2mr_p521_pre_t *pre);
int p2mr_p521_mul_g_public(const mbedtls_ecp_group *grp, mbedtls_ecp_point *R,
                           const mbedtls_mpi *m);
int p2mr_p521_decode_even(const mbedtls_ecp_group *grp, const uint8_t x_bytes[66],
                          mbedtls_ecp_point *pt);

#ifdef P2MR_P521_DIAG
/* ESP32 only: compares every routine of p521_field.c with mbedTLS's own and prints the
 * mismatches and cycle counts ("#INFO x521" lines) */
void p2mr_p521_diag(void);
#endif

#endif
