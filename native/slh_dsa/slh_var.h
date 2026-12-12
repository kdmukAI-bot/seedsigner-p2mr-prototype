/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === Internal parameter definition structure. */

#ifndef _SLH_VAR_H_
#define _SLH_VAR_H_

#include "sha2_api.h"
#include "slh_param.h"

/* some structural sizes */

#ifdef SLH_EXPERIMENTAL

/* a and hp adjusted to facilitate experimental parameter sets */
#define SLH_MAX_N 32
#define SLH_MAX_LEN (2 * SLH_MAX_N + 3)
#define SLH_MAX_K 35
#define SLH_MAX_HP 20
#define SLH_MAX_A 24
#define SLH_MAX_M 49

#else /* !SLH_EXPERIMENTAL */

/* maximum parameter sizes for FIPS 205 parameters */
#define SLH_MAX_N 32
#define SLH_MAX_LEN (2 * SLH_MAX_N + 3)
#define SLH_MAX_K 35
#define SLH_MAX_HP 9
#define SLH_MAX_A 14
#define SLH_MAX_M 49

#endif

/* context */
struct slh_var_s
{
  const slh_param_t *prm;
  uint8_t sk_seed[SLH_MAX_N];
  uint8_t sk_prf[SLH_MAX_N];
  uint8_t pk_seed[SLH_MAX_N];
  uint8_t pk_root[SLH_MAX_N];

  adrs_t *adrs;  /* regular pointer */
  adrs_t t_adrs; /* local ADRS buffer */

  /* precomputed values */
  sha2_256_t sha2_256_pk_seed;
  sha2_512_t sha2_512_pk_seed;

  slh_progress_cb prog_cb;
  void           *prog_ud;
  uint32_t        prog_done;    /* in hashes */
  uint32_t        prog_total;   /* in hashes */
  uint32_t        prog_percent; /* the last one reported */

  /* Top-layer (d-1) XMSS leaf cache: the top tree is fixed for a given key,
   * so its 2^hp leaves can be computed once at keygen and reused at signing */
  const uint8_t *top_leaves;    /* read cache used when signing (or NULL) */
  uint8_t       *capture_leaves; /* write target filled during keygen (or NULL) */
  int            at_top_layer;   /* nonzero while signing the layer d-1 tree */

#ifdef P2MR_DUAL_CORE
  /* Two-core signing (slh_dsa.c): the copy of the context that hashes in plain C on the
   * second core, and the FORS hashes that core has done, for the progress bar */
  int                     soft_sha;
  const volatile uint32_t *prog_extra;
#endif
};

/* === Lower-level functions */

/* Core signing function (of a randomized digest) with initialized context. */
size_t slh_do_sign(slh_var_t *var, uint8_t *sig, const uint8_t *digest);

/* _SLH_VAR_H_ */
#endif
