/*
 * Copyright (c) The slhdsa-c project authors
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT
 */

/* === FIPS 205 Stateless Hash-Based Digital Signature Standard */

#include "slh_dsa.h"
#include "slh_adrs.h"
#include "slh_var.h"
#include "slh_sys.h"

// Comment to make it multithread
#define CONFIG_FREERTOS_UNICORE 1

#include <sdkconfig.h>
#ifdef P2MR_DUAL_CORE
#include <stdlib.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#endif
#ifdef P2MR_PIE
#include "esp32/sha256_pie.h"
#endif
#ifndef CONFIG_FREERTOS_UNICORE
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "../jade_tasks.h"
#endif

/* === Internal */

/* helper functions to compute "len = len1 + len2" */

static SLH_INLINE uint32_t get_len1(const slh_param_t *prm)
{
  return ((8 * prm->n + (prm->lg_w - 1)) / prm->lg_w);
}

/* === Computes len2 (Equation 5.3). */
/* Algorithm 1: gen_len2(n, lg_w) */

static SLH_INLINE uint32_t gen_len2(const slh_param_t *prm)
{
  uint32_t len2, cap, maxs;

  /* "When lg_w = 4 and 9 <= n <= 136, the value of len2 will be 3." */
  if (prm->lg_w == 4 && prm->n >= 9 && prm->n <= 136)
  {
    return 3;
  }

  maxs = get_len1(prm) * ((1 << prm->lg_w) - 1);
  len2 = 1;
  cap = 1 << prm->lg_w;
  while (cap < maxs)
  {
    len2++;
    cap <<= prm->lg_w;
  }
  return len2;
}

static SLH_INLINE uint32_t get_len(const slh_param_t *prm)
{
  return get_len1(prm) + gen_len2(prm);
}

/* Return signature size in bytes for parameter set *prm. */
size_t slh_sig_sz(const slh_param_t *prm)
{
  return (1 + prm->k * (1 + prm->a) + prm->h + prm->d * get_len(prm)) * prm->n;
}

/* === Compute the base 2**b representation of X. */
/* Algorithm 4: base_2b(X, b, out_len) */

static SLH_INLINE size_t base_2b(uint32_t *v, const uint8_t *x, uint32_t b,
                             size_t v_len)
{
  size_t i, j;
  uint32_t l, t, m;

  j = 0;
  l = 0;
  t = 0;
  m = (1 << b) - 1;
  for (i = 0; i < v_len; i++)
  {
    while (l < b)
    {
      t = (t << 8) + ((uint32_t) x[j++]);
      l += 8;
    }
    l -= b;
    v[i] = (t >> l) & m;
  }
  return j;
}

/* === Chaining function used in WOTS+ */
/* Algorithm 5: chain(X, i, s, PK.seed, ADRS) */
/* (see prm->chain) */

/* === Generate a WOTS+ public key. */
/* Algorithm 6: wots_PKgen(SK.seed, PK.seed, ADRS) */
/* (see xmms_node) */

/* === Generate a WOTS+ signature on an n-byte message. */
/* Algorithm 7: slhi_wots_sign(M, SK.seed, PK.seed, ADRS) */

/* (slhi_wots_csum is a shared helper function for algorithms 7 and 8) */
static void slhi_wots_csum(uint32_t *vm, const uint8_t *m, const slh_param_t *prm)
{
  uint32_t csum, i, t;
  uint32_t len1, len2;
  uint8_t buf[4];

  len1 = get_len1(prm);
  len2 = gen_len2(prm);

  base_2b(vm, m, prm->lg_w, len1);
  
  csum = 0;
  t = (1 << prm->lg_w) - 1;
  for (i = 0; i < len1; i++)
  {
    csum += t - vm[i];
  }
  csum <<= (8 - ((len2 * prm->lg_w) & 7)) & 7;

  t = (len2 * prm->lg_w + 7) / 8;
  memset(buf, 0, sizeof(buf));
  slh_tobyte(buf, csum, t);

  base_2b(&vm[len1], buf, prm->lg_w, len2);
}

static size_t slhi_wots_sign(slh_var_t *var, uint8_t *sig, const uint8_t *m)
{
  const slh_param_t *prm = var->prm;
  uint32_t i, len;
  uint32_t vm[SLH_MAX_LEN];
  size_t n = prm->n;

  len = get_len(prm);
  slhi_wots_csum(vm, m, prm);

  for (i = 0; i < len; i++)
  {
    adrs_set_chain_address(var, i);
    prm->wots_chain(var, sig, vm[i]);
    sig += n;
  }
  return n * len;
}

/* === Compute a WOTS+ public key from a message and its signature. */
/* Algorithm 8: wots_PKFromSig(sig, M, PK.seed, ADRS) */

static void slhi_wots_pk_from_sig(slh_var_t *var, uint8_t *pk, const uint8_t *sig,
                             const uint8_t *m)
{
  const slh_param_t *prm = var->prm;
  size_t n = prm->n;
  uint32_t i, t, len;
  uint32_t vm[SLH_MAX_LEN];
  uint8_t tmp[SLH_MAX_LEN * SLH_MAX_N];
  size_t tmp_sz;

  slhi_wots_csum(vm, m, prm);

  len = get_len(prm);
  t = (1 << prm->lg_w) - 1;
  tmp_sz = 0;
  for (i = 0; i < len; i++)
  {
    adrs_set_chain_address(var, i);
    prm->chain(var, tmp + tmp_sz, sig + tmp_sz, vm[i], t - vm[i]);
    tmp_sz += n;
  }

  adrs_set_type_and_clear_not_kp(var, ADRS_WOTS_PK);
  prm->h_t(var, pk, tmp, tmp_sz);
}

/* === Signing progress, counted in hashes. */

/* A WOTS+ public key: a secret value and 2^lg_w - 1 steps for each chain */
static uint32_t slhi_wots_hashes(const slh_param_t *prm)
{
  return get_len(prm) << prm->lg_w;
}

/* A FORS subtree of height z: two hashes for each leaf, and one for each parent */
static uint32_t slhi_fors_hashes(uint32_t z)
{
  return 3u << z;
}

/* The sum of everything that signing passes to slhi_progress() */
static uint32_t slhi_sign_hashes(const slh_param_t *prm, int top_leaves_cached)
{
  const uint32_t layers = top_leaves_cached ? prm->d - 1 : prm->d;
  return prm->k * (slhi_fors_hashes(prm->a) - slhi_fors_hashes(0)) +
         layers * ((1u << prm->hp) - 1) * slhi_wots_hashes(prm);
}

/* Reports each percent once, because the caller redraws its screen every time */
static void slhi_progress(slh_var_t *var, uint32_t hashes)
{
  uint32_t percent;

  if (var->prog_cb == NULL)
  {
    return;
  }
  var->prog_done += hashes;
#ifdef P2MR_DUAL_CORE
  percent = (uint32_t)((uint64_t)(var->prog_done +
                                  (var->prog_extra != NULL ? *var->prog_extra : 0)) *
                       100 / var->prog_total);
#else
  percent = (uint32_t)((uint64_t)var->prog_done * 100 / var->prog_total);
#endif
  if (percent > var->prog_percent)
  {
    var->prog_percent = percent;
    var->prog_cb((uint16_t)(percent * 10), var->prog_ud);
  }
}

/* === Compute the root of a Merkle subtree of WOTS+ public keys. */
/* Algorithm 9: slhi_xmss_node(SK.seed, i, z, PK.seed, ADRS) */

#ifndef CONFIG_FREERTOS_UNICORE

/* Work pool for parallel WOTS chain building across both ESP32 cores.
 * Workers pull the next free chain index from the shared counter, so the
 * load self-balances if one core is slowed (eg. GUI repaints on core 1). */
typedef struct
{
  slh_var_t var;             /* private context clone for the secondary core */
  uint8_t *tmp;              /* shared output: chain k writes tmp + k*n */
  uint32_t len;
  uint32_t w1;
  volatile uint32_t next_k;  /* shared work counter */
  TaskHandle_t primary_handle;
} slh_chain_pool_t;

static void slh_wots_chains_pull(slh_var_t *var, slh_chain_pool_t *pool)
{
  const size_t n = var->prm->n;
  uint32_t k;
  while ((k = __atomic_fetch_add(&pool->next_k, 1, __ATOMIC_RELAXED)) < pool->len)
  {
    adrs_set_chain_address(var, k);
    var->prm->wots_chain(var, pool->tmp + k * n, pool->w1);
  }
}

static void slh_wots_chains_secondary(void *arg)
{
  slh_chain_pool_t *pool = (slh_chain_pool_t *)arg;
  slh_wots_chains_pull(&pool->var, pool);
  xTaskNotifyGive(pool->primary_handle);
  vTaskDelete(NULL);
}

/* Builds all len WOTS chains of one keypair into tmp, using both cores */
static void slh_wots_pkgen_chains(slh_var_t *var, uint8_t *tmp, uint32_t len,
                                  uint32_t w1)
{
  slh_chain_pool_t pool;
  memcpy(&pool.var, var, sizeof(slh_var_t));
  pool.var.adrs = &pool.var.t_adrs; /* re-point ADRS into the clone */
  pool.var.prog_cb = NULL;          /* progress reported by primary only */
  pool.tmp = tmp;
  pool.len = len;
  pool.w1 = w1;
  pool.next_k = 0;
  pool.primary_handle = xTaskGetCurrentTaskHandle();

  const BaseType_t ret = xTaskCreatePinnedToCore(
      slh_wots_chains_secondary, "slh_chn", 2048, &pool,
      JADE_TASK_PRIO_TEMPORARY, NULL, JADE_CORE_SECONDARY);

  /* Primary pulls from the same pool; does all chains if task create failed */
  slh_wots_chains_pull(var, &pool);

  if (ret == pdPASS)
  {
    ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
  }
}

#endif /* !CONFIG_FREERTOS_UNICORE */

#ifdef P2MR_PROFILE
#include <stdio.h>
#include "esp_cpu.h"
extern uint32_t p2mr_prof[3];
#endif

#ifdef P2MR_HARDWARE_SHA256
/* slh_sha2.c: the WOTS+ chains of one key on the ESP32's SHA unit */
int slh_sha2_256_wots_pkgen(slh_var_t *var, uint8_t *tmp, uint32_t len, uint32_t w1);
#endif

static void slhi_xmss_node(slh_var_t *var, uint8_t *node, uint32_t i, uint32_t z)
{
  const slh_param_t *prm = var->prm;
  uint32_t j, k, w1;
  int p;
  uint8_t *h0, h[SLH_MAX_HP][SLH_MAX_N];
  uint8_t tmp[SLH_MAX_LEN * SLH_MAX_N];
#ifdef CONFIG_FREERTOS_UNICORE
  uint8_t *sk;
#endif
  size_t n = prm->n;
  size_t len = get_len(prm);

  p = -1;
  i <<= z;
  w1 = (1 << prm->lg_w) - 1;
  for (j = 0; j < (1u << z); j++)
  {
    h0 = p >= 0 ? h[p] : node;
    p++;

    if (var->at_top_layer && var->top_leaves != NULL)
    {
      /* top-layer tree leaves are precomputed at keygen: just look up */
      memcpy(h0, var->top_leaves + i * n, n);
    }
    else
    {
      adrs_set_key_pair_address(var, i);

      /* === Generate a WOTS+ public key. */
      /* Algorithm 6: wots_PKgen(SK.seed, PK.seed, ADRS) */
#ifndef CONFIG_FREERTOS_UNICORE
      slh_wots_pkgen_chains(var, tmp, len, w1);
#else
#ifdef P2MR_HARDWARE_SHA256
      if (!slh_sha2_256_wots_pkgen(var, tmp, len, w1))
#endif
      {
        sk = tmp;
        for (k = 0; k < len; k++)
        {
          adrs_set_chain_address(var, k);
          prm->wots_chain(var, sk, w1);
          sk += n;
        }
      }
#endif
      adrs_set_type_and_clear_not_kp(var, ADRS_WOTS_PK);
      prm->h_t(var, h0, tmp, len * n);

      if (var->capture_leaves != NULL)
      {
        memcpy(var->capture_leaves + i * n, h0, n);
      }
      slhi_progress(var, slhi_wots_hashes(prm));
    }

    /* this slhi_xmss_node() implementation is non-recursive */
    for (k = 0; (j >> k) & 1; k++)
    {
      adrs_set_type_and_clear(var, ADRS_TREE);
      adrs_set_tree_height(var, k + 1);
      adrs_set_tree_index(var, i >> (k + 1));
      p--;
      h0 = p >= 1 ? h[p - 1] : node;
      prm->h_h(var, h0, h0, h[p]);
    }
    i++; /* advance index */
  }
}

/* === Generate an XMSS signature. */
/* Algorithm 10: slhi_xmss_sign(M, SK.seed, idx, PK.seed, ADRS) */

static size_t slhi_xmss_sign(slh_var_t *var, uint8_t *sx, const uint8_t *m,
                        uint32_t idx)
{
  const slh_param_t *prm = var->prm;
  uint32_t j, k;
  uint8_t *auth;
  size_t sx_sz = 0;
  size_t n = prm->n;

  sx_sz = get_len(prm) * n;
  auth = sx + sx_sz;

  for (j = 0; j < prm->hp; j++)
  {
    k = (idx >> j) ^ 1;
    slhi_xmss_node(var, auth, k, j);
    auth += n;
  }
  sx_sz += prm->hp * n;

  adrs_set_type_and_clear_not_kp(var, ADRS_WOTS_HASH);
  adrs_set_key_pair_address(var, idx);
  slhi_wots_sign(var, sx, m);

  return sx_sz;
}

/* === Compute an XMSS public key from an XMSS signature. */
/* Algorithm 11: xmss_PKFromSig(idx, SIGXMSS, M, PK.seed, ADRS) */

static void slhi_xmss_pk_from_sig(slh_var_t *var, uint8_t *root, uint32_t idx,
                             const uint8_t *sig, const uint8_t *m)
{
  const slh_param_t *prm = var->prm;
  size_t n = prm->n;
  uint32_t k;
  const uint8_t *auth;

  adrs_set_type_and_clear_not_kp(var, ADRS_WOTS_HASH);
  adrs_set_key_pair_address(var, idx);

  slhi_wots_pk_from_sig(var, root, sig, m);
  adrs_set_type_and_clear(var, ADRS_TREE);

  auth = sig + (get_len(prm) * n);

  for (k = 0; k < prm->hp; k++)
  {
    adrs_set_tree_height(var, k + 1);
    adrs_set_tree_index(var, idx >> (k + 1));

    if (((idx >> k) & 1) == 0)
    {
      prm->h_h(var, root, root, auth);
    }
    else
    {
      prm->h_h(var, root, auth, root);
    }
    auth += n;
  }
}

/* === Generate a hypertree signature. */
/* Algorithm 12: slhi_ht_sign(M, SK.seed, PK.seed, idx_tree, idx_leaf ) */

static size_t slhi_ht_sign(slh_var_t *var, uint8_t *sh, uint8_t *m, uint64_t i_tree,
                      uint32_t i_leaf)
{
  const slh_param_t *prm = var->prm;
  uint32_t j;
  size_t sx_sz;

  adrs_zero(var);
  adrs_set_tree_address(var, i_tree);
  var->at_top_layer = (prm->d == 1);
  sx_sz = slhi_xmss_sign(var, sh, m, i_leaf);

  for (j = 1; j < prm->d; j++)
  {
    slhi_xmss_pk_from_sig(var, m, i_leaf, sh, m);
    sh += sx_sz;

    i_leaf = i_tree & ((1 << prm->hp) - 1);
    i_tree >>= prm->hp;
    adrs_set_layer_address(var, j);
    adrs_set_tree_address(var, i_tree);
    var->at_top_layer = (j == prm->d - 1);
    slhi_xmss_sign(var, sh, m, i_leaf);
  }

  var->at_top_layer = 0;
  return sx_sz * prm->d;
}

/* === Verify a hypertree signature. */
/* Algorithm 13: slhi_ht_verify(M, SIG_HT, PK.seed, idx_tree, idx_leaf, PK.root) */

static int slhi_ht_verify(slh_var_t *var, const uint8_t *m, const uint8_t *sig_ht,
                     uint64_t i_tree, uint32_t i_leaf)
{
  const slh_param_t *prm = var->prm;
  uint32_t j;
  uint8_t node[SLH_MAX_N] = {0};
  size_t st_sz;

  adrs_zero(var);
  adrs_set_tree_address(var, i_tree);

  slhi_xmss_pk_from_sig(var, node, i_leaf, sig_ht, m);

  st_sz = (prm->hp + get_len(prm)) * prm->n;

  for (j = 1; j < prm->d; j++)
  {
    i_leaf = i_tree & ((1 << prm->hp) - 1);
    i_tree >>= prm->hp;
    adrs_set_layer_address(var, j);
    adrs_set_tree_address(var, i_tree);
    sig_ht += st_sz;
    slhi_xmss_pk_from_sig(var, node, i_leaf, sig_ht, node);
  }

  return memcmp(node, var->pk_root, prm->n) == 0;
}

/* === Generate a FORS private-key value. */
/* Algorithm 14: fors_SKgen(SK.seed, PK.seed, ADRS, idx) */

/* ( see prm->fors_hash() ) */

/* === Computes the root of a Merkle subtree of FORS public values. */
/* Algorithm 15: slhi_fors_node(SK.seed, i, z, PK.seed, ADRS) */

#ifdef P2MR_HARDWARE_SHA256
/* slh_sha2.c: two FORS leaves at a time on the ESP32's SHA unit */
int slh_sha2_256_fors_leaves(slh_var_t *var, uint8_t *leaf_a, uint8_t *leaf_b,
                             uint32_t i);
#endif

static void slhi_fors_node(slh_var_t *var, uint8_t *node, uint32_t i, uint32_t z)
{
  const slh_param_t *prm = var->prm;
  uint8_t h[SLH_MAX_A][SLH_MAX_N], *h0;
  uint32_t j, k;
  int p;
#ifdef P2MR_HARDWARE_SHA256
  int paired = 0; /* this leaf was computed with the one before it */
#endif

  p = -1;
  i <<= z;
  for (j = 0; j < (1u << z); j++)
  {
    /* fors_SKgen() + hash */
    adrs_set_tree_index(var, i);
    h0 = p >= 0 ? h[p] : node;
    p++;
#ifdef P2MR_HARDWARE_SHA256
    /* An even leaf brings the odd one after it, into the slot that the odd one's turn
     * gives it (h[p]); neither has a node to merge before the odd one's turn */
    if (paired)
    {
      paired = 0;
    }
    else if ((j & 1) == 0 && j + 1 < (1u << z) &&
             slh_sha2_256_fors_leaves(var, h0, h[p], i))
    {
      paired = 1;
    }
    else
#endif
    prm->fors_hash(var, h0, 1);

    /* this slhi_fors_node() implementation is non-recursive */
    for (k = 0; (j >> k) & 1; k++)
    {
      adrs_set_tree_height(var, k + 1);
      adrs_set_tree_index(var, i >> (k + 1));
      p--;
      h0 = p > 0 ? h[p - 1] : node;
      prm->h_h(var, h0, h0, h[p]);
    }
    i++; /* advance index */
  }
}

#ifndef CONFIG_FREERTOS_UNICORE

/* Work pool for parallel FORS signing: the k trees are independent, each
 * writes its own n*(1+a) slice of the signature. Workers pull the next
 * unclaimed tree from the shared counter. */
typedef struct
{
  slh_var_t var;            /* private context clone for the secondary core */
  uint8_t *sf;              /* signature base: tree i writes at i*n*(1+a) */
  const uint32_t *vi;       /* per-tree message digits (read-only) */
  volatile uint32_t next_i; /* shared work counter */
  TaskHandle_t primary_handle;
} slh_fors_pool_t;

static void slh_fors_trees_pull(slh_var_t *var, slh_fors_pool_t *pool)
{
  const slh_param_t *prm = var->prm;
  const size_t n = prm->n;
  uint32_t i, j, s;

  while ((i = __atomic_fetch_add(&pool->next_i, 1, __ATOMIC_RELAXED)) < prm->k)
  {
    uint8_t *sf = pool->sf + i * n * (1 + prm->a);

    /* fors_SKgen() */
    adrs_set_tree_index(var, (i << prm->a) + pool->vi[i]);
    prm->fors_hash(var, sf, 0);
    sf += n;

    for (j = 0; j < prm->a; j++)
    {
      s = (pool->vi[i] >> j) ^ 1;
      slhi_fors_node(var, sf, (i << (prm->a - j)) + s, j);
      sf += n;
    }
  }
}

static void slh_fors_trees_secondary(void *arg)
{
  slh_fors_pool_t *pool = (slh_fors_pool_t *)arg;
  slh_fors_trees_pull(&pool->var, pool);
  xTaskNotifyGive(pool->primary_handle);
  vTaskDelete(NULL);
}

#endif /* !CONFIG_FREERTOS_UNICORE */

/* === Generates a FORS signature. */
/* Algorithm 16: slhi_fors_sign(md, SK.seed, PK.seed, ADRS) */

static size_t slhi_fors_sign(slh_var_t *var, uint8_t *sf, const uint8_t *md)
{
  const slh_param_t *prm = var->prm;
  uint32_t vi[SLH_MAX_K];
  size_t n = prm->n;

  base_2b(vi, md, prm->a, prm->k);

#ifndef CONFIG_FREERTOS_UNICORE
  slh_fors_pool_t pool;
  memcpy(&pool.var, var, sizeof(slh_var_t));
  pool.var.adrs = &pool.var.t_adrs; /* re-point ADRS into the clone */
  pool.var.prog_cb = NULL;          /* progress reported by primary only */
  pool.sf = sf;
  pool.vi = vi;
  pool.next_i = 0;
  pool.primary_handle = xTaskGetCurrentTaskHandle();

  const BaseType_t ret = xTaskCreatePinnedToCore(
      slh_fors_trees_secondary, "slh_fors", 3072, &pool,
      JADE_TASK_PRIO_TEMPORARY, NULL, JADE_CORE_SECONDARY);

  /* Primary pulls from the same pool; does all trees if task create failed */
  slh_fors_trees_pull(var, &pool);

  if (ret == pdPASS)
  {
    ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
  }
  slhi_progress(var, prm->k * (slhi_fors_hashes(prm->a) - slhi_fors_hashes(0)));
#else
  uint32_t i, j, s;
  for (i = 0; i < prm->k; i++)
  {
    /* fors_SKgen() */
    adrs_set_tree_index(var, (i << prm->a) + vi[i]);
    prm->fors_hash(var, sf, 0);
    sf += n;

    for (j = 0; j < prm->a; j++)
    {
      s = (vi[i] >> j) ^ 1;
      slhi_fors_node(var, sf, (i << (prm->a - j)) + s, j);
      sf += n;
      slhi_progress(var, slhi_fors_hashes(j));
    }
  }
#endif
  return n * prm->k * (1 + prm->a);
}

/* === Compute a FORS public key from a FORS signature. */
/* Algorithm 17: fors_pkFromSig(SIGFORS , md, PK.seed, ADRS) */

static void slhi_fors_pk_from_sig(slh_var_t *var, uint8_t *pk, const uint8_t *sf,
                             const uint8_t *md)
{
  const slh_param_t *prm = var->prm;
  uint32_t i, j, idx;
  uint32_t vi[SLH_MAX_K];
  uint8_t root[SLH_MAX_K * SLH_MAX_N];
  uint8_t *node;
  size_t n = prm->n;

  base_2b(vi, md, prm->a, prm->k);

  node = root;
  for (i = 0; i < prm->k; i++)
  {
    adrs_set_tree_height(var, 0);

    idx = (i << prm->a) + vi[i];
    adrs_set_tree_index(var, idx);

    prm->h_f(var, node, sf);
    sf += n;

    for (j = 0; j < prm->a; j++)
    {
      adrs_set_tree_height(var, j + 1);
      adrs_set_tree_index(var, idx >> (j + 1));

      if (((vi[i] >> j) & 1) == 0)
      {
        prm->h_h(var, node, node, sf);
      }
      else
      {
        prm->h_h(var, node, sf, node);
      }
      sf += n;
    }
    node += n;
  }

  adrs_set_type_and_clear_not_kp(var, ADRS_FORS_ROOTS);
  prm->h_t(var, pk, root, prm->k * n);
}

/* === Public API */

/* Return standard identifier string for parameter set *prm, or NULL. */
const char *slh_alg_id(const slh_param_t *prm) { return prm->alg_id; }

/* Return public (verification) key size in bytes for parameter set *prm. */
size_t slh_pk_sz(const slh_param_t *prm) { return 2 * prm->n; }

/* Return private (signing) key size in bytes for parameter set *prm. */
size_t slh_sk_sz(const slh_param_t *prm) { return 4 * prm->n; }

#ifdef P2MR_DUAL_CORE
static int p2mr_keygen_root_two_cores(slh_var_t *var, uint8_t *root, uint8_t *leaves_out);
#endif

/* === Generates an SLH-DSA key pair. */
/* Algorithm 18: slh_keygen_internal(SK.seed, SK.prf, PK.seed) */

int slh_keygen_internal(uint8_t *sk, uint8_t *pk, const uint8_t *sk_seed,
                        const uint8_t *sk_prf, const uint8_t *pk_seed,
                        const slh_param_t *prm, uint8_t *top_leaves_out)
{
  slh_var_t var;
  size_t n = prm->n;

  memcpy(sk, sk_seed, n);           /* SK_seed */
  memcpy(sk + n, sk_prf, n);        /* SK.prf */
  memcpy(sk + 2 * n, pk_seed, n);   /* PK.seed */
  memset(sk + 3 * n, 0x00, n);      /* PK.root not generated yet */
  prm->mk_var(&var, NULL, sk, prm); /* fill in partial */
  var.capture_leaves = top_leaves_out; /* optionally save top-tree leaves */

  adrs_zero(&var);
  adrs_set_layer_address(&var, prm->d - 1);
  memcpy(pk, pk_seed, n);              /* PK.seed in pk */
#ifdef P2MR_DUAL_CORE
  if (!p2mr_keygen_root_two_cores(&var, pk + n, top_leaves_out))
#endif
  slhi_xmss_node(&var, pk + n, 0, prm->hp); /* PK.root in pk (compute) */
  memcpy(sk + 3 * n, pk + n, n);       /* PK.root in sk */

  return 0;
}

/* === Generates an SLH-DSA key pair. */
/* Algorithm 21: slh_keygen() */

int slh_keygen(uint8_t *sk, uint8_t *pk, int (*rbg)(uint8_t *x, size_t xlen),
               const slh_param_t *prm)
{
  slh_var_t var;
  uint8_t pk_root[SLH_MAX_N];
  size_t n = prm->n;

  rbg(sk, 3 * n);                   /* SK.seed || SK.prf || PK.seed */
  memcpy(pk, sk + 2 * n, n);        /* PK.seed */
  memset(sk + 3 * n, 0x00, n);      /* PK.root not generated yet */
  prm->mk_var(&var, NULL, sk, prm); /* fill in partial */

  adrs_zero(&var);
  adrs_set_layer_address(&var, prm->d - 1);
  slhi_xmss_node(&var, pk_root, 0, prm->hp);

  /* fill pk_root */
  memcpy(sk + 3 * n, pk_root, n);
  memcpy(pk + n, pk_root, n);
  return 0;
}

/* === sigGen === */

/* (Shared helper function for algorithms 18 and 19.) */

static void slhi_split_digest(uint64_t *i_tree, uint32_t *i_leaf,
                         const uint8_t *digest, const slh_param_t *prm)
{
  size_t md_sz = (prm->k * prm->a + 7) / 8;
  const uint8_t *pi_tree = digest + md_sz;
  size_t i_tree_sz = (prm->h - prm->hp + 7) / 8;
  size_t i_leaf_sz = (prm->hp + 7) / 8;
  const uint8_t *pi_leaf = pi_tree + i_tree_sz;

  *i_tree = slh_toint(pi_tree, i_tree_sz);
  *i_leaf = slh_toint(pi_leaf, i_leaf_sz);
  if ((prm->h - prm->hp) != 64)
  {
    *i_tree &= (UINT64_C(1) << (prm->h - prm->hp)) - UINT64_C(1);
  }
  *i_leaf &= (1 << prm->hp) - 1;
}

#ifdef P2MR_DUAL_CORE
/*
 * Signing on both cores of the ESP32-P4. The first core is the caller's and holds the SHA
 * unit; the second must not touch the unit, and hashes in the PIE (P2MR_PIE, four hashes
 * at a time, sha256_pie.c) or in plain C.
 *
 * The work that doesn't depend on the message comes first, shared through two queues:
 *
 * - The hypertree's leaves (WOTS+ public keys), in groups of 4, for every layer whose
 *   leaves aren't saved from key generation. The first core takes these first: the unit
 *   is fastest at WOTS+ chains. With the PIE, the second core takes them after FORS.
 * - FORS, in (tree, height) units, largest first. The second core takes these first.
 *
 * Then the first core builds the hypertree's authentication paths from the leaves, and
 * the FORS public key and the WOTS+ signatures follow. The signature is the same as on
 * one core.
 */
#define P2MR_FORS_UNITS (SLH_MAX_K * (SLH_MAX_A + 1))
#define P2MR_MAX_D 22
#define P2MR_GROUP 4 /* leaves per group */

typedef struct
{
  slh_var_t var;                       /* the second core's copy of the context */
  uint8_t *sf;                         /* the FORS signature */
  uint32_t vi[SLH_MAX_K];              /* the leaf of each FORS tree */
  uint16_t units[P2MR_FORS_UNITS];     /* (tree << 8) | height; height a: the secret */
  uint32_t n_units;
  volatile uint32_t next;              /* the next unit to take */
  /* Hypertree leaves: those of layer layer0 + j at leaves + j * 2^hp * n, for j below
   * n_layers. trees[j] and own[j] are that layer's tree and the signature's leaf in
   * it. */
  uint8_t *leaves;
  uint32_t n_layers;
  uint32_t layer0;
  uint64_t trees[P2MR_MAX_D];
  uint32_t own[P2MR_MAX_D];
  uint32_t n_groups;
  volatile uint32_t next_group;        /* the next group of leaves to take */
  volatile uint32_t second_hashes;     /* the second core's hashes so far */
  SemaphoreHandle_t finished;
} p2mr_fors_pool_t;

static p2mr_fors_pool_t p2mr_pool; /* one signature at a time: the SHA unit is held */

#ifdef P2MR_PROFILE
/* Microseconds in the two-core work, from its start: [0] the second core's FORS done,
 * [1] its leaves done, [2] the first core's leaves done, [3] its FORS done, [4] the wait
 * over, [5] the paths done, [6] the end; [7] groups and [8] units the second core took */
#include "esp_timer.h" /* one clock for both cores; each core has its own cycle count */
static volatile uint32_t p2mr_t[9], p2mr_t_start;
#define P2MR_MARK(i) (p2mr_t[i] = (uint32_t)esp_timer_get_time() - p2mr_t_start)
#else
#define P2MR_MARK(i) ((void)0)
#endif

/* The FORS address of the one-core path, with the tree and key pair of this signature */
static void p2mr_fors_adrs(slh_var_t *var, uint64_t i_tree, uint32_t i_leaf)
{
  adrs_zero(var);
  adrs_set_tree_address(var, i_tree);
  adrs_set_type_and_clear_not_kp(var, ADRS_FORS_TREE);
  adrs_set_key_pair_address(var, i_leaf);
}

/* One unit of slhi_fors_sign(); returns the hashes it counts for the progress bar */
static uint32_t p2mr_fors_unit(slh_var_t *var, p2mr_fors_pool_t *pool, uint32_t unit)
{
  const slh_param_t *prm = var->prm;
  const size_t n = prm->n;
  const uint32_t i = unit >> 8, j = unit & 0xff;
  uint8_t *sf = pool->sf + i * n * (1 + prm->a);

  if (j == prm->a)
  {
    /* fors_SKgen() */
    adrs_set_tree_index(var, (i << prm->a) + pool->vi[i]);
    prm->fors_hash(var, sf, 0);
    return 0;
  }
  slhi_fors_node(var, sf + n * (1 + j), (i << (prm->a - j)) + ((pool->vi[i] >> j) ^ 1), j);
  return slhi_fors_hashes(j);
}

/* The address of hypertree layer j, as slhi_ht_sign() sets it */
static void p2mr_ht_layer_adrs(slh_var_t *var, uint32_t j, uint64_t tree)
{
  if (j == 0)
  {
    adrs_zero(var);
  }
  else
  {
    adrs_set_layer_address(var, j);
  }
  adrs_set_tree_address(var, tree);
}

/* One leaf of the tree at var's address: slhi_xmss_node()'s WOTS+ public key, on the
 * unit */
static void p2mr_ht_leaf(slh_var_t *var, uint32_t kp, uint8_t *leaf)
{
  const slh_param_t *prm = var->prm;
  const size_t n = prm->n;
  const uint32_t len = get_len(prm);
  const uint32_t w1 = (1 << prm->lg_w) - 1;
  uint8_t tmp[SLH_MAX_LEN * SLH_MAX_N];
  uint32_t k;

  adrs_set_key_pair_address(var, kp);
#ifdef P2MR_HARDWARE_SHA256
  if (!slh_sha2_256_wots_pkgen(var, tmp, len, w1))
#endif
  {
    for (k = 0; k < len; k++)
    {
      adrs_set_chain_address(var, k);
      prm->wots_chain(var, tmp + k * n, w1);
    }
  }
  adrs_set_type_and_clear_not_kp(var, ADRS_WOTS_PK);
  prm->h_t(var, leaf, tmp, len * n);
}

/* The leaves a group adds to the progress count: all but the signature's own leaf */
static uint32_t p2mr_group_hashes(const p2mr_fors_pool_t *pool, uint32_t g, uint32_t per_layer)
{
  const uint32_t layer = g / per_layer;
  const uint32_t first = (g % per_layer) * P2MR_GROUP;
  const uint32_t own = pool->own[layer];
  const uint32_t leaves = P2MR_GROUP - (own >= first && own < first + P2MR_GROUP);
  return leaves * slhi_wots_hashes(pool->var.prm);
}

#ifdef P2MR_PIE
/* A group of leaves on the second core, in the PIE */
static void p2mr_group_pie(slh_var_t *var, p2mr_fors_pool_t *pool, uint32_t g,
                           uint32_t per_layer)
{
  const size_t n = var->prm->n;
  const uint32_t layer = g / per_layer;
  const uint32_t first = (g % per_layer) * P2MR_GROUP;
  uint8_t *base = pool->leaves + ((size_t)layer << var->prm->hp) * n;
  uint32_t kp[P2MR_GROUP];
  uint8_t *out[P2MR_GROUP];
  uint8_t ac[22];
  uint32_t l;

  p2mr_ht_layer_adrs(var, pool->layer0 + layer, pool->trees[layer]);
  adrsc_22(var, ac);
  for (l = 0; l < P2MR_GROUP; l++)
  {
    kp[l] = first + l;
    out[l] = base + (first + l) * n;
  }
  p2mr_pie_wots_leaves(ac, kp, out);
}

/* One FORS unit on the second core, in the PIE (the secrets, one hash each, in plain
 * C) */
static uint32_t p2mr_fors_unit_pie(slh_var_t *var, p2mr_fors_pool_t *pool, uint32_t unit)
{
  const slh_param_t *prm = var->prm;
  const size_t n = prm->n;
  const uint32_t i = unit >> 8, j = unit & 0xff;
  uint8_t ac[22];

  if (j == prm->a)
  {
    return p2mr_fors_unit(var, pool, unit);
  }
  adrsc_22(var, ac);
  p2mr_pie_fors_node(ac, (i << (prm->a - j)) + ((pool->vi[i] >> j) ^ 1), j,
                     pool->sf + i * n * (1 + prm->a) + n * (1 + j));
  return slhi_fors_hashes(j);
}
#endif

static void p2mr_fors_second_core(void *arg)
{
  p2mr_fors_pool_t *pool = (p2mr_fors_pool_t *)arg;
  slh_var_t *var = &pool->var;
  uint32_t u;

#ifdef P2MR_PIE
  const uint32_t per_layer = (1u << var->prm->hp) / P2MR_GROUP;
  uint32_t g;

  p2mr_pie_start(var->sha2_256_pk_seed.s, var->sk_seed);
  while ((u = __atomic_fetch_add(&pool->next, 1, __ATOMIC_RELAXED)) < pool->n_units)
  {
    const uint32_t hashes = p2mr_fors_unit_pie(var, pool, pool->units[u]);
    __atomic_fetch_add(&pool->second_hashes, hashes, __ATOMIC_RELAXED);
#ifdef P2MR_PROFILE
    p2mr_t[8]++;
#endif
  }
  P2MR_MARK(0);
  while (get_len(var->prm) == P2MR_PIE_WOTS_LEN && var->prm->lg_w == 4 &&
         (g = __atomic_fetch_add(&pool->next_group, 1, __ATOMIC_RELAXED)) < pool->n_groups)
  {
    p2mr_group_pie(var, pool, g, per_layer);
    __atomic_fetch_add(&pool->second_hashes, p2mr_group_hashes(pool, g, per_layer),
                       __ATOMIC_RELAXED);
#ifdef P2MR_PROFILE
    p2mr_t[7]++;
#endif
  }
  P2MR_MARK(1);
  p2mr_pie_finish();
#else
  while ((u = __atomic_fetch_add(&pool->next, 1, __ATOMIC_RELAXED)) < pool->n_units)
  {
    const uint32_t hashes = p2mr_fors_unit(var, pool, pool->units[u]);
    __atomic_fetch_add(&pool->second_hashes, hashes, __ATOMIC_RELAXED);
  }
#endif
  xSemaphoreGive(pool->finished);
  vTaskDelete(NULL);
}

/*
 * Runs the pool's leaf groups and FORS units on both cores, and returns when all are
 * done. The second core starts with var's address (FORS units need the FORS address).
 * Leaves var->prog_extra set; the caller adds the second core's hashes.
 */
static void p2mr_two_cores_run(slh_var_t *var, p2mr_fors_pool_t *pool)
{
  const slh_param_t *prm = var->prm;
  const size_t n = prm->n;
  const uint32_t per_layer = (1u << prm->hp) / P2MR_GROUP;
  const adrs_t start_adrs = *var->adrs;
  uint32_t i, u, g;
  int started;

  pool->second_hashes = 0;
#ifdef P2MR_PROFILE
  memset((void *)p2mr_t, 0, sizeof(p2mr_t));
  p2mr_t_start = (uint32_t)esp_timer_get_time();
#endif
  memcpy(&pool->var, var, sizeof(slh_var_t));
  pool->var.adrs = &pool->var.t_adrs;
  pool->var.prog_cb = NULL;
  pool->var.soft_sha = 1;
  pool->finished = xSemaphoreCreateBinary();
  /* On the other core from the caller's (core 0 in the application, whose MicroPython
   * task runs on core 1). Priority 1, as the display task's: at the idle priority it would
   * get only half of the core, since ESP-IDF's idle task does not yield to tasks of its
   * own priority. The stack also holds the PIE's registers if another task on that core
   * takes the PIE. */
  started = pool->finished != NULL &&
            xTaskCreatePinnedToCore(p2mr_fors_second_core, "p2mr_fors", 6144, pool, 1, NULL,
                                    1 - (int)xPortGetCoreID()) == pdPASS;
  var->prog_extra = &pool->second_hashes;

  /* The leaves, on this core and the unit */
  while ((g = __atomic_fetch_add(&pool->next_group, 1, __ATOMIC_RELAXED)) < pool->n_groups)
  {
    const uint32_t layer = g / per_layer;
    const uint32_t first = (g % per_layer) * P2MR_GROUP;
    uint8_t *base = pool->leaves + ((size_t)layer << prm->hp) * n;
    p2mr_ht_layer_adrs(var, pool->layer0 + layer, pool->trees[layer]);
    for (i = first; i < first + P2MR_GROUP; i++)
    {
      if (i != pool->own[layer])
      {
        p2mr_ht_leaf(var, i, base + i * n);
        slhi_progress(var, slhi_wots_hashes(prm));
      }
    }
  }

  P2MR_MARK(2);

  /* What is left of FORS */
  *var->adrs = start_adrs;
  while ((u = __atomic_fetch_add(&pool->next, 1, __ATOMIC_RELAXED)) < pool->n_units)
  {
    slhi_progress(var, p2mr_fors_unit(var, pool, pool->units[u]));
  }
  P2MR_MARK(3);
  if (started)
  {
    xSemaphoreTake(pool->finished, portMAX_DELAY);
  }
  P2MR_MARK(4);
  if (pool->finished != NULL)
  {
    vSemaphoreDelete(pool->finished);
  }
}

/* The leaf and tree of each hypertree layer */
static void p2mr_ht_indices(const slh_param_t *prm, uint64_t i_tree, uint32_t i_leaf,
                            uint64_t *trees, uint32_t *leaves)
{
  uint32_t j;
  for (j = 0; j < prm->d; j++)
  {
    trees[j] = i_tree;
    leaves[j] = i_leaf;
    i_leaf = i_tree & ((1 << prm->hp) - 1);
    i_tree >>= prm->hp;
  }
}

/*
 * Key generation on both cores: the top tree's leaves are shared as signing shares the
 * hypertree's (into leaves_out when given, as the saved leaves), then this core computes
 * the root from them. Returns 0 when it can't, and the caller computes the root on one
 * core.
 */
static int p2mr_keygen_root_two_cores(slh_var_t *var, uint8_t *root, uint8_t *leaves_out)
{
  const slh_param_t *prm = var->prm;
  p2mr_fors_pool_t *pool = &p2mr_pool;
  const uint8_t *saved = var->top_leaves;
  uint8_t *capture = var->capture_leaves;

  if (prm->n != 16 || prm->hp < 2 || prm->hp > 16)
  {
    return 0;
  }
  pool->leaves = leaves_out != NULL ? leaves_out : malloc(((size_t)1 << prm->hp) * prm->n);
  if (pool->leaves == NULL)
  {
    return 0;
  }
  pool->sf = NULL;
  pool->n_units = 0;
  pool->next = 0;
  pool->n_layers = 1;
  pool->layer0 = prm->d - 1;
  pool->trees[0] = 0;
  pool->own[0] = UINT32_MAX; /* no leaf to leave out */
  pool->n_groups = (1u << prm->hp) / P2MR_GROUP;
  pool->next_group = 0;
  p2mr_two_cores_run(var, pool);
  var->prog_extra = NULL;
  var->prog_done += pool->second_hashes;

  adrs_zero(var);
  adrs_set_layer_address(var, prm->d - 1);
  var->top_leaves = pool->leaves;
  var->at_top_layer = 1;
  var->capture_leaves = NULL;
  slhi_xmss_node(var, root, 0, prm->hp);
  var->top_leaves = saved;
  var->at_top_layer = 0;
  var->capture_leaves = capture;
  if (pool->leaves != leaves_out)
  {
    free(pool->leaves);
  }
  pool->leaves = NULL;
  return 1;
}

static size_t p2mr_sign_digest_two_cores(slh_var_t *var, uint8_t *sig, const uint8_t *md,
                                         uint64_t i_tree, uint32_t i_leaf)
{
  const slh_param_t *prm = var->prm;
  const size_t n = prm->n;
  const size_t fors_sz = n * prm->k * (1 + prm->a);
  const size_t wots_sz = get_len(prm) * n;
  const size_t sx_sz = wots_sz + prm->hp * n;
  const uint32_t per_layer = (1u << prm->hp) / P2MR_GROUP;
  p2mr_fors_pool_t *pool = &p2mr_pool;
  uint8_t m[SLH_MAX_N];
  uint8_t *sh = sig + fors_sz;
  const uint8_t *saved_leaves = var->top_leaves;
  uint32_t i, j;

  /* FORS work for both cores */
  base_2b(pool->vi, md, prm->a, prm->k);
  pool->n_units = 0;
  for (j = prm->a; j-- > 0;)
  {
    for (i = 0; i < prm->k; i++)
    {
      pool->units[pool->n_units++] = (uint16_t)((i << 8) | j);
    }
  }
  for (i = 0; i < prm->k; i++)
  {
    pool->units[pool->n_units++] = (uint16_t)((i << 8) | prm->a);
  }
  pool->sf = sig;
  pool->next = 0;
  pool->second_hashes = 0;

  /* The hypertree's leaves: every layer's, except the top layer's when they are saved */
  p2mr_ht_indices(prm, i_tree, i_leaf, pool->trees, pool->own);
  pool->n_layers = saved_leaves != NULL ? prm->d - 1 : prm->d;
  pool->leaves = (prm->hp >= 2 && prm->hp <= 16)
                     ? malloc(((size_t)pool->n_layers << prm->hp) * n)
                     : NULL;
  if (pool->leaves == NULL)
  {
    pool->n_layers = 0; /* the paths are computed as on one core */
  }
  pool->layer0 = 0;
  pool->n_groups = pool->n_layers * per_layer;
  pool->next_group = 0;

  p2mr_fors_adrs(var, i_tree, i_leaf);
  p2mr_two_cores_run(var, pool);
  p2mr_fors_adrs(var, i_tree, i_leaf);
  var->prog_extra = NULL;
  var->prog_done += pool->second_hashes;

  /* The hypertree's authentication paths: from the leaves just computed, or (top layer)
   * from the saved ones */
  for (j = 0; j < prm->d; j++)
  {
    p2mr_ht_layer_adrs(var, j, pool->trees[j]);
    if (j < pool->n_layers)
    {
      var->top_leaves = pool->leaves + ((size_t)j << prm->hp) * n;
      var->at_top_layer = 1;
    }
    else
    {
      var->top_leaves = saved_leaves;
      var->at_top_layer = (j == prm->d - 1);
    }
    for (i = 0; i < prm->hp; i++)
    {
      slhi_xmss_node(var, sh + j * sx_sz + wots_sz + i * n, (pool->own[j] >> i) ^ 1, i);
    }
  }
  var->at_top_layer = 0;
  var->top_leaves = saved_leaves;
  free(pool->leaves);
  pool->leaves = NULL;
  P2MR_MARK(5);

  /* The FORS public key, then the WOTS+ signatures up the hypertree */
  p2mr_fors_adrs(var, i_tree, i_leaf);
  slhi_fors_pk_from_sig(var, m, sig, md);
  for (j = 0; j < prm->d; j++)
  {
    p2mr_ht_layer_adrs(var, j, pool->trees[j]);
    adrs_set_type_and_clear_not_kp(var, ADRS_WOTS_HASH);
    adrs_set_key_pair_address(var, pool->own[j]);
    slhi_wots_sign(var, sh + j * sx_sz, m);
    if (j + 1 < prm->d)
    {
      slhi_xmss_pk_from_sig(var, m, pool->own[j], sh + j * sx_sz, m);
    }
  }
  slhi_progress(var, 0); /* the second core's last hashes */
  P2MR_MARK(6);
#ifdef P2MR_PROFILE
  printf("#INFO prof2 us: c0 fors %lu leaves %lu | c1 leaves %lu fors %lu wait %lu "
         "paths %lu end %lu | c0 groups %lu units %lu\n",
         (unsigned long)p2mr_t[0], (unsigned long)p2mr_t[1],
         (unsigned long)p2mr_t[2], (unsigned long)p2mr_t[3],
         (unsigned long)p2mr_t[4], (unsigned long)p2mr_t[5],
         (unsigned long)p2mr_t[6], (unsigned long)p2mr_t[7],
         (unsigned long)p2mr_t[8]);
#endif
  return fors_sz + prm->d * sx_sz;
}
#endif /* P2MR_DUAL_CORE */

/* Core signing function that just takes in "digest" and an already */
/* initialized secret key context. *sig points to signature after */
/* randomizer.  Returns the length of |SIG_FORS + SIG_HT| written at *sig. */

static size_t slh_sign_digest(slh_var_t *var, uint8_t *sig,
                              const uint8_t *digest)
{
  const uint8_t *md = digest;
  uint64_t i_tree = 0;
  uint32_t i_leaf = 0;
  uint8_t pk_fors[SLH_MAX_N] = {0};
  size_t sig_sz;

  slhi_split_digest(&i_tree, &i_leaf, digest, var->prm);
#ifdef P2MR_DUAL_CORE
  if (var->prm->n == 16)
  {
    return p2mr_sign_digest_two_cores(var, sig, md, i_tree, i_leaf);
  }
#endif

  adrs_zero(var);
  adrs_set_tree_address(var, i_tree);
  adrs_set_type_and_clear_not_kp(var, ADRS_FORS_TREE);
  adrs_set_key_pair_address(var, i_leaf);

  /* SIG_FORS */
#ifdef P2MR_PROFILE
  uint32_t p2mr_c0 = esp_cpu_get_cycle_count();
#endif
  sig_sz = slhi_fors_sign(var, sig, md);
  slhi_fors_pk_from_sig(var, pk_fors, sig, md);
#ifdef P2MR_PROFILE
  uint32_t p2mr_c1 = esp_cpu_get_cycle_count();
#endif

  /* SIG_HT */
  sig += sig_sz;
  sig_sz += slhi_ht_sign(var, sig, pk_fors, i_tree, i_leaf);
#ifdef P2MR_PROFILE
  uint32_t p2mr_c2 = esp_cpu_get_cycle_count();
  printf("#INFO prof fors %lu ht %lu tweak %lu calls %lu chains %lu\n",
         (unsigned long)(p2mr_c1 - p2mr_c0), (unsigned long)(p2mr_c2 - p2mr_c1),
         (unsigned long)p2mr_prof[0], (unsigned long)p2mr_prof[1], (unsigned long)p2mr_prof[2]);
  p2mr_prof[0] = p2mr_prof[1] = p2mr_prof[2] = 0;
#endif

  return sig_sz;
}

/* Algorithm 19: slh_sign_internal(M, SK, addrnd) */

size_t slh_sign_internal(uint8_t *sig, const uint8_t *m, size_t m_sz,
                         const uint8_t *sk, const uint8_t *addrnd,
                         const slh_param_t *prm)
{
  slh_var_t var;
  const uint8_t *opt_rand;
  uint8_t digest[SLH_MAX_M];
  size_t sig_sz;

  /* set up secret key etc */
  prm->mk_var(&var, NULL, sk, prm);

  if (addrnd != NULL)
  {
    opt_rand = addrnd; /* randomnesss; non-determinsitic */
  }
  else
  {
    opt_rand = var.pk_seed; /* deterministic variant */
  }

  /* randomized hashing; R (first part of signarure) */
  sig_sz = prm->n;
  prm->prf_msg(&var, sig, opt_rand, m, m_sz, NULL, SLH_CTX_SZ_NO_CONTEXT);
  prm->h_msg(&var, digest, sig, m, m_sz, NULL, SLH_CTX_SZ_NO_CONTEXT);

  /* create FORS and HT signature parts */
  sig_sz += slh_sign_digest(&var, sig + sig_sz, digest);

  return sig_sz;
}

/* Algorithm 22: slh_sign(M, ctx, SK) */

size_t slh_sign(uint8_t *sig, const uint8_t *m, size_t m_sz, const uint8_t *ctx,
                size_t ctx_sz, const uint8_t *sk, const uint8_t *addrnd,
                const slh_param_t *prm, slh_progress_cb cb, void *ud,
                const uint8_t *top_leaves)
{
  slh_var_t var;
  const uint8_t *opt_rand;
  uint8_t digest[SLH_MAX_M] = {0};
  size_t sig_sz;

  if (ctx_sz > 255)
  {
    return 0;
  }

  /* set up secret key etc */
  prm->mk_var(&var, NULL, sk, prm);
  var.prog_cb = cb; var.prog_ud = ud;
  var.prog_done = 0; var.prog_percent = 0;
  var.prog_total = slhi_sign_hashes(prm, top_leaves != NULL);
  var.top_leaves = top_leaves; /* optional cached layer d-1 leaves */

  if (addrnd != NULL)
  {
    opt_rand = addrnd; /* randomnesss; non-determinsitic */
  }
  else
  {
    opt_rand = var.pk_seed; /* deterministic variant */
  }

  /* randomized hashing; R (first part of signarure) */
  sig_sz = prm->n;
  prm->prf_msg(&var, sig, opt_rand, m, m_sz, ctx, ctx_sz);
  prm->h_msg(&var, digest, sig, m, m_sz, ctx, ctx_sz);

  /* create FORS and HT signature parts */
  sig_sz += slh_sign_digest(&var, sig + sig_sz, digest);

  return sig_sz;
}

/* === sigVer === */

/* most of Algorithm 20: slh_verify_internal(M, SIG, PK) */

static int slh_verify_digest(slh_var_t *var, const uint8_t *digest,
                             const uint8_t *sig, size_t sig_sz,
                             const slh_param_t *prm)
{
  uint8_t pk_fors[SLH_MAX_N] = { 0 };
  const uint8_t *sig_fors;
  const uint8_t *sig_ht;
  const uint8_t *md = digest;
  uint64_t i_tree = 0;
  uint32_t i_leaf = 0;

  sig_fors = sig + prm->n;
  sig_ht = sig + ((1 + prm->k * (1 + prm->a)) * prm->n);

  /* check signature length */
  if (sig_sz != slh_sig_sz(prm))
  {
    return 0; /* false */
  }

  slhi_split_digest(&i_tree, &i_leaf, digest, prm);

  adrs_zero(var);
  adrs_set_tree_address(var, i_tree);
  adrs_set_type_and_clear_not_kp(var, ADRS_FORS_TREE);
  adrs_set_key_pair_address(var, i_leaf);

  slhi_fors_pk_from_sig(var, pk_fors, sig_fors, md);

  return slhi_ht_verify(var, pk_fors, sig_ht, i_tree, i_leaf);
}

/* Algorithm 20: slh_verify_internal(M, SIG, PK) */

int slh_verify_internal(const uint8_t *m, size_t m_sz, const uint8_t *sig,
                        size_t sig_sz, const uint8_t *pk,
                        const slh_param_t *prm)
{
  slh_var_t var;
  uint8_t digest[SLH_MAX_M];

  /* use Hmsg directly */
  prm->mk_var(&var, pk, NULL, prm);
  prm->h_msg(&var, digest, sig, m, m_sz, NULL, SLH_CTX_SZ_NO_CONTEXT);

  return slh_verify_digest(&var, digest, sig, sig_sz, prm);
}

/* === Verifies a pure SLH-DSA signature. */
/* Algorithm 24: slh_verify(M, SIG, ctx, PK) */

int slh_verify(const uint8_t *m, size_t m_sz, const uint8_t *sig, size_t sig_sz,
               const uint8_t *ctx, size_t ctx_sz, const uint8_t *pk,
               const slh_param_t *prm)
{
  slh_var_t var;
  uint8_t digest[SLH_MAX_M];

  if (ctx_sz > 255)
  {
    return 0; /* false */
  }

  /* create the "pure" hash (with context) */
  prm->mk_var(&var, pk, NULL, prm);
  prm->h_msg(&var, digest, sig, m, m_sz, ctx, ctx_sz);

  return slh_verify_digest(&var, digest, sig, sig_sz, prm);
}
