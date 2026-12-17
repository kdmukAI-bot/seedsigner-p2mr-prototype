# SHRINCS key generation on the Raspberry Pi Zero W's GPU

Every address has its own SHRINCS key, and most of a key's cost is the stateless part's top
tree: 512 WOTS+ leaves of 35 chains each, about 290,000 compressions. Signing builds the
same kind of tree for each hypertree layer and already runs those chains on the VideoCore
IV's QPUs (`native/pi/xs_gpu.c`), so key generation uses the same kernels for the top
layer. `native/pi/slh_fast.c` replaces slhdsa-c's `slh_keygen_internal()` on the Pi, as it
replaces `slh_sign()`; the Pi Makefile renames slhdsa-c's own to
`slh_keygen_internal_jade`, which still serves other parameter sets.

On the Pi Zero W, one SHRINCS key (2026-12-13, the same keys byte for byte):

| Path | Before | After |
|---|---|---|
| GPU | 664 ms (slhdsa-c on the ARM) | 65 ms |
| ARM alone (`P2MR_GPU=0`, or no `/dev/vcio`) | 664 ms | 533 ms |
| "Deriving keys..." in the app, one address with one P-521 key | 853 ms | 123 ms |

An address now has three P-521 keys, and the app takes about 204 ms to derive it on the GPU
path.

The ARM-only gain comes from routing the leaves through `slh_fast.c`'s chain code (the
ARMv6 assembly step), which a stock SeedSigner OS image runs, since its kernel has no
`/dev/vcio`.

## How the work is split

- The QPUs compute every chain's start value (one PRF launch over all 17,920 chains) and
  then its 15 steps, in 8 launches of 64 leaves each. The ARM compresses each leaf's 35
  chain ends into the leaf as soon as its launch is in, and folds the 512 leaves into the
  root at the end.
- Each launch costs about 1 ms of mailbox call on top of its work, so fewer launches would
  save that time, but the ARM would wait longer for its first leaves. One key took 78.7 ms
  in 1 launch, 70.4 ms in 2, 67.5 ms in 4, and 66.7 ms in 8.
- The ARM still waits for the QPUs for about 44 ms of the 65. Other ARM work, such as one
  of the address's P-521 keys (about 25 ms each), would fit in that time, but it is a
  separate call.

## Rules

- **One GPU job at a time.** `xs_gpu.c` keeps one job's state. A thread that calls while
  another thread's job runs gets the ARM path, and only the thread that began a job gets
  leaves from it: otherwise a second key or signature could pick up chain ends computed
  for another key.
- **Secrets in GPU memory are handled as signing handles them.** The four rows of SK.seed
  are zeroed right after the PRF launch, and each chain's secret start value is overwritten
  in place by its public end. After a failed launch, the start values are zeroed and the
  ARM computes the rest; the key is the same either way.
- **Watch inlining in slh_fast.c.** Key generation's tree code calls the same small block
  builders as signing's (`node_block()`, `blk32()`). With a second caller, GCC stopped
  inlining them into signing's tree loop, which runs about 84,000 times a signature, and
  ARM-only signing became 0.7% slower. Both are now forced inline. After changing that
  file, compare ARM-only signing against the previous library in one session, not against
  older figures: the same library varies by a few milliseconds between runs.

## Checks

- `scripts/pi_sign_compare.sh` counts keys and signatures made on the GPU, on the ARM, and
  on the ARM after a GPU failure, and compares them with the desktop's. Run it with the
  GPU, with `P2MR_GPU=0`, and with `P2MR_GPU_TEST_FAIL` set to 100 (the PRF launch) and 0
  to 7 (each of key generation's chain launches; 0 to 4 are also signing's layers).
- `make -C native/pi TARGET=host` builds the same code with C chains and no GPU for a
  desktop, to compare its keys with the desktop library's.
