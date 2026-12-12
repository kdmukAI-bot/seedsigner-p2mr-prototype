# Signing speed on the ESP32-P4: the rules behind it

SHRINCS (stateless) and P-521 signing on the Waveshare ESP32-P4 Touch LCD 4.3 use the
chip's SHA unit, its PIE vector instructions, both cores, and faster replacements for some
of mbedTLS's arithmetic. Each technique is explained where it is coded:
`native/esp32/sha256_hardware.c`, `native/esp32/sha256_pie.c`, `native/p521_field.c`, and
`native/p521_schnorr.c`. This note holds what applies across them: how the work is split,
what the screen costs, what has to stay true, what to check after an update, and what was
tried and dropped.

## Two cores, or one

- MicroPython's task runs on core 1 and owns the SHA unit. With two cores (the default), a
  worker task on core 0 hashes in the PIE. For SHRINCS, core 0 takes FORS's work first and
  then groups of four hypertree leaves, and core 1 takes leaves first and FORS last. Both
  draw from shared counters, so they finish together. For P-521, core 0 does the steps
  that don't depend on the caller's next one.
- Every speedup must also build for one core, which leaves core 0 to the interface:
  `P2MR_CORES=1 scripts/build_firmware.sh`. On one core the SHA unit alone is faster than
  the PIE for every kind of hash, so that build doesn't use the PIE. Both builds give the
  same keys and signatures.
- The progress count includes core 0's hashes, so the bar still gets its 100 updates in
  order.

## The screen costs signing time

- The 4.3-inch panel's display task redraws the whole 800 by 480 frame and rotates it on
  the CPU, so every frame costs the same, whatever changed. While SHRINCS signs, a 100 ms
  LVGL timer draws the progress bar about 10 times a second. Each frame takes a fixed
  slice of signing time, so a smoother bar means slower signing. LVGL runs its timers on
  the display's 33 ms refresh, so only multiples of 33 ms give the rate they promise.
- A progress update must not wait for the display. The signer only posts the percentage,
  and the timer puts the latest one on the screen. Setting it under the display lock made
  the signer wait for a frame at every update.
- An animation on the screen slows work on the other core too, even with all of that
  work's code and data in internal RAM; the cause is not known. The spinner made P-521
  signing about 50% slower, so P-521 signs on a still screen
  (`run_loading_screen(..., animate=False)`).
- The display task is created without a fixed core, but ESP-IDF pins it to the core it is
  on when it first uses the FPU or the PIE. That varies from boot to boot, and not evenly.
  On core 1 it shares MicroPython's core, and the bar costs more (several times more on
  the one-core build). Time a change over several boots and compare boots with the display
  task on the same core: `scripts/time_boots.py` and `scripts/time_p521.py` record its
  core.

## What has to stay true

- Every signature is verified before the signer returns it. That also catches a wrong
  saved leaf or a fault in the SHA unit. The top tree's leaves, saved at key generation,
  are public values, and signing must still work without them.
- The SHA unit code stops on an all-zero result in the words it reads back, clears the
  block registers when it releases the unit, and clears its copy of them whenever it takes
  the unit.
- Keys and signatures equal the plain-C build's, byte for byte. Run
  `scripts/sign_compare.sh` on the board after any change to the signer, with both the
  one-core and two-core builds.
- Only public data goes through variable-time code (P-521 verification's own arithmetic).
  One exception: signing checks its own signature with that code, and the check sees s
  before it passes. So a signature that a fault made wrong has gone through variable-time
  code before it is withheld. mbedTLS's constant-time s·G in that check would close the
  gap for about 6 ms.

## After an ESP-IDF or mbedTLS update

- The P-521 code replaces three mbedTLS functions through the linker (`-Wl,--wrap`) and
  the group's private reduction function (`grp->modp`). That relies on ecp.c calling those
  functions from another object file, and on mbedTLS's private group structure. Run
  `make -C native field-check`, which tests every replacement against mbedTLS's own
  function, and the board checks.
- `sha256_pie.c` masks interrupts around each PIE compression because ESP-IDF v5.5.5
  doesn't save all of the PIE's registers on a task switch. Keep the guard until a newer
  version is shown to save them all.
- The mbedTLS settings for P-521 (big-number accelerator off, fixed-point tables on, in
  `firmware/builder.patch`) come from [the benchmark report's
  note](https://github.com/kdmukAI-bot/post-quantum-signature-benchmarks/blob/main/docs/knowledge/esp32-p4-ecc-mpi-accelerator-and-tables.md).

## Code size

The ESP32-P4 runs code from internal RAM through its L1 instruction cache. Fully unrolled
P-521 field code, which GCC then inlined into the point functions, didn't fit, and a point
doubling took 30% longer than the sum of its parts. So the product is computed two rows at
a time, the square stays unrolled, and the field operations stay out of line. Check speed
and code size together before unrolling or inlining more.

## Tried and dropped

| Idea | Why not |
|---|---|
| Sharing the SHA unit between the cores | Little gain: the lock costs about 80 cycles per compression |
| Moving four words per access to the SHA unit with the PIE | The PIE's 128-bit loads and stores fault on the unit's registers, and its 64-bit ones read or write wrong words without a fault |
| PIE rounds between the SHA unit's stores on core 1 | A load from RAM waits for every earlier store to the unit, and the rounds load often. Estimated at 4 to 5% on two cores and 6 to 8% on one, for a large change (the unit's steps woven into generated assembly) |
| Writing all 16 block words for every hash | Slower than writing only the words that changed |
| A faster clock for the SHA unit | ESP-IDF already picks the fastest source, 240 MHz |
| The RSA/MPI unit for P-521's 17-limb products | Not measured on the P4; on the ESP32-S3 the unit's operation alone took about as long as the software product takes here, before moving the operands over the bus |
| Splitting P-521 verification's e·P across the cores | Its doublings depend on each other, and computing 2^261·P first costs the doublings it would save. Signing gains only because core 0 is otherwise idle during k·G |
| mbedTLS at -O3, or `MBEDTLS_ECP_WINDOW_SIZE` 5 or 6 | 1.5 to 2% |
| mbedTLS in internal RAM | About 1% |
| wolfSSL's P-521 code | GPLv3 or commercial; SeedSigner is MIT |
