# Where code lands in the Pi Zero W signer moves its signing times

The Pi Zero W build of the signer is one shared library, made from `native/pi/` by
`scripts/build_pi.sh signer`. When one function grows or shrinks, every function after it
in the library moves. On the Pi Zero W's ARM1176, a move of about 2 KB changed the time of
SHRINCS signing on the ARM by 2.2%, though that code compiled to the same instructions in
both builds.

## Measured

UMAAL in the P-521 field code (`native/p521_field.c`) made `mul_17()` and `sqr_17()`
together 2,172 bytes smaller. The SHRINCS code sits after them in the library, so all of it
moved down by 2,172 bytes, and each of its functions kept its size. Stateless SHRINCS
signing on the ARM alone (`P2MR_GPU=0`), with the app stopped, as the median of four
processes of three signatures each:

| Build | SHRINCS signing on the ARM |
|---|---|
| Portable C product and square | 2,617 ms |
| UMAAL | 2,673 ms |
| UMAAL, plus 2,168 bytes of padding that a branch skips, after the square | 2,616 ms |

The padding put every SHRINCS function back at its address in the portable build, and the
time came back with it. Building with `-falign-functions=32 -falign-loops=32` left the gap
in place (2,571 ms against 2,632). Every signature was the same, byte for byte, in every
build. Layout moved P-521 too: keypair signing took 52.8 ms with the portable code, 50.7 ms
with UMAAL, and 51.4 ms with UMAAL and the padding.

The app's usual path is SHRINCS signing on the GPU, and it took the same time in both builds
(335 ms on a still screen).

The cause wasn't traced. All of the library's hot code moved together, so its position
against code outside the library, such as the C library's, is a likely place to look (a
hypothesis).

## Rules

- **Time an optimization on the operation it changes.** If a time moves in code that the
  change didn't touch, the move is layout. Layout can move a time on this board by 2% or
  more.
- **Test for layout with padding.** Pad the new build back to the old build's addresses
  (`nm` shows them) and time both again. If the gap closes, it was layout.
- **Don't keep the padding.** Any later change before the hot code moves it again. The
  library has none.

On other builds and boards, shifts of up to 0.5% turned up in
[pq-sig-bench](https://github.com/kdmukAI-bot/pq-sig-bench): see its
`docs/knowledge/timing-shifts-between-builds.md`.
