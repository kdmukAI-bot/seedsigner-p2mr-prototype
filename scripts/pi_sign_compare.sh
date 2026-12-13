#!/bin/bash
# Runs tests/sign_compare.py on the desktop and on the Raspberry Pi Zero W with the Pi
# build of the signer (scripts/build_pi.sh signer), and compares the keys and signatures.
# It copies what it needs to /mnt/data/seedsigner/check on the Pi and leaves the app
# alone.
#
#   scripts/pi_sign_compare.sh [ssh host] [cases]
#
# P2MR_GPU=0 (the ARM alone) and P2MR_GPU_TEST_FAIL=<n> (one GPU launch fails; see
# native/pi/xs_gpu.c) are passed on to the Pi. It counts how each SHRINCS key and
# signature was made from the line that the signer prints for each one with
# P2MR_GPU_STATS=1.
set -euo pipefail
cd "$(dirname "$0")/.."
HOST=${1:-seedsigner}
CASES=${2:-24}
DIR=/mnt/data/seedsigner/check
OUT=build/pi-check
mkdir -p "$OUT"
sed "s/^CASES = .*/CASES = $CASES/" tests/sign_compare.py > "$OUT/sign_compare.py"
PYTHONPATH=build/deps/embit/src:. python3 "$OUT/sign_compare.py" > "$OUT/compare-desktop.txt"

ssh "$HOST" "mkdir -p $DIR"
rsync -a --delete --exclude __pycache__ p2mr build/pi0w/libp2mr_signer.so "$OUT/sign_compare.py" \
    build/deps/embit/src/embit "$HOST:$DIR/"
ENV="P2MR_GPU_STATS=1 P2MR_SIGNER_LIB=$DIR/libp2mr_signer.so PYTHONPATH=$DIR"
[ -n "${P2MR_GPU:-}" ] && ENV="$ENV P2MR_GPU=$P2MR_GPU"
[ -n "${P2MR_GPU_TEST_FAIL:-}" ] && ENV="$ENV P2MR_GPU_TEST_FAIL=$P2MR_GPU_TEST_FAIL"
ssh "$HOST" "cd $DIR && $ENV python3 -B sign_compare.py" > "$OUT/compare-pi.txt" 2> "$OUT/compare-pi.err"

# How many of what (key or sig) the Pi made, and how many of those used the GPU
count() {
    local all gpu fell
    all=$(grep -c " $1 " "$OUT/compare-pi.txt" || true)
    gpu=$(grep -c "GPU ($2): open .*, ok$" "$OUT/compare-pi.err" || true)
    fell=$(grep -c "GPU ($2): open .*FAILED (ARM fallback)$" "$OUT/compare-pi.err" || true)
    echo "SHRINCS ${2}s: $all; with the GPU: $gpu; GPU failed and the ARM finished: $fell;" \
        "ARM alone: $((all - gpu - fell))"
}
count key key
count sig signature
if diff <(grep -a '^=' "$OUT/compare-desktop.txt") <(grep -a '^=' "$OUT/compare-pi.txt"); then
    echo "The Pi's $CASES keys and signatures match the desktop's."
else
    echo "The Pi's keys or signatures DIFFER from the desktop's."
    exit 1
fi
