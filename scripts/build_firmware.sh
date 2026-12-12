#!/bin/bash
# Builds SeedSigner's firmware for the Waveshare ESP32-P4 Touch LCD 4.3 with P2MR signing.
#
# Works on a copy of the builder in build/firmware, so the real checkout stays untouched.
# The copy gets firmware/builder.patch, the signer from native/, the p2mr package, and the
# app from app/. Delete build/firmware to start again from the builder's current state.
#
# Needs Docker, gcc, make, Python 3, rsync, and the builder (scripts/fetch_builder.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
BUILDER=$(realpath "${BUILDER:-../seedsigner-micropython-builder}")
FW=$ROOT/build/firmware
export BOARD=${BOARD:-WAVESHARE_ESP32_P4_WIFI6_TOUCH_LCD_43}
export SS_APP_DIR=$ROOT/app SS_EMBIT_DIR=$FW/deps/embit
scripts/make_app.sh

if [ ! -d "$FW" ]; then
    mkdir -p "$FW"
    rsync -a --exclude /build --exclude /logs --exclude /dist --exclude /frozen_app \
        --exclude /.tmp --exclude /_coordination --exclude /.env "$BUILDER/" "$FW/"
    (cd "$FW" && git checkout --quiet -- . && git apply "$ROOT/firmware/builder.patch")
fi

rsync -a --delete --exclude desktop --exclude mpy/unix --exclude /p2mr_cores.cmake \
    native/ "$FW/deps/esp-p2mr-signer/"
# P2MR_CORES=1 builds the signer for one core (native/CMakeLists.txt). The file changes
# only when the setting does, so that CMake configures again only then.
CORES="set(P2MR_CORES ${P2MR_CORES:-2})"
if [ "$(cat "$FW/deps/esp-p2mr-signer/p2mr_cores.cmake" 2>/dev/null)" != "$CORES" ]; then
    echo "$CORES" > "$FW/deps/esp-p2mr-signer/p2mr_cores.cmake"
fi
mkdir -p "$FW/frozen_app"
rsync -a --delete --exclude __pycache__ --exclude _native_ctypes.py p2mr "$FW/frozen_app/"

cd "$FW"
make docker-build-all
make dist
