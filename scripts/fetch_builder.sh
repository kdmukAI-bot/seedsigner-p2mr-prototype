#!/bin/bash
# Gets seedsigner-micropython-builder with its submodules, at the commit that
# firmware/builder.patch is for, without their history. It goes beside this folder (or to
# $BUILDER), and a copy that is already there is left alone.
set -euo pipefail
cd "$(dirname "$0")/.."
BUILDER=${BUILDER:-../seedsigner-micropython-builder}
COMMIT=a9f865c68b20457692ab4547e3394785114b507f

if [ -e "$BUILDER" ]; then
    echo "$BUILDER is already there"
    exit
fi
git init --quiet "$BUILDER"
cd "$BUILDER"
git remote add origin https://github.com/kdmukAI-bot/seedsigner-micropython-builder.git
git fetch --quiet --depth 1 origin "$COMMIT"
git checkout --quiet --detach FETCH_HEAD

# MicroPython's build gets the submodules that it needs by itself. The app's and embit's are
# not part of the firmware.
git submodule update --init --depth 1 deps/micropython/upstream deps/seedsigner deps/embit
git submodule update --init --depth 1 --recursive \
    deps/seedsigner-lvgl-screens deps/cUR deps/esp-secp256k1 ports/esp32/board_common
