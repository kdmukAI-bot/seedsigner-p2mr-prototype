#!/bin/bash
# Builds the app's native parts for the Raspberry Pi Zero W, in seedsigner-raspi-lvgl's
# SDK image (SeedSigner OS's cross compiler and sysroot):
#
#   scripts/build_pi.sh signer    build/pi0w/libp2mr_signer.so, from native/ and
#                                 native/pi: SHRINCS signs on the GPU, with the ARM as
#                                 the fallback
#   scripts/build_pi.sh display   build/pi/seedsigner-raspi-lvgl/src/: the display
#                                 module (seedsigner_lvgl_screens) and uUR
#   scripts/build_pi.sh           both
#
# The display module is seedsigner-raspi-lvgl with firmware/raspi-lvgl.patch, built from
# the ESP32-P4 firmware's screens: the builder's seedsigner-lvgl-screens with the screens
# part of firmware/builder.patch. Both are copies in build/pi, so the real checkouts stay
# untouched. Delete build/pi to start again from their current state.
#
# Needs Docker, git, mbedTLS (scripts/fetch_deps.sh), and the builder
# (scripts/fetch_builder.sh). Docker pulls the SDK image from GitHub's registry. Uses
# seedsigner-raspi-lvgl beside this folder (or at $RASPI), and fetches it there if it's
# missing.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
BUILDER=$(realpath "${BUILDER:-../seedsigner-micropython-builder}")
RASPI=$(realpath "${RASPI:-../seedsigner-raspi-lvgl}")
# firmware/raspi-lvgl.patch is for this commit of seedsigner-raspi-lvgl
RASPI_COMMIT=1cb456500e6adcb09801a88d386fa0dc1134c1ec
IMAGE=${IMAGE:-ghcr.io/kdmukai-bot/seedsigner-raspi-lvgl/sdk-armv6:ss-os-0.8.0-81-gbfbd791}
PI=$ROOT/build/pi
WHAT=${1:-all}

# A copy of the repository at $1 (or of a submodule's checkout), at commit $3, in $2
clone() {
    git -c init.defaultBranch=main clone --quiet --no-checkout "$1" "$2"
    git -C "$2" checkout --quiet --detach "$3"
}

build_signer() {
    docker run --rm --user "$(id -u):$(id -g)" -v "$ROOT:/work" -w /work/native/pi "$IMAGE" \
        make -j"$(nproc)"
    echo "Built build/pi0w/libp2mr_signer.so"
}

build_display() {
    local raspi=$PI/seedsigner-raspi-lvgl screens=$PI/seedsigner-lvgl-screens
    if [ ! -d "$RASPI" ]; then
        # Only the commit that the patch is for, without history, and the one submodule
        # that the build uses. Its URL is for SSH, which a machine without a key can't
        # use.
        git init --quiet "$RASPI"
        git -C "$RASPI" remote add origin https://github.com/kdmukAI-bot/seedsigner-raspi-lvgl.git
        git -C "$RASPI" fetch --quiet --depth 1 origin "$RASPI_COMMIT"
        git -C "$RASPI" checkout --quiet --detach FETCH_HEAD
        git -C "$RASPI" -c url.https://github.com/.insteadOf=git@github.com: \
            submodule update --quiet --init --depth 1 sources/cUR
    fi
    if [ ! -d "$raspi" ]; then
        clone "$RASPI" "$raspi" "$RASPI_COMMIT"
        clone "$RASPI/sources/cUR" "$raspi/sources/cUR" \
            "$(git -C "$raspi" rev-parse HEAD:sources/cUR)"
        git -C "$raspi" apply "$ROOT/firmware/raspi-lvgl.patch"
    fi
    if [ ! -d "$screens" ]; then
        local src=$BUILDER/deps/seedsigner-lvgl-screens
        clone "$src" "$screens" "$(git -C "$BUILDER" rev-parse HEAD:deps/seedsigner-lvgl-screens)"
        clone "$src/third_party/lvgl" "$screens/third_party/lvgl" \
            "$(git -C "$screens" rev-parse HEAD:third_party/lvgl)"
        awk '/^diff --git /{keep = index($3, "a/deps/seedsigner-lvgl-screens/") == 1} keep' \
            firmware/builder.patch | git -C "$screens" apply -p3
    fi

    # run_build.sh mounts build/pi (its parent) in the container and builds as root
    mkdir -p "$PI/.ccache"
    WS_ROOT=$PI SS_SCREENS_SRC=$screens CCACHE_HOST_DIR=$PI/.ccache IMAGE_TAG=$IMAGE \
        TARGET_PROFILE=armv6 "$raspi/run_build.sh"
    docker run --rm -v "$PI:/pi" "$IMAGE" chown -R "$(id -u):$(id -g)" /pi
    echo "Built $(cd "$raspi/src" && echo seedsigner_lvgl_screens*.so uUR*.so) in" \
        "build/pi/seedsigner-raspi-lvgl/src"
}

case $WHAT in
    signer) build_signer ;;
    display) build_display ;;
    all) build_signer; build_display ;;
    *) echo "usage: $0 [signer|display]" >&2; exit 2 ;;
esac
