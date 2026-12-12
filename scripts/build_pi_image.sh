#!/bin/bash
# Builds a SeedSigner OS dev image for the Raspberry Pi Zero W with the prototype as its
# app: build/pi-image/seedsigner_os.p2mr-prototype.pi0-dev.img, to flash to a microSD card
# like any SeedSigner OS image.
#
# It is a dev image, like the one on the dev Pi's card: it has Wi-Fi, and an SSH server
# that takes root logins by password. It is for testing the prototype only.
#
# Compiling SeedSigner OS from nothing takes hours. This starts instead from the Buildroot
# tree that seedsigner-raspi-lvgl publishes already built (its pi0 "prebake" image, from
# seedsigner-os ae9288f), puts the prototype in it, and rebuilds only what that changes:
# the kernel's config, the root file system, and the kernel, which holds the root file
# system. The kernel also gets /dev/vcio, the VideoCore mailbox, which the signer uses to
# run SHRINCS on the GPU.
#
# Needs Docker, git, rsync, about 13 GB of free disk, and what scripts/build_pi.sh builds
# (run it first). On its first run it fetches seedsigner-os, the prebaked tree, and the
# language packs into build/pi-image, and later runs reuse them. Delete build/pi-image to
# start again; Docker owns some of its files, so that needs sudo.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
WORK=$ROOT/build/pi-image
OS=$WORK/seedsigner-os
PACKS=$WORK/seedsigner-language-packs
NAME=p2mr-prototype
IMG=seedsigner_os.$NAME.pi0-dev.img
# The prebaked tree's commit of seedsigner-os (branch integration/lvgl-dev)
OS_COMMIT=ae9288fb94b290b8478f0c0999c86b2a7036b6d8
PREBAKE=ghcr.io/kdmukai-bot/seedsigner-raspi-lvgl/prebake-pi0:ss-os-v0.8.7-19-gae9288f
# The language packs that the builder's firmware workflow uses, at the builder's commit in
# scripts/fetch_builder.sh
PACKS_COMMIT=53ffccf85b3cc0b30eb1793ede773e25d22f18e1
# A name of its own, so the build container doesn't replace another seedsigner-os
# checkout's
export COMPOSE_PROJECT_NAME=p2mr-pi-image

# fetch URL COMMIT DIR: the commit and its submodules, without history
fetch() {
    git init --quiet "$3"
    git -C "$3" remote add origin "$1"
    git -C "$3" fetch --quiet --depth 1 origin "$2"
    git -C "$3" checkout --quiet --detach FETCH_HEAD
    git -C "$3" -c url.https://github.com/.insteadOf=git@github.com: \
        submodule update --quiet --init --depth 1 --recursive
}

# os_build ARGS: seedsigner-os's build.sh with ARGS, in its build container, with the
# Buildroot tree at /output
os_build() { (cd "$OS" && docker compose run --rm -T build-images "$@"); }
# as_root COMMAND: a shell command, as root in the same container
as_root() { (cd "$OS" && docker compose run --rm -T --entrypoint bash build-images -c "$1"); }

for f in build/pi0w/libp2mr_signer.so build/pi/seedsigner-raspi-lvgl/src; do
    [ -e "$f" ] || { echo "$f is missing: run scripts/build_pi.sh" >&2; exit 1; }
done
mkdir -p "$WORK"

if [ ! -d "$OS" ]; then
    echo "Fetching seedsigner-os"
    fetch https://github.com/kdmukAI-bot/seedsigner-os.git "$OS_COMMIT" "$OS.part"
    mv "$OS.part" "$OS"
fi

if [ ! -d "$OS/output" ]; then
    echo "Fetching the prebaked Buildroot tree"
    docker pull --quiet "$PREBAKE"
    built_from=$(docker inspect "$PREBAKE" \
        --format '{{index .Config.Labels "org.seedsigner.ss-os-commit"}}')
    [[ $OS_COMMIT == "$built_from"* ]] || {
        echo "$PREBAKE is from seedsigner-os $built_from, not $OS_COMMIT" >&2; exit 1; }
    # Copied out because the build container mounts it. The image is removed after, so
    # the disk holds both only for a moment.
    rm -rf "$OS/output.part"
    container=$(docker create "$PREBAKE")
    docker cp "$container:/output" "$OS/output.part"
    docker rm --force "$container" > /dev/null
    docker image rm "$PREBAKE" > /dev/null
    mv "$OS/output.part" "$OS/output"
fi

if [ ! -d "$WORK/lang-packs" ]; then
    echo "Building the language packs"
    [ -d "$PACKS" ] || fetch https://github.com/kdmukAI-bot/seedsigner-language-packs.git \
        "$PACKS_COMMIT" "$PACKS"
    rm -rf "$WORK/lang-packs.part"
    "$PACKS/scripts/build_packs.sh" --out-dir "$WORK/lang-packs.part"
    mv "$WORK/lang-packs.part" "$WORK/lang-packs"
fi

# The app goes in /opt/src, where the image's /start.sh runs it
overlay=$OS/opt/rootfs-overlay/opt
rm -rf "$overlay"
scripts/stage_pi.sh "$overlay/src"
cp -a "$WORK/lang-packs" "$overlay/src/"

# The GPU signer reaches the GPU through /dev/vcio. Turning on Broadcom's char drivers
# also builds the other drivers in that menu that the config already selects: /dev/vc-mem
# and /dev/gpiomem, and SMI, which has no device on a Pi Zero W.
fragment=$OS/opt/pi0-dev/board/kernel.config.fragment
grep -q '^CONFIG_BCM_VCIO=y' "$fragment" || cat >> "$fragment" <<'EOF'

# Added by seedsigner-p2mr-prototype: /dev/vcio, so its signer can run code on the GPU
CONFIG_BRCM_CHAR_DRIVERS=y
CONFIG_BCM_VCIO=y
EOF

cat > "$OS/docker-compose.override.yml" <<'EOF'
services:
  build-images:
    volumes:
      - ./output:/output
EOF
mkdir -p "$OS/images"
(cd "$OS" && docker compose build --quiet)

# Buildroot only ever adds to its target folder, so the old app has to go first, or files
# that the prototype doesn't have would stay in the image. Removing the kernel's config
# stamp makes Buildroot merge the config fragments again, so the kernel gets /dev/vcio
# even when the fragment looks older than the prebaked tree. Docker owns these files.
as_root 'rm -rf /output/target/opt /output/build/linux-custom/.stamp_dotconfig'
os_build --pi0 --dev --skip-repo --no-clean "--app-branch=$NAME"

grep -q '^CONFIG_BCM_VCIO=y' "$OS/output/build/linux-custom/.config" || {
    echo "The kernel was built without /dev/vcio" >&2; exit 1; }
[ -f "$OS/output/target/opt/src/p2mr/libp2mr_signer.so" ] || {
    echo "The image has no signer library" >&2; exit 1; }
as_root "chown $(id -u):$(id -g) /images/$IMG"
mv "$OS/images/$IMG" "$WORK/$IMG"
(cd "$WORK" && sha256sum "$IMG" > "$IMG.sha256")
echo "Built build/pi-image/$IMG ($(du -h "$WORK/$IMG" | cut -f1))"
