#!/bin/bash
# Makes DIR the app folder that a Raspberry Pi Zero W runs: the app (app/src), the p2mr
# package with the signer library, the builder's embit, the display module, uUR, and the
# app's version file. Everything already in DIR is removed first. The language packs are
# not included: scripts/deploy_pi.sh takes them from the card's image, and
# scripts/build_pi_image.sh builds them.
#
#   scripts/stage_pi.sh DIR
#
# Run scripts/build_pi.sh first.
set -euo pipefail
cd "$(dirname "$0")/.."
DIR=${1:?usage: $0 DIR}
LIB=build/pi0w/libp2mr_signer.so
SO_DIR=build/pi/seedsigner-raspi-lvgl/src

for f in "$LIB" "$SO_DIR"/seedsigner_lvgl_screens*.so "$SO_DIR"/uUR*.so; do
    [ -f "$f" ] || { echo "$f is missing: run scripts/build_pi.sh" >&2; exit 1; }
done

# embit keeps only the Pi Zero's libsecp256k1
rm -rf "$DIR"
mkdir -p "$DIR"
RSYNC=(rsync -a --exclude __pycache__ --exclude '*.pyc')
"${RSYNC[@]}" app/src/main.py app/src/seedsigner "$DIR/"
"${RSYNC[@]}" --exclude '*.so' p2mr "$DIR/"
cp "$LIB" "$DIR/p2mr/"
"${RSYNC[@]}" --filter '+ libsecp256k1_linux_armv6l.so' --filter '- prebuilt/*' \
    build/deps/embit/src/embit "$DIR/"
cp "$SO_DIR"/seedsigner_lvgl_screens*.so "$SO_DIR"/uUR*.so "$DIR/"
# SeedSigner OS reads the app's version only from this file. Like the ESP32-P4 firmware,
# the app shows its branch name.
cat > "$DIR/seedsigner/version.json" <<EOF
{
    "name": "$(git -C app rev-parse --abbrev-ref HEAD)",
    "fork": null,
    "short_commit_hash": "$(git -C app rev-parse --short=7 HEAD)",
    "timestamp": "$(TZ=UTC0 git -C app log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%S)"
}
EOF
