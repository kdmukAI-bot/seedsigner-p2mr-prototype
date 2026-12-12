#!/bin/bash
# Puts the prototype on a Raspberry Pi Zero W running a SeedSigner OS dev image, whose
# /start.sh runs /mnt/data/seedsigner/src/main.py in place of the image's app in /opt/src.
# Copies the app (app/src), the p2mr package with the signer library, the builder's
# embit, the display module, and uUR there, adds the image's language packs, and restarts
# the app. Each run makes the folder match this checkout again, so it is safe to repeat.
#
#   scripts/deploy_pi.sh [ssh host]            default host: seedsigner
#   scripts/deploy_pi.sh [ssh host] --revert   back to the image's own app
#
# Run scripts/build_pi.sh first. Writes only under /mnt/data/seedsigner on the board.
set -euo pipefail
cd "$(dirname "$0")/.."
HOST=${1:-seedsigner}
DEST=/mnt/data/seedsigner/src
STAGE=build/pi/deploy
LIB=build/pi0w/libp2mr_signer.so
SO_DIR=build/pi/seedsigner-raspi-lvgl/src

if [ "${2:-}" = --revert ]; then
    ssh "$HOST" "seedsigner stop; rm -rf $DEST; seedsigner start"
    exit
fi

for f in "$LIB" "$SO_DIR"/seedsigner_lvgl_screens*.so "$SO_DIR"/uUR*.so; do
    [ -f "$f" ] || { echo "$f is missing: run scripts/build_pi.sh" >&2; exit 1; }
done

# The folder as it will be on the board. embit keeps only the Pi Zero's libsecp256k1.
rm -rf "$STAGE"
mkdir -p "$STAGE"
RSYNC=(rsync -a --exclude __pycache__ --exclude '*.pyc')
"${RSYNC[@]}" app/src/main.py app/src/seedsigner "$STAGE/"
"${RSYNC[@]}" --exclude '*.so' p2mr "$STAGE/"
cp "$LIB" "$STAGE/p2mr/"
"${RSYNC[@]}" --filter '+ libsecp256k1_linux_armv6l.so' --filter '- prebuilt/*' \
    build/deps/embit/src/embit "$STAGE/"
cp "$SO_DIR"/seedsigner_lvgl_screens*.so "$SO_DIR"/uUR*.so "$STAGE/"
# SeedSigner OS reads the app's version only from this file. Like the ESP32-P4 firmware,
# the app shows its branch name.
cat > "$STAGE/seedsigner/version.json" <<EOF
{
    "name": "$(git -C app rev-parse --abbrev-ref HEAD)",
    "fork": null,
    "short_commit_hash": "$(git -C app rev-parse --short=7 HEAD)",
    "timestamp": "$(TZ=UTC0 git -C app log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%S)"
}
EOF

ssh "$HOST" "seedsigner stop; mkdir -p $DEST"
# --delete leaves alone what it excludes: the language packs and Python's caches
rsync -rlt --delete --exclude /lang-packs --exclude __pycache__ "$STAGE/" "$HOST:$DEST/"
ssh "$HOST" "[ -d $DEST/lang-packs ] || cp -a /opt/src/lang-packs $DEST/; seedsigner start"
echo "The prototype runs from $HOST:$DEST"
