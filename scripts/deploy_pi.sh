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

if [ "${2:-}" = --revert ]; then
    ssh "$HOST" "seedsigner stop; rm -rf $DEST; seedsigner start"
    exit
fi

scripts/stage_pi.sh "$STAGE"

ssh "$HOST" "seedsigner stop; mkdir -p $DEST"
# --delete leaves alone what it excludes: the language packs and Python's caches
rsync -rlt --delete --exclude /lang-packs --exclude __pycache__ "$STAGE/" "$HOST:$DEST/"
ssh "$HOST" "[ -d $DEST/lang-packs ] || cp -a /opt/src/lang-packs $DEST/; seedsigner start"
echo "The prototype runs from $HOST:$DEST"
