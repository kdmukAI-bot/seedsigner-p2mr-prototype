#!/bin/bash
# Makes app/, unless it is there: SeedSigner's app at APP_COMMIT, from the p2mr-prototype
# branch of kdmukAI-bot/seedsigner. The branch is the builder's version of the app
# (integration/lvgl-mpy) with the prototype's commits on top. Change the app by committing
# on that branch in app/; scripts/update_patches.sh then records the new commit here.
#
# APP_REPO clones from elsewhere, such as a local copy with commits not yet pushed.
set -euo pipefail
cd "$(dirname "$0")/.."
APP_REPO=${APP_REPO:-https://github.com/kdmukAI-bot/seedsigner.git}
APP_COMMIT=d4cb5918dcf7eacffe7879b0db0c4361d433feab
[ -d app ] && exit
# All the commits, but the files of only those checked out
git clone --quiet --filter=blob:none --no-checkout "$APP_REPO" app
cd app
# The app shows the branch name as its version
git checkout --quiet -B p2mr-prototype "$APP_COMMIT"
