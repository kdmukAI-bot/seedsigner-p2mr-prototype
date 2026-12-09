#!/bin/bash
# Makes app/, unless it is there: the builder's version of the SeedSigner app with
# firmware/app.patch.
set -euo pipefail
cd "$(dirname "$0")/.."
BUILDER=$(realpath "${BUILDER:-../seedsigner-micropython-builder}")
[ -d app ] && exit
git clone --quiet --no-checkout "$BUILDER/deps/seedsigner" app
cd app
# The app shows the branch name as its version
git checkout --quiet -b p2mr-prototype fd9ba8fc766f715668bc37fbb5485499def9e52f
git apply ../firmware/app.patch
