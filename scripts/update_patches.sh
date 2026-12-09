#!/bin/bash
# Saves the changes in app/ and build/firmware as firmware/app.patch and
# firmware/builder.patch. Run it after editing either one.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD

# With an index of its own, to include new files without staging them
(
    cd app
    GIT_INDEX_FILE=$(mktemp -u)
    export GIT_INDEX_FILE
    trap 'rm -f "$GIT_INDEX_FILE"' EXIT
    git read-tree HEAD
    git add --all
    git diff --cached HEAD > "$ROOT/firmware/app.patch"
)

# The screens are a submodule, which the builder's own diff leaves out
SCREENS=deps/seedsigner-lvgl-screens
(
    cd build/firmware
    git diff -- . ":!$SCREENS"
    cd "$SCREENS"
    git diff --src-prefix="a/$SCREENS/" --dst-prefix="b/$SCREENS/"
) > firmware/builder.patch
