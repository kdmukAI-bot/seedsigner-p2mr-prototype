#!/bin/bash
# Saves the changes in build/firmware as firmware/builder.patch, and those in
# build/pi/seedsigner-raspi-lvgl (scripts/build_pi.sh) as firmware/raspi-lvgl.patch, and
# records app/'s commit in scripts/make_app.sh. Run it after changing any of them.
#
# app/ is the p2mr-prototype branch of kdmukAI-bot/seedsigner: commit a change there and
# push the branch, so that a fresh clone (and the firmware build on GitHub) can get it.
set -euo pipefail
cd "$(dirname "$0")/.."
STATUS=0

if [ -n "$(cd app && git status --porcelain)" ]; then
    echo "app/ has changes that are not committed, so scripts/make_app.sh keeps its" \
        "commit. Commit them on the p2mr-prototype branch and run this again." >&2
    STATUS=1
else
    APP_COMMIT=$(cd app && git rev-parse HEAD)
    sed -i "s/^APP_COMMIT=.*/APP_COMMIT=$APP_COMMIT/" scripts/make_app.sh
    if [ -z "$(cd app && git branch -r --contains HEAD)" ]; then
        echo "app/'s commit $APP_COMMIT is on no remote branch that app/ knows of:" \
            "push the p2mr-prototype branch." >&2
    fi
fi

# The screens are a submodule, which the builder's own diff leaves out
SCREENS=deps/seedsigner-lvgl-screens
(
    cd build/firmware
    git diff -- . ":!$SCREENS"
    cd "$SCREENS"
    git diff --src-prefix="a/$SCREENS/" --dst-prefix="b/$SCREENS/"
) > firmware/builder.patch

# Changes to its tracked files only. The Pi's screens get theirs from builder.patch.
if [ -d build/pi/seedsigner-raspi-lvgl ]; then
    git -C build/pi/seedsigner-raspi-lvgl diff > firmware/raspi-lvgl.patch
fi

exit $STATUS
