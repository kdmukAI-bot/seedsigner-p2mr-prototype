#!/bin/bash
# Renders the mockups with a built screenshot_gen from the patched seedsigner-lvgl-screens in
# build/firmware.
set -euo pipefail
cd "$(dirname "$0")"
GEN=${GEN:-../../build/firmware/deps/seedsigner-lvgl-screens/tools/apps/screenshot_generator/build/screenshot_gen}
OUT=$PWD/../../build/mockups
mkdir -p "$OUT"
python3 make_scenarios.py "$OUT/scenarios.json"
"$GEN" --out-dir "$OUT/out" --scenarios-file "$OUT/scenarios.json" > /dev/null

# sheet NAME COLUMNS RESOLUTION LABEL SCREEN...
sheet() {
    local name=$1 columns=$2 res=$3 args=()
    shift 3
    while [ $# -gt 0 ]; do
        args+=(-label "$1" "$OUT/out/img/$res/$2_$res.png")
        shift 2
    done
    montage -pointsize 20 -fill white -background '#444' "${args[@]}" -tile "${columns}x" -geometry '560x+14+12' "$name.png"
}
S=large_icon_status_screen_
for res in 800x480 480x320; do
    suffix=-$res
    [ $res = 800x480 ] && suffix=
    sheet "signature-choice$suffix" 2 $res \
        "A. Choose on the final screen (recommended)" ${S}_approve_choice \
        "B. A separate screen before the final one" button_list_screen__separate_choice \
        "Final screen when only one type is offered" ${S}_approve_one_type \
        "After choosing SHRINCS on a fee meant for P-521" ${S}_low_fee
    sheet "other-screens$suffix" 2 $res \
        "Seed options: a new export" button_list_screen__seed_options \
        "Shown before the export" ${S}_export_intro \
        "Change goes to an unused address" psbt_change_details_screen \
        "Signing takes seconds, so show progress" loading_spinner_screen
done
