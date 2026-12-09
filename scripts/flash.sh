#!/bin/bash
# Flashes the firmware from scripts/build_firmware.sh to a Waveshare ESP32-P4 Touch LCD 4.3.
# It replaces whatever is on the board.
#
#   scripts/flash.sh /dev/serial/by-id/...
set -euo pipefail
cd "$(dirname "$0")/../build/firmware/dist/${BOARD:-WAVESHARE_ESP32_P4_WIFI6_TOUCH_LCD_43}"
PORT=$(realpath "$1")
docker run --rm --device="$PORT" --user "$(id -u):$(stat -c %g "$PORT")" -e HOME=/tmp -v "$PWD:/w:ro" -w /w \
    ghcr.io/kdmukai-bot/seedsigner-micropython-builder-base:idf-v5.5.5 bash -lc \
    "source /opt/toolchains/esp-idf/export.sh >/dev/null 2>&1; set -o pipefail; \
     esptool.py --chip esp32p4 -p $PORT -b 921600 write_flash @flash_args | tr '\r' '\n' | grep -v '^Writing at'"
