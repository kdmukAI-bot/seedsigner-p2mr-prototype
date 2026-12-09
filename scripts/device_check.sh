#!/bin/bash
# Runs tests/device_check.py on the desktop and on a board with the prototype firmware, and
# compares the results. It interrupts the app on the board; reset the board afterward.
#
#   scripts/device_check.sh /dev/serial/by-id/... [python with pyserial]
set -euo pipefail
cd "$(dirname "$0")/.."
PORT=$1
PYTHON=${2:-python3}
mkdir -p build/device
PYTHONPATH=build/deps/embit/src:. python3 tests/device_check.py > build/device/desktop.txt
"$PYTHON" build/firmware/tools/mpy_repl.py run tests/device_check.py --port "$PORT" --timeout 240 \
    | tr -d '\r' > build/device/board.txt
cat build/device/board.txt
echo
if diff <(grep -a '^=' build/device/desktop.txt) <(grep -a '^=' build/device/board.txt); then
    echo "The board's results match the desktop's."
else
    echo "The board's results DIFFER from the desktop's."
    exit 1
fi
