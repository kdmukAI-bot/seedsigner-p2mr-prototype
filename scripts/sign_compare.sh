#!/bin/bash
# Runs tests/sign_compare.py on the desktop and on a board with the prototype firmware,
# and compares the keys and signatures. It interrupts the app on the board; reset the
# board afterward.
#
#   scripts/sign_compare.sh /dev/serial/by-id/... [cases] [python with pyserial]
set -euo pipefail
cd "$(dirname "$0")/.."
PORT=$1
CASES=${2:-24}
PYTHON=${3:-python3}
mkdir -p build/device
sed "s/^CASES = .*/CASES = $CASES/" tests/sign_compare.py > build/device/sign_compare.py
PYTHONPATH=build/deps/embit/src:. python3 build/device/sign_compare.py > build/device/compare-desktop.txt
"$PYTHON" build/firmware/tools/mpy_repl.py run build/device/sign_compare.py --port "$PORT" \
    --timeout $((CASES * 20 + 60)) | tr -d '\r' > build/device/compare-board.txt
if diff <(grep -a '^=' build/device/compare-desktop.txt) <(grep -a '^=' build/device/compare-board.txt); then
    echo "The board's $CASES keys and signatures match the desktop's."
else
    echo "The board's keys or signatures DIFFER from the desktop's."
    exit 1
fi
