#!/bin/bash
# Runs signer.py on the desktop build of MicroPython.
ROOT=$(realpath "$(dirname "$0")/..")
export MICROPYPATH=$ROOT/build/deps/builder/deps/third-party:$ROOT/build/deps/embit/src:$ROOT
exec "$ROOT/build/micropython/micropython" -X heapsize=8m "$ROOT/signer.py" "$@"
