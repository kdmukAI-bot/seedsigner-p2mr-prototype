#!/bin/bash
# Every test that needs no network or Docker, on CPython and on MicroPython.
set -euo pipefail
cd "$(dirname "$0")/.."
echo "== CPython: native signer against published vectors"
python3 -m unittest -q tests.test_native_vectors
echo "== CPython: psbt review and signing"
PYTHONPATH=build/deps/embit/src:. python3 tests/test_transaction.py
echo "== MicroPython: the same psbt tests"
export MICROPYPATH=build/deps/builder/deps/third-party:build/deps/embit/src:.
build/micropython/micropython -X heapsize=8m tests/test_transaction.py
