#!/bin/bash
# Builds the native signer twice: as a shared library for CPython, and into MicroPython.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
JOBS=$(nproc)

make -C native -j"$JOBS"

# No TLS, sockets, or database: the firmware has none of them, and they need submodules
OPTIONS=(MICROPY_PY_SSL=0 MICROPY_SSL_MBEDTLS=0 MICROPY_PY_BTREE=0 MICROPY_PY_FFI=0 MICROPY_PY_SOCKET=0
    FROZEN_MANIFEST= USER_C_MODULES="$ROOT/native/mpy" BUILD="$ROOT/build/micropython")
make -C build/deps/micropython/ports/unix -j"$JOBS" "${OPTIONS[@]}"
