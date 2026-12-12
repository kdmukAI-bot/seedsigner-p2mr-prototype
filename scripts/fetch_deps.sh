#!/bin/bash
# Gets what the desktop builds and the tests need into build/deps, and makes app/. The
# builder's checkout supplies the exact sources that the firmware uses. Only the app
# (scripts/make_app.sh) and mbedTLS come from the network; on the ESP32, ESP-IDF supplies
# mbedTLS.
set -euo pipefail
cd "$(dirname "$0")/.."
BUILDER=$(realpath "${BUILDER:-../seedsigner-micropython-builder}")
MBEDTLS_TAG=v3.6.6
mkdir -p build/deps

# clone NAME SOURCE: the commit that the source has checked out
clone() {
    [ -d "build/deps/$1" ] && return
    git clone --quiet --no-checkout "$2" "build/deps/$1"
    (cd "build/deps/$1" && git checkout --quiet --detach "$(cd "$2" && git rev-parse HEAD)")
}

[ -d build/deps/mbedtls ] || git clone --quiet --depth 1 --branch "$MBEDTLS_TAG" \
    https://github.com/Mbed-TLS/mbedtls.git build/deps/mbedtls
clone embit "$BUILDER/deps/embit"
clone micropython "$BUILDER/deps/micropython/upstream"
scripts/make_app.sh

# The firmware's own bindings, and the frozen modules that go with them
mkdir -p build/deps/builder/{bindings,deps/third-party}
cp "$BUILDER/bindings/modhashlibext.c" build/deps/builder/bindings/
cp -r "$BUILDER"/deps/{esp-hashlib-ext,esp-secp256k1} build/deps/builder/deps/
cp "$BUILDER"/deps/third-party/{hashlib,hmac}.py build/deps/builder/deps/third-party/
