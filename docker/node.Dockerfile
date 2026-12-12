# Builds the SHRINCSnet node (a fork of Bitcoin Core) without a wallet, for the regtest
# check in tests/regtest.py. The code is an unreviewed prototype: keep it in a container.
FROM debian:trixie-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential cmake \
    pkgconf python3 libevent-dev libboost-dev git ca-certificates
ARG COMMIT=52785a92f5cbfa7af4be66354b151d7717b0b38f
RUN git init -q /src && cd /src && \
    git fetch -q --depth 1 https://github.com/shrincsnet/bitcoin-dev.git "$COMMIT" && \
    git checkout -q FETCH_HEAD
RUN cmake -S /src -B /build -DENABLE_WALLET=OFF -DENABLE_IPC=OFF -DBUILD_TESTS=OFF \
    -DBUILD_TX=OFF -DBUILD_UTIL=OFF -DBUILD_GUI=OFF -DCMAKE_BUILD_TYPE=Release && \
    cmake --build /build -j"$(nproc)" --target bitcoind bitcoin-cli

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    libevent-core-2.1-7t64 libevent-extra-2.1-7t64 libevent-pthreads-2.1-7t64 && \
    rm -rf /var/lib/apt/lists/* && useradd -m node
COPY --from=build /build/bin/bitcoind /build/bin/bitcoin-cli /usr/local/bin/
USER node
