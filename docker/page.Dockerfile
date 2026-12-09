# Builds the coordinator for the web page, as plain WebAssembly. Run from the project's root:
#
#   docker build -f docker/page.Dockerfile --output web/lib .
FROM rust:1.100-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates clang llvm
RUN rustup target add wasm32-unknown-unknown
COPY coordinator /src
ENV CC_wasm32_unknown_unknown=clang AR_wasm32_unknown_unknown=llvm-ar
RUN cd /src && CARGO_NET_GIT_FETCH_WITH_CLI=true \
    cargo build --release --locked --lib --target wasm32-unknown-unknown

FROM scratch
COPY --from=build /src/target/wasm32-unknown-unknown/release/p2mr_coordinator.wasm /coordinator.wasm
