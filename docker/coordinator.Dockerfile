# Builds the coordinator, which depends on SHRINCSnet's unreviewed forks of BDK and
# rust-miniscript. Build it from the project's root.
FROM rust:1.100-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates
COPY coordinator /src
RUN cd /src && CARGO_NET_GIT_FETCH_WITH_CLI=true cargo build --release --locked

FROM debian:trixie-slim
RUN useradd -m coordinator
COPY --from=build /src/target/release/p2mr-coordinator /usr/local/bin/
USER coordinator
ENTRYPOINT ["p2mr-coordinator"]
