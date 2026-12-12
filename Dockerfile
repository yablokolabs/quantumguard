# syntax=docker/dockerfile:1
FROM rust:1.88-bookworm AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .cargo ./.cargo
COPY crates ./crates
COPY rules ./rules
RUN cargo build --release --locked -p qg-cli

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 quantumguard \
    && useradd --uid 10001 --gid quantumguard --no-create-home --shell /usr/sbin/nologin quantumguard \
    && mkdir -p /workspace \
    && chown quantumguard:quantumguard /workspace

COPY --from=builder /build/target/release/quantumguard /usr/local/bin/quantumguard

LABEL org.opencontainers.image.title="QuantumGuard" \
      org.opencontainers.image.description="Local-first post-quantum cryptography discovery and migration toolkit" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/yablokolabs/quantumguard"

USER quantumguard
WORKDIR /workspace

ENTRYPOINT ["quantumguard"]
CMD ["--help"]
