## Builds the Cicada Core and Periphery binaries
## for a specific architecture. Requires OpenSSL 3 or later.

FROM rust:1.100.1-bookworm AS builder

RUN cargo install --locked cargo-strip@0.2.3 cargo-edit@0.13.13

WORKDIR /builder
COPY Cargo.toml Cargo.lock ./
COPY ./client/rs ./client/rs
COPY ./bin/core ./bin/core
COPY ./bin/periphery ./bin/periphery
COPY ./lib ./lib
COPY ./e2e ./e2e

# Set Version
ARG VERSION="0.0.0"
ARG IMAGE_TAG=""
RUN cargo set-version -p cicada_core ${VERSION}${IMAGE_TAG:+-${IMAGE_TAG}}

# Compile bin
RUN \
  cargo build -p cicada_core --release && \
  cargo build -p cicada_periphery --release && \
  cargo strip

# Copy just the binaries to scratch image
FROM scratch

COPY --from=builder /builder/target/release/ccore /ccore
COPY --from=builder /builder/target/release/cperiphery /cperiphery

LABEL org.opencontainers.image.source="https://github.com/moghtech/cicada"
LABEL org.opencontainers.image.description="Cicada Binaries"
LABEL org.opencontainers.image.licenses="GPL-3.0-or-later"