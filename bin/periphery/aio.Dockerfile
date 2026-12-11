## All in one, multi stage compile + runtime Docker build for your architecture.

FROM rust:1.100.1-trixie AS builder
RUN cargo install --locked cargo-strip@0.2.3 cargo-edit@0.13.13

WORKDIR /builder
COPY Cargo.toml Cargo.lock ./
COPY ./lib ./lib
COPY ./e2e ./e2e
COPY ./client/rs ./client/rs
COPY ./bin/periphery ./bin/periphery

# Set Version
ARG VERSION="0.0.0"
ARG IMAGE_TAG=""
RUN cargo set-version -p cicada_periphery ${VERSION}${IMAGE_TAG:+-${IMAGE_TAG}}

# Compile app
RUN cargo build -p cicada_periphery --release && cargo strip

# Final Image
FROM debian:trixie-slim

COPY ./bin/periphery/debian-deps.sh .
RUN bash ./debian-deps.sh && rm ./debian-deps.sh

COPY --from=builder /builder/target/release/cperiphery /usr/local/bin/cperiphery

COPY ./bin/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

# Custom root CAs mounted to /usr/local/share/ca-certificates
ENV SSL_CERT_FILE="/etc/ssl/certs/ca-certificates.crt"
ENV SSL_CERT_DIR="/usr/local/share/ca-certificates"

# Can mount config file to /config/*config*.toml and it will be picked up.
ENV CICADA_CONFIG_PATHS="/config"
# Change the default in container to /config/keys to match Core
ENV CICADA_PRIVATE_KEY="file:/config/keys/cperiphery.key"

# The ready marker: written once every configured filesystem / environment
# file mount has completed its first sync. Kept on a container-local path
# rather than under the (usually bind mounted, shared) mount root, so the
# healthcheck reflects this container alone. Containers consuming the mounts
# can wait with `depends_on: cperiphery: condition: service_healthy`.
ENV CICADA_READY_MARKER="/run/cperiphery/ready"
# The refused marker: there while waiting does not get the mounts ready
# (Cicada refuses the device or a mount). The healthcheck waits for the
# ready marker and fails at once on this one.
ENV CICADA_REFUSED_MARKER="/run/cperiphery/refused"
HEALTHCHECK --interval=5s --timeout=60s --start-period=1s --start-interval=1s --retries=1 \
  CMD ready="${CICADA_READY_MARKER:-${CICADA_DEFAULT_MOUNT_ROOT:-/run/cicada}/.cicada-ready}"; \
    refused="${CICADA_REFUSED_MARKER:-${CICADA_DEFAULT_MOUNT_ROOT:-/run/cicada}/.cicada-refused}"; \
    until test -f "$ready"; do \
      if test -f "$refused"; then cat "$refused"; exit 1; fi; \
      sleep 0.2; \
    done

ENTRYPOINT [ "entrypoint.sh" ]
CMD [ "cperiphery" ]

# Label for ghcr
LABEL org.opencontainers.image.source="https://github.com/moghtech/cicada"
LABEL org.opencontainers.image.description="Cicada Periphery"
LABEL org.opencontainers.image.licenses="GPL-3.0-or-later"
