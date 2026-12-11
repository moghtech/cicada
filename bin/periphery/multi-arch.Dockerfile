## Assumes the latest binaries for x86_64 and aarch64 are already built (by binaries.Dockerfile).
## Sets up the necessary runtime container dependencies for Cicada Periphery.
## Since theres no heavy build here, QEMU multi-arch builds are fine for this image.

ARG BINARIES_IMAGE=ghcr.io/moghtech/cicada-binaries:1
ARG X86_64_BINARIES=${BINARIES_IMAGE}-x86_64
ARG AARCH64_BINARIES=${BINARIES_IMAGE}-aarch64

# This is required to work with COPY --from
FROM ${X86_64_BINARIES} AS x86_64
FROM ${AARCH64_BINARIES} AS aarch64

FROM debian:trixie-slim

COPY ./bin/periphery/debian-deps.sh .
RUN bash ./debian-deps.sh && rm ./debian-deps.sh

WORKDIR /app

## Copy both binaries initially, but only keep appropriate one for the TARGETPLATFORM.
COPY --from=x86_64 /cperiphery /app/arch/linux/amd64
COPY --from=aarch64 /cperiphery /app/arch/linux/arm64

ARG TARGETPLATFORM
RUN mv /app/arch/${TARGETPLATFORM} /usr/local/bin/cperiphery && rm -r /app/arch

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
