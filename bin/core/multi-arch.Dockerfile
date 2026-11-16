## Assumes the latest binaries for x86_64 and aarch64 are already built (by binaries.Dockerfile).
## Sets up the necessary runtime container dependencies for Cicada Core.
## Since theres no heavy build here, QEMU multi-arch builds are fine for this image.

ARG BINARIES_IMAGE=ghcr.io/moghtech/cicada-binaries:0
ARG UI_IMAGE=ghcr.io/moghtech/cicada-ui:0
ARG X86_64_BINARIES=${BINARIES_IMAGE}-x86_64
ARG AARCH64_BINARIES=${BINARIES_IMAGE}-aarch64

# This is required to work with COPY --from
FROM ${X86_64_BINARIES} AS x86_64
FROM ${AARCH64_BINARIES} AS aarch64
FROM ${UI_IMAGE} AS ui

# Final Image
FROM debian:trixie-slim

# CA certificates, which Core's TLS requests verify against (OIDC,
# KMS and git providers, the healthcheck's client), as the distroless
# images carry them.
RUN apt-get update && apt-get install -y ca-certificates && \
  rm -rf /var/lib/apt/lists/*

# Custom root CAs mounted to /usr/local/share/ca-certificates
ENV SSL_CERT_FILE="/etc/ssl/certs/ca-certificates.crt"
ENV SSL_CERT_DIR="/usr/local/share/ca-certificates"

WORKDIR /app

## Copy both binaries initially, but only keep appropriate one for the TARGETPLATFORM.
COPY --from=x86_64 /ccore /app/arch/linux/amd64
COPY --from=aarch64 /ccore /app/arch/linux/arm64

ARG TARGETPLATFORM
RUN mv /app/arch/${TARGETPLATFORM} /usr/local/bin/ccore && rm -r /app/arch


# Copy default config / static ui
COPY ./config/core.config.toml /config/.default.config.toml
COPY --from=ui /ui /app/ui

# The directories Core writes to must be owned by the non-root user.
# User 65532 is the built-in nonroot user in gcr.io/distroless/cc-debian13.
RUN install -d -o 65532 -g 65532 -m 0700 /config/keys /repo-cache

# Run as gcr.io/distroless/cc-debian13 nonroot user.
# A volume or bind mount there must be writable by this user.
# A fresh named volume takes the directory's owner, an existing
# one may need a `chown -R 65532:65532`.
USER 65532:65532

# Hint at the port
EXPOSE 9220

# The container healthcheck: `ccore --health` probes `/version` on the
# configured port (there is no shell or curl in the image).
HEALTHCHECK --timeout=5s --start-period=30s --start-interval=1s \
  CMD [ "ccore", "--health" ]

CMD [ "ccore" ]

# Label for Ghcr
LABEL org.opencontainers.image.source="https://github.com/moghtech/cicada"
LABEL org.opencontainers.image.description="Cicada Core"
LABEL org.opencontainers.image.licenses="GPL-3.0-or-later"
