## Assumes the latest binaries for the required arch are already built (by binaries.Dockerfile).
## Sets up the necessary runtime container dependencies for Cicada Core.

ARG BINARIES_IMAGE=ghcr.io/moghtech/cicada-binaries:0

# This is required to work with COPY --from
FROM ${BINARIES_IMAGE} AS binaries

# Build UI
FROM node:26-alpine AS ui-builder
WORKDIR /builder
COPY ./ui ./ui
COPY ./client/ts ./client/ts

# Ensure VITE_CICADA_HOST is empty in the UI build.
# It points to the page origin otherwise, as designed.
ENV VITE_CICADA_HOST=""
RUN cd client/ts && npm ci && npm run build
RUN cd ui && npm ci && npm run build

# The directories Core writes to must be owned by the non-root user.
# User 65532 is the built-in nonroot user in gcr.io/distroless/cc-debian13.
FROM debian:trixie-slim AS dirs
RUN install -d -o 65532 -g 65532 -m 0700 /dirs/config/keys /dirs/repo-cache
# The directory custom root CAs are mounted to.
# It is created here as the final image has no shell.
RUN install -d -m 0755 /dirs/usr/local/share/ca-certificates

# Copy binaries to distroless base, pinned to the Debian release the
# binary is built on (rust:*-trixie, and the dirs stage): the untagged
# image follows distroless's default release, whose glibc may be older
# than the one the binary was linked against.
FROM gcr.io/distroless/cc-debian13

# Copy
COPY --from=dirs /dirs/ /
COPY ./config/core.config.toml /config/.default.config.toml
COPY --from=ui-builder /builder/ui/dist /app/ui
COPY --from=binaries /ccore /usr/local/bin/ccore

# Custom root CAs mounted to /usr/local/share/ca-certificates
ENV SSL_CERT_FILE="/etc/ssl/certs/ca-certificates.crt"
ENV SSL_CERT_DIR="/usr/local/share/ca-certificates"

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
