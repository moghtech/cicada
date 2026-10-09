## All in one, multi stage compile + runtime Docker build for your architecture.

# Build Core
FROM rust:1.98.0-trixie AS core-builder
RUN cargo install cargo-strip cargo-edit

WORKDIR /builder
COPY Cargo.toml Cargo.lock ./
COPY ./lib ./lib
COPY ./client/rs ./client/rs
COPY ./bin/core ./bin/core

# Set Version
ARG VERSION="0.0.0"
ARG IMAGE_TAG=""
RUN cargo set-version -p cicada_core ${VERSION}${IMAGE_TAG:+-${IMAGE_TAG}}

# Compile app
RUN cargo build -p cicada_core --release && \
  cargo strip

# Build UI
FROM node:26-alpine AS ui-builder
WORKDIR /builder
COPY ./ui ./ui
COPY ./client/ts ./client/ts
# Core serves the UI: it calls the Core it was loaded from, whatever a
# `.env*` file says (Vite takes a VITE_* process variable over them).
ENV VITE_CICADA_HOST=""
RUN cd client/ts && npm ci && npm run build
RUN cd ui && npm ci && npm run build

# The directories Core writes to, owned by the non-root user it runs
# as: the first encryption key goes to /config/keys, the git
# repository caches to /repo-cache.
FROM debian:trixie-slim AS dirs
RUN install -d -o 65532 -g 65532 -m 0700 /dirs/config/keys /dirs/repo-cache

# Copy binaries to distroless base, pinned to the Debian release the
# binary is built on (rust:*-trixie, and the dirs stage): the untagged
# image follows distroless's default release, whose glibc may be older
# than the one the binary was linked against.
FROM gcr.io/distroless/cc-debian13

# Setup an application directory
WORKDIR /app

# Copy
COPY --from=dirs /dirs/ /
COPY ./config/core.config.toml /config/.default.config.toml
COPY --from=ui-builder /builder/ui/dist /app/ui
COPY --from=core-builder /builder/target/release/ccore /usr/local/bin/ccore

# Run as distroless's non-root user (nonroot), the owner of the
# directories above. A volume or bind mount there must be writable by
# it: a fresh named volume takes the directory's owner, an existing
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
LABEL org.opencontainers.image.licenses="GPL-3.0"
