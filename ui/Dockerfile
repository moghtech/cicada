FROM node:26-alpine AS builder

WORKDIR /builder

COPY ./ui ./ui
COPY ./client/ts ./client/ts

# Optionally specify a specific Cicada host.
ARG VITE_CICADA_HOST=""
ENV VITE_CICADA_HOST=$VITE_CICADA_HOST

# Build the client, then the ui (which depends on it via file:../client/ts)
RUN cd client/ts && npm ci && npm run build
RUN cd ui && npm ci && npm run build

# Copy just the static ui to scratch image
FROM scratch

COPY --from=builder /builder/ui/dist /ui

LABEL org.opencontainers.image.source="https://github.com/moghtech/cicada"
LABEL org.opencontainers.image.description="Cicada UI"
LABEL org.opencontainers.image.licenses="GPL-3.0-or-later"