# ─── Build stage ──────────────────────────────────────────────────────────────
FROM node:22-alpine AS builder

RUN corepack enable && corepack prepare pnpm@10.33.0 --activate

WORKDIR /app

COPY package.json pnpm-lock.yaml ./
# --ignore-scripts: the preinstall hook fetches unpinned code from the registry at build time
RUN pnpm install --frozen-lockfile --prod --ignore-scripts

# ─── Runtime stage ────────────────────────────────────────────────────────────
FROM node:22-alpine

LABEL maintainer="WhatDa <https://github.com/martidu4>"
LABEL description="HoneyAI — AI-powered multi-protocol honeypot"
LABEL org.opencontainers.image.source="https://github.com/martidu4/honey-ai"
LABEL org.opencontainers.image.license="AGPL-3.0-or-later"

# Security: run as non-root (delete pre-existing node user/group with GID/UID 1000)
# HONEYAI_UID defaults to 1000 (as before); override at build time to use a UID that no host user owns.
ARG HONEYAI_UID=1000
RUN (deluser --remove-home node || true) && (delgroup node || true) && \
    addgroup -g ${HONEYAI_UID} -S honeyai && adduser -u ${HONEYAI_UID} -S honeyai -G honeyai

WORKDIR /app

# Copy dependencies from builder
COPY --from=builder /app/node_modules ./node_modules

# Copy application code
COPY package.json ./
COPY server.js setup.js ./
COPY ai/ ./ai/
COPY core/ ./core/
COPY protocols/ ./protocols/
COPY honeyfs/ ./honeyfs/
COPY data/ssh-responses.json data/fake-filesystem.json data/http-cache.json ./data/
COPY dashboard/ ./dashboard/
COPY config.example.yaml ./

# Create directories for runtime data
RUN mkdir -p logs && chown -R honeyai:honeyai /app

ENV NODE_ENV=production

USER honeyai

# Expose all honeypot ports
EXPOSE 8081 8000 2222 2121 2323 2525 3306 6379 9418 59000 3389 14330 16100/udp 8180 9999

# Health check via management API
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:9999/health || exit 1

CMD ["node", "server.js"]
