# syntax=docker/dockerfile:1

# Stage 1: Build static Astro 7 frontend
FROM node:22-slim AS frontend-builder
WORKDIR /app
COPY package.json package-lock.json astro.config.mjs tsconfig.json ./
RUN npm ci
COPY public ./public
COPY src ./src
RUN npm run typecheck && npm run build

# Stage 2: Build pure Rust Axum binary (forbid unsafe, bundled SQLite WAL, rustls)
FROM rust:1-bookworm AS rust-builder
WORKDIR /app/backend
COPY backend/Cargo.toml backend/Cargo.lock ./
RUN mkdir -p src && echo 'fn main() {}' > src/main.rs && cargo build --release --locked && rm -rf src
COPY backend/src ./src
RUN touch src/lib.rs src/main.rs && cargo build --release --locked

# Stage 3: Minimal non-root single-container runtime
FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --uid 10001 stackscan \
    && mkdir -p /app /data \
    && chown -R stackscan:stackscan /app /data

WORKDIR /app
COPY --from=rust-builder /app/backend/target/release/stackscan-server /app/stackscan-server
COPY --from=frontend-builder /app/dist /app/dist
RUN chown -R stackscan:stackscan /app

USER stackscan

ENV HOST=0.0.0.0 \
    PORT=8080 \
    STATIC_DIR=/app/dist \
    DATABASE_PATH=/data/stackscan.db \
    TRUST_PROXY=false

EXPOSE 8080
VOLUME ["/data"]

ENTRYPOINT ["/app/stackscan-server"]
