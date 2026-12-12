# syntax=docker/dockerfile:1
# ---- build stage ----
FROM rust:1.93-bookworm AS builder
WORKDIR /src

# Dependency layer caching: copy manifests first, then full sources.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --bin quickrelay

# ---- runtime stage ----
FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin quickrelay

COPY --from=builder /src/target/release/quickrelay /usr/local/bin/quickrelay
COPY config.example.toml /etc/quickrelay/config.toml

# 3478 UDP/TCP: STUN/TURN control + UDP/TCP relay
# 5349 TCP: TURN over TLS
# 9090 TCP: metrics/healthz/readyz; 8081 TCP: REST/admin (if enabled)
EXPOSE 3478/udp 3478/tcp 5349/tcp 9090/tcp 8081/tcp

USER quickrelay
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:18081/readyz || exit 1
ENTRYPOINT ["/usr/local/bin/quickrelay"]
# Production: mount a customized config and pass --config.
# Without args the image runs CLI STUN-only mode on 0.0.0.0:3478.
CMD ["--config", "/etc/quickrelay/config.toml"]
