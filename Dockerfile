FROM rust:1.82-bookworm AS builder
WORKDIR /src
COPY . .
RUN cargo build --release --bin quickrelay

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/quickrelay /usr/local/bin/quickrelay
COPY config.example.toml /etc/quickrelay/config.toml
EXPOSE 3478/udp 3478/tcp 5349/tcp 9090/tcp
ENTRYPOINT ["/usr/local/bin/quickrelay"]
