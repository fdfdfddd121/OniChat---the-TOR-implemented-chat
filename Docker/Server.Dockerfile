FROM rust:1.88 AS builder
WORKDIR /app

# Copy manifests
COPY Server/Cargo.toml Server/
COPY helpers/Cargo.toml helpers/

# Copy sources
COPY Server/src Server/src
COPY helpers/src helpers/src

# Build inside Server folder
WORKDIR /app/Server
RUN cargo build --release

FROM debian:bookworm-slim
WORKDIR /app
COPY --from=builder /app/Server/target/release/Server /app/server

EXPOSE 38550
CMD ["./server"]
