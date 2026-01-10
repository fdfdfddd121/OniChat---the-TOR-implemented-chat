FROM rust:1.88 AS builder
WORKDIR /app

# Copy manifests
COPY Client/Cargo.toml Client/
COPY helpers/Cargo.toml helpers/

# Copy sources
COPY Client/src Client/src
COPY helpers/src helpers/src

# Build inside Client folder
WORKDIR /app/Client
RUN cargo build --release

FROM debian:bookworm-slim
WORKDIR /app
COPY --from=builder /app/Client/target/release/Client /app/client

EXPOSE 38567
CMD ["./client"]
