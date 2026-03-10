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
RUN cargo build

FROM debian:bookworm-slim
WORKDIR /app
COPY --from=builder /app/Client/target/debug/Client /app/client
RUN apt-get update && apt-get install -y lldb


EXPOSE 38567
EXPOSE 40000
CMD ["./client"]
