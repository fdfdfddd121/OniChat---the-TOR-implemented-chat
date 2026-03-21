# ---------- build stage ----------
FROM rust:1.88 AS builder
WORKDIR /app

# Copy manifests
COPY Node/Cargo.toml Node/
COPY helpers/Cargo.toml helpers/

# Copy sources
COPY Node/src Node/src
COPY helpers/src helpers/src

# Switch to Node folder and build
WORKDIR /app/Node
RUN cargo build

# ---------- runtime stage ----------
FROM debian:bookworm-slim
WORKDIR /app
COPY --from=builder /app/Node/target/debug/Node /app/node
RUN apt-get update && apt-get install -y lldb


EXPOSE 38666
CMD ["./node"]
