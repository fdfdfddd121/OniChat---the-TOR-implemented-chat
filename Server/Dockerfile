FROM rustlang/rust:nightly-bookworm-slim
WORKDIR /app

COPY Cargo.toml ./
COPY ./helpers ./helpers
COPY ./Server ./Server
COPY ./Client ./Client
COPY ./Node ./Node
COPY ./src ./src

RUN mkdir dummy && echo "fn main() {}" > dummy/main.rs
RUN cargo build --release
RUN rm -rf dummy

EXPOSE 38550

CMD ["./target/release/server"]
