# Build a fully static musl binary, then ship it on a tiny Alpine base.
# cargo-chef compiles the dependencies in their own layer, so the CI layer cache
# only rebuilds the crate itself when just the source code changes.
FROM lukemathwalker/cargo-chef:0.1.79-rust-1.100.1-alpine AS chef
RUN apk add --no-cache musl-dev
WORKDIR /src

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --release --locked --recipe-path recipe.json --bin laliga-proxy
COPY . .
RUN cargo build --release --locked --bin laliga-proxy

FROM alpine:3.21
RUN apk add --no-cache ca-certificates \
    && adduser -D -u 10001 app
COPY --from=builder /src/target/release/laliga-proxy /usr/local/bin/laliga-proxy
USER app
EXPOSE 8888 9090
ENTRYPOINT ["/usr/local/bin/laliga-proxy"]
