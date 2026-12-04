# syntax=docker/dockerfile:1.7

FROM docker.io/library/rust:1.88-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates

RUN cargo build --release --bin ferrum-itsm --locked || cargo build --release --bin ferrum-itsm

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /src/target/release/ferrum-itsm /usr/local/bin/ferrum-itsm

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/ferrum-itsm"]
