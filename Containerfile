# syntax=docker/dockerfile:1.7

FROM docker.io/library/rust:1-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --bin ferrum-itsm --locked && mkdir -p /var/lib/ferrum-itsm/blobs

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /src/target/release/ferrum-itsm /usr/local/bin/ferrum-itsm
COPY --from=builder --chown=65532:65532 /var/lib/ferrum-itsm /var/lib/ferrum-itsm

USER 65532:65532
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/ferrum-itsm"]
