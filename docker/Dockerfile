# Release images. Build with:  docker build -f docker/Dockerfile --target relay .
FROM rust:1.100-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86 AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p sealtor-relay -p sealtor-cli -p sealtor-tui \
 && mkdir -p /out && cp target/release/sealtor target/release/sealtor-tui target/release/sealtor-relay /out/

FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS runtime-base
RUN useradd --system --uid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin sealtor

# Memory-only relay. Run with a read-only rootfs + tmpfs (see docker-compose.yml).
FROM runtime-base AS relay
COPY --from=build /out/sealtor-relay /usr/local/bin/sealtor-relay
USER sealtor
EXPOSE 7100
ENTRYPOINT ["/usr/local/bin/sealtor-relay"]

# Client. Initializes the device on first start, then opens the CLI REPL
# (or, with the argument `daemon`, runs `sealtor daemon` for `sealtor-tui` to attach to).
FROM runtime-base AS cli
COPY --from=build /out/sealtor /out/sealtor-tui /usr/local/bin/
COPY docker/cli-entrypoint.sh /usr/local/bin/cli-entrypoint.sh
RUN mkdir /data && chown sealtor /data
USER sealtor
ENV SEALTOR_DATA_DIR=/data SEALTOR_LISTEN=0.0.0.0:7000
VOLUME /data
ENTRYPOINT ["/usr/local/bin/cli-entrypoint.sh"]
