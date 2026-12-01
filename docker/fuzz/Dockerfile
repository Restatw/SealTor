# cargo-fuzz needs nightly (sanitizer flags). Used locally and in CI.
FROM rust:1.100-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86
RUN rustup toolchain install nightly --profile minimal \
 && cargo +nightly install cargo-fuzz --locked
WORKDIR /work
