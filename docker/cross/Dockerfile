# Cross-compilation toolchains that run on Linux: Windows (MinGW) and Android (NDK).
# macOS / iOS need Apple's SDK and are built on macOS runners in CI.
#
#   docker compose --profile cross run --rm cross docker/cross/build.sh windows
#   docker compose --profile cross run --rm cross docker/cross/build.sh android
FROM rust:1.100-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86

RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64 unzip \
 && rm -rf /var/lib/apt/lists/*

# The exact toolchain from rust-toolchain.toml (keep in sync), with the
# cross targets; the image's own default may be a newer patch release.
RUN rustup toolchain install 1.100.0 --profile minimal \
      --target x86_64-pc-windows-gnu,aarch64-linux-android,x86_64-linux-android

ARG NDK_VERSION=r27c
RUN curl -sSfLo /tmp/ndk.zip "https://dl.google.com/android/repository/android-ndk-${NDK_VERSION}-linux.zip" \
 && unzip -q /tmp/ndk.zip -d /opt && rm /tmp/ndk.zip
ENV ANDROID_NDK_HOME=/opt/android-ndk-${NDK_VERSION}

RUN cargo install cargo-ndk --locked --version ^3

WORKDIR /work
