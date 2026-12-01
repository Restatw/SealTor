# Private Tor test network (chutney) + the Rust toolchain, for end-to-end tests
# of real onion services without touching the public Tor network.
#
#   docker compose --profile e2e run --rm e2e     (see docker/chutney/run-e2e.sh)
FROM rust:1.100-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86

RUN apt-get update \
 && apt-get install -y --no-install-recommends tor python3 python3-venv git ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Chutney has no releases; pin a revision for reproducibility (override with --build-arg).
ARG CHUTNEY_REV=main
RUN git clone https://gitlab.torproject.org/tpo/core/chutney.git /opt/chutney \
 && cd /opt/chutney && git checkout "$CHUTNEY_REV" && git log -1 --format='chutney %H %cs' \
 && python3 -m venv /opt/venv && /opt/venv/bin/pip install --no-cache-dir /opt/chutney
ENV PATH=/opt/venv/bin:$PATH

COPY docker/chutney/sealtor-net /opt/chutney/networks/sealtor-net
WORKDIR /work
