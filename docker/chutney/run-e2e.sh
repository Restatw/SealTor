#!/bin/sh
# Starts a private Tor network with chutney, then runs the onion-service
# end-to-end test against it. Runs inside the `e2e` compose service:
#
#   docker compose --profile e2e run --rm e2e
set -eu

cd /opt/chutney
./chutney init --net sealtor-net >/dev/null
trap './chutney stop >/dev/null 2>&1 || true' EXIT
echo "* bootstrapping the private Tor network (chutney)..."
./chutney bootstrap >/tmp/chutney.log 2>&1 || { tail -40 /tmp/chutney.log; exit 1; }
echo "* network up"

cd /work
SEALTOR_ARTI_CONFIG=/opt/chutney/net/nodes/arti.toml \
    cargo test -p sealtor-cli --test chutney_e2e -- --nocapture "$@"
