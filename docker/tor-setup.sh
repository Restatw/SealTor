#!/bin/sh
# Creates the dev relay's onion identity key and records its address in .env.
# Safe to re-run: keeps an existing key.
set -eu
cd "$(dirname "$0")/.."
mkdir -p dev-secrets && chmod 700 dev-secrets

if [ ! -s dev-secrets/relay_hs_key ]; then
  docker compose build -q relay
  docker compose run --rm --no-deps -T relay --keygen \
    > dev-secrets/relay_hs_key 2> dev-secrets/relay_onion
  # Readable inside the container (uid 10001); the 0700 directory protects it on the host.
  chmod 644 dev-secrets/relay_hs_key
fi

ONION=$(grep -o '[a-z2-7]\{56\}\.onion:[0-9]*' dev-secrets/relay_onion)
touch .env
grep -v '^RELAY_ONION=' .env > .env.tmp || true
echo "RELAY_ONION=$ONION" >> .env.tmp && mv .env.tmp .env
echo "relay address: $ONION"
