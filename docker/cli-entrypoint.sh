#!/bin/sh
set -eu
if [ ! -f "$SEALTOR_DATA_DIR/sealtor.db" ]; then
  sealtor init --name "${SEALTOR_DEVICE_NAME:-$(hostname)}"
fi
exec sealtor run "$@"
