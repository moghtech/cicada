#!/bin/bash

## Remove the ready and refused markers a run which did not stop
## cleanly left in the container, before anything else: the
## healthcheck reads them, and Periphery removes them only once it
## starts, after the certificates below.
rm -f "${CICADA_READY_MARKER:-${CICADA_DEFAULT_MOUNT_ROOT:-/run/cicada}/.cicada-ready}" \
  "${CICADA_REFUSED_MARKER:-${CICADA_DEFAULT_MOUNT_ROOT:-/run/cicada}/.cicada-refused}" 2>/dev/null

## Add the root CAs mounted to /usr/local/share/ca-certificates to the
## system store, for whatever else runs in the container (the commands
## of exec= hooks). Periphery itself reads the directory as mounted
## (SSL_CERT_DIR), so this is skipped where the store can't be
## written: as another user than root, or on a read-only root
## filesystem.
if [ -w /etc/ssl/certs ]; then
  update-ca-certificates
fi

## Let the actual command take over
exec "$@"