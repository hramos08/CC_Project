#!/bin/sh
# Wraps the original entrypoint of an image: the configuration is verified before
# the service starts, and the container refuses to start if the check fails.
#
#   ENTRYPOINT ["/opt/integrity/entrypoint.sh", "<original entrypoint>"]
set -eu

if ! /bin/sh /opt/integrity/integrity.sh verify; then
  echo "integrity check failed: refusing to start $*" >&2
  exit 78   # EX_CONFIG
fi

exec "$@"
