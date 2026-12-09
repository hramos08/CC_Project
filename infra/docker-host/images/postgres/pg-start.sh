#!/bin/sh
# PostgreSQL refuses a private key that is readable by group/others or owned by
# another user. The key is mounted read-only from the host, so it is copied to
# the tmpfs /var/run/postgresql (owned by postgres) with mode 0600 first.
set -eu
if [ -r /etc/postgresql-tls/key.pem ]; then
  install -m 0600 /etc/postgresql-tls/key.pem /var/run/postgresql/tls-key.pem
fi
exec docker-entrypoint.sh "$@"
