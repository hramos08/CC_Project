#!/bin/bash
# The EJBCA image only accepts these values as environment variables, so they
# are read from the Docker secrets here instead of being written in the compose
# file (where `docker inspect` would show them).
set -eu
DATABASE_PASSWORD="$(cat /run/secrets/ejbca_db_password)"
PASSWORD_ENCRYPTION_KEY="$(cat /run/secrets/ejbca_password_encryption_key)"
export DATABASE_PASSWORD PASSWORD_ENCRYPTION_KEY
exec /opt/keyfactor/bin/start.sh
