#!/bin/sh
# Generates the Docker secrets of the Docker host (DMZ) into ../secrets (never committed).
# Existing secrets are kept; use --force to regenerate all of them.
#
# Note on permissions: with Docker Compose (non-swarm) a secret is a bind mount
# of the host file, so the file must be readable by the (non-root) user of the
# service inside the container. The files are 0644 but the directory is 0700, so
# on the host only the owner can reach them.
set -eu

cd "$(dirname "$0")/.."
DIR=secrets
FORCE=${1:-}

mkdir -p "$DIR"
chmod 700 "$DIR"

hex32()    { openssl rand -hex 32; }                               # 256-bit key, hex

make() {  # make NAME GENERATOR
  f="$DIR/$1"
  if [ -s "$f" ] && [ "$FORCE" != "--force" ]; then
    echo "keep     $f"
    return
  fi
  ( umask 022; "$2" > "$f" )
  chmod 644 "$f"
  echo "created  $f"
}

# One HMAC-SHA3-256 key per service: a compromised container can only forge the
# manifest of its own configuration, not the manifest of the other service.
for svc in nginx app; do
  make "integrity_key_$svc" hex32
done

# AES-256-GCM key that encrypts the TOTP secrets stored in ORG-DB.
make app_totp_enc_key hex32

# Passwords of the application roles in ORG-DB (app_rw, app_ro): they are created
# on the Internal VM (../internal-vm/provision.sh, /etc/cc/secrets) and copied here.
# Until then a random placeholder is written, so that the stack can start.
for s in db_app_rw_password db_app_ro_password; do
  if [ -s "$DIR/$s" ]; then
    echo "keep     $DIR/$s"
  else
    ( umask 022; openssl rand -hex 16 > "$DIR/$s" ); chmod 644 "$DIR/$s"
    echo "TODO     $DIR/$s: placeholder; replace it with /etc/cc/secrets/$s of the Internal VM"
  fi
done
