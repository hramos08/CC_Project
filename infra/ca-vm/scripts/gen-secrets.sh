#!/bin/sh
# Generates the secrets of the CA VM into ../secrets (never committed).
# Existing secrets are kept; use --force to regenerate all of them.
#
# With Docker Compose (non-swarm) a secret is a bind mount of the host file, so the
# file must be readable by the (non-root) user of EJBCA inside the container. The
# files are 0644 but the directory is 0700, so on the VM only root reaches them.
set -eu

cd "$(dirname "$0")/.."
DIR=secrets
FORCE=${1:-}

mkdir -p "$DIR"
chmod 700 "$DIR"

hex32()    { openssl rand -hex 32; }
password() { printf '%s' "$(openssl rand -base64 48 | tr -d '/+=\n' | cut -c1-40)"; }  # ~238 bits

make() {  # make NAME GENERATOR [MODE]
  f="$DIR/$1"
  if [ -s "$f" ] && [ "$FORCE" != "--force" ]; then
    echo "keep     $f"
    return
  fi
  ( umask 077; "$2" > "$f" )
  chmod "${3:-644}" "$f"
  echo "created  $f"
}

# HMAC-SHA3-256 key of the ejbca container's configuration manifest.
# (The native services of the VM have their own keys in /etc/cc/integrity.)
make integrity_key_ejbca hex32

# EJBCA database user (native PostgreSQL on 127.0.0.1).
make ejbca_db_password password

# Key that EJBCA uses to encrypt the passwords it stores in its database
# (e.g. the auto-activation PIN of the crypto tokens). The default value is public.
make ejbca_password_encryption_key password

# PIN of the crypto token of the CC Issuing CA (online, mounted in the container).
make ejbca_issuing_ca_pin password

# PIN of the crypto token of the CC Root CA. Root only (0600) and never mounted in
# the container: it is passed on stdin only during a root ceremony.
make ejbca_root_ca_pin password 600
