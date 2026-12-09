#!/bin/sh
# Generates the Docker secrets of the scenario into ../secrets (never committed).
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
# No trailing newline: some consumers (PKCS#11 PIN files) use the file content as is.
password() { printf '%s' "$(openssl rand -base64 48 | tr -d '/+=\n' | cut -c1-40)"; }  # ~238 bits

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
# manifest of its own configuration, not the manifests of the other services.
for svc in root-ca ejbca ejbca-db nginx app db ssh; do
  make "integrity_key_$svc" hex32
done

# PostgreSQL superusers (only used locally inside each database container).
make db_postgres_password       password
make ejbca_db_postgres_password password

# Application roles in ORG-DB (read-write and read-only).
make db_app_rw_password password
make db_app_ro_password password

# EJBCA database user.
make ejbca_db_password password

# AES-256-GCM key that encrypts the TOTP secrets stored in ORG-DB.
make app_totp_enc_key hex32

# SoftHSM2 token PINs (CC Root CA private key, offline root-ca container).
make softhsm_user_pin password
make softhsm_so_pin   password

# PIN of the EJBCA soft crypto token that holds the CC Issuing CA key.
make ejbca_issuing_ca_pin password

# Key that EJBCA uses to encrypt the passwords it stores in its database
# (e.g. the auto-activation PIN of the crypto tokens). The default value is public.
make ejbca_password_encryption_key password

# Bootstrap TLS for EJBCA-DB. EJBCA needs its database before the CA exists, so
# the first certificate of ejbca-db is self-signed and pinned by EJBCA
# (sslmode=verify-full with this certificate as the only trust anchor).
# pki/setup-ca.sh replaces it with a certificate issued by the CC Issuing CA.
tls="$DIR/tls/ejbca-db"
trust=pki/trust
if [ -s "$tls/cert.pem" ] && [ "$FORCE" != "--force" ]; then
  echo "keep     $tls (TLS)"
else
  mkdir -p "$tls" "$trust"
  chmod 700 "$DIR/tls" "$tls"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -sha384 -nodes \
    -keyout "$tls/key.pem" -out "$tls/cert.pem" -days 30 \
    -subj "/CN=ejbca-db/O=CC Lab (bootstrap)/C=PT" \
    -addext "subjectAltName=DNS:ejbca-db" 2>/dev/null
  chmod 644 "$tls/key.pem" "$tls/cert.pem"
  cp "$tls/cert.pem" "$trust/ejbca-db-root.pem"
  echo "created  $tls (self-signed bootstrap certificate)"
fi

# Ed25519 host key of the SSH server (copied to a root-only tmpfs at start-up).
f="$DIR/ssh_host_ed25519_key"
if [ -s "$f" ] && [ "$FORCE" != "--force" ]; then
  echo "keep     $f"
else
  rm -f "$f" "$f.pub"
  ssh-keygen -q -t ed25519 -N '' -C 'cc-ssh-host' -f "$f"
  chmod 644 "$f"
  echo "created  $f"
fi
