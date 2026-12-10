#!/bin/bash
# Common functions of the PKI scripts. Sourced, not executed. Run on the CA VM, as root.
set -euo pipefail

PKI_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
HOST_DIR=$(cd "$PKI_DIR/.." && pwd)          # infra/ca-vm
cd "$HOST_DIR"

[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }

# shellcheck source=../services/ejbca/config/pki.conf
. services/ejbca/config/pki.conf

TRUST=pki/trust              # public: CA certificates and CRLs (mounted in the container)
STATE=pki/state              # CA-DB integrity baseline
TLS=secrets/tls              # private: one directory per service (key + certificate)
WORK=/opt/keyfactor/tmp/cc   # scratch directory inside the ejbca container
PUBWEB=http://127.0.0.1:8080/ejbca/publicweb   # EJBCA shares the VM's network (host mode)

# EJBCA-DB is native PostgreSQL on this VM; its HMAC key is root-only.
DBKEY=/etc/cc/integrity/ejbca-db.key
psql_ejbca() { runuser -u postgres -- psql -X -q -At -d ejbca -v ON_ERROR_STOP=1 "$@"; }

mkdir -p "$TRUST" "$STATE"

dc()   { docker compose "$@"; }
info() { printf '\033[36m==>\033[0m %s\n' "$*"; }
die()  { printf '\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

# EJBCA CLI inside the container. Only the message part of the log lines is shown.
ejbca() {
  local out rc=0
  out=$(dc exec -T ejbca /opt/keyfactor/bin/ejbca.sh "$@" 2>&1) || rc=$?
  printf '%s\n' "$out" | sed -n 's/^.*(main) //p'
  return "$rc"
}

# Run a bash script (stdin) inside the ejbca container. Used when a value must
# come from a secret, so that it never appears on a host command line.
ejbca_sh() { dc exec -T ejbca bash -s -- "$@"; }

put_file() { dc exec -T ejbca bash -c "mkdir -p $WORK && cat > $WORK/$2" < "$1"; }
get_file() { dc exec -T ejbca cat "$WORK/$1" > "$2"; }

wait_ejbca() {
  info "waiting for EJBCA"
  for _ in $(seq 1 90); do
    curl -fs -o /dev/null "$PUBWEB/healthcheck/ejbcahealth" && return 0
    sleep 5
  done
  die "EJBCA did not become healthy"
}

ca_exists() { ejbca ca listcas | grep -q "^CA Name: $1\$"; }
ca_id()     { ejbca ca info --caname "$1" | sed -n 's/^CA ID: //p'; }

# CA certificate (PEM) from the EJBCA public web, e.g. ca_cert "$ROOT_CA_DN" out.pem
ca_cert() {
  local dn tmp
  dn=$(printf '%s' "$1" | sed 's/ /%20/g; s/=/%3D/g; s/,/%2C/g')
  tmp=$(mktemp)
  curl -fsS -o "$tmp" "$PUBWEB/webdist/certdist?cmd=cacert&issuer=$dn&level=0"
  openssl x509 -in "$tmp" -out "$2" 2>/dev/null || openssl x509 -inform DER -in "$tmp" -out "$2"
  rm -f "$tmp"
}

# Root CA ceremony: the root is OFFLINE in EJBCA and is activated only for the
# few operations that need its key. Its PIN is a root-only file on the VM, never
# mounted in the container; it is passed on stdin.
root_online() {
  info "root ceremony: $ROOT_CA_NAME online"
  dc exec -T ejbca bash -c 'pin=$(cat); /opt/keyfactor/bin/ejbca.sh ca activateca --caname "$1" --code "$pin" 2>&1 | sed -n "s/^.*(main) //p"' \
    _ "$ROOT_CA_NAME" < secrets/ejbca_root_ca_pin
}
root_offline() {
  ejbca ca deactivateca --caname "$ROOT_CA_NAME" >/dev/null || true   # already offline: nothing to do
  info "root ceremony: $ROOT_CA_NAME offline again"
}

# Refresh the public trust files: CA certificates, chain and current CRLs.
refresh_trust() {
  ejbca ca getcrl --caname "$ISSUING_CA_NAME" -f "$WORK/issuing.crl" -pem >/dev/null
  get_file issuing.crl "$TRUST/cc-issuing-ca.crl"
  ejbca ca getcrl --caname "$ROOT_CA_NAME" -f "$WORK/root.crl" -pem >/dev/null
  get_file root.crl "$TRUST/cc-root-ca.crl"
  cat "$TRUST/cc-issuing-ca.crl" "$TRUST/cc-root-ca.crl" > "$TRUST/cc-crls.pem"
  chmod 644 "$TRUST"/*
}

# CA database integrity (see ca-db-integrity.sh): new baseline after a legitimate change.
ca_db_seal() { "$PKI_DIR/ca-db-integrity.sh" seal >/dev/null; }
