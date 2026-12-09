#!/bin/bash
# Common functions of the PKI scripts. Sourced, not executed.
set -euo pipefail

PKI_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
HOST_DIR=$(cd "$PKI_DIR/.." && pwd)          # infra/docker-host
cd "$HOST_DIR"

# shellcheck source=../services/ejbca/config/pki.conf
. services/ejbca/config/pki.conf

TRUST=pki/trust              # public: CA certificates and CRLs (mounted in the containers)
CEREMONY=pki/ceremony        # exchange directory with the offline root
STATE=pki/state              # CA-DB integrity baseline
TLS=secrets/tls              # private: one directory per service (key + certificate)
WORK=/opt/keyfactor/tmp/cc   # scratch directory inside the ejbca container

mkdir -p "$TRUST" "$CEREMONY" "$STATE"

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
# come from a Docker secret, so that it never appears on a host command line.
ejbca_sh() { dc exec -T ejbca bash -s -- "$@"; }

put_file() { dc exec -T ejbca bash -c "mkdir -p $WORK && cat > $WORK/$2" < "$1"; }
get_file() { dc exec -T ejbca cat "$WORK/$1" > "$2"; }

wait_ejbca() {
  info "waiting for EJBCA"
  for _ in $(seq 1 90); do
    if dc exec -T ejbca curl -fs -o /dev/null http://127.0.0.1:8080/ejbca/publicweb/healthcheck/ejbcahealth 2>/dev/null; then
      return 0
    fi
    sleep 5
  done
  die "EJBCA did not become healthy"
}

ca_exists() { ejbca ca listcas | grep -q "^CA Name: $1\$"; }
ca_id()     { ejbca ca info --caname "$1" | sed -n 's/^CA ID: //p'; }

# Run an OpenSSL command in a throw-away container attached to the CA zone
# (the PKI host has no published ports). $TRUST is mounted at /trust.
ca_zone_openssl() {
  docker run --rm --network cc_ca_zone -v "$HOST_DIR/$TRUST:/trust:ro" -v "$HOST_DIR/$TLS:/tls:ro" \
    --entrypoint openssl cc/postgres:base "$@"
}

# Refresh the public trust files: CA certificates, chain and current CRLs.
refresh_trust() {
  ejbca ca getcrl --caname "$ISSUING_CA_NAME" -f "$WORK/issuing.crl" -pem >/dev/null
  get_file issuing.crl "$TRUST/cc-issuing-ca.crl"
  cat "$TRUST/cc-issuing-ca.crl" "$TRUST/cc-root-ca.crl" > "$TRUST/cc-crls.pem"
  chmod 644 "$TRUST"/*
}

# CA database integrity (see ca-db-integrity.sh): new baseline after a legitimate change.
ca_db_seal() { "$PKI_DIR/ca-db-integrity.sh" seal >/dev/null; }
