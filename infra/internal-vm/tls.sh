#!/bin/bash
# TLS certificate of ORG-DB (PostgreSQL on the Internal VM), issued by the
# CC Issuing CA (EJBCA on the CA VM). Run on the Internal VM, as root.
#
#   sudo ./tls.sh request [cc@10.10.0.10]   all in one: new key + CSR here, issue on the
#                                           CA VM over SSH (flow 7), install, restart
#   sudo ./tls.sh csr                       only the new key + CSR (manual way, see README)
#   sudo ./tls.sh install CERT CA           install a certificate issued for the last CSR
#   sudo ./tls.sh status                    certificate in use and TLS of the open connections
#   sudo ./tls.sh bootstrap                 temporary self-signed certificate, only if there
#                                           is none (called by provision.sh)
#
# The private key (ECDSA P-384) is generated here and never leaves the VM: only
# the CSR goes to the CA. Files (directory root:postgres 0750):
#   /etc/cc/tls/db/key.pem   root:postgres 0640  (PostgreSQL reads it, cannot change it)
#   /etc/cc/tls/db/cert.pem  leaf + CC Issuing CA (sent to the client as the chain)
#   /etc/cc/tls/db/ca.pem    CC Issuing CA + CC Root CA (for clients / tests)
# They are covered by their own HMAC-SHA3-256 manifest (service "db-tls"),
# verified before PostgreSQL starts and every 60 s.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)

DIR=/etc/cc/tls/db
KEY=$DIR/key.pem
NEWKEY=$DIR/key.new.pem
CERT=$DIR/cert.pem
CA=$DIR/ca.pem
CSR=$DIR/db.csr
CN=db.cc.local
IP=10.30.0.10
UNIT=postgresql@17-main
ISSUER="CN=CC Issuing CA"

INTEGRITY=/opt/integrity/integrity.sh
IKEY=/etc/cc/integrity/db-tls.key
IMANIFEST=/etc/cc/integrity/db-tls.MANIFEST

info() { printf '\033[36m==>\033[0m %s\n' "$*"; }
die()  { printf '\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

prepare_dir() {
  install -d -m 0755 /etc/cc/tls
  install -d -m 0750 -o root -g postgres "$DIR"
}

pubkey_of_key()  { openssl pkey -in "$1" -pubout 2>/dev/null; }
pubkey_of_cert() { openssl x509 -in "$1" -noout -pubkey 2>/dev/null; }

# New HMAC manifest of the TLS files; PostgreSQL refuses to start if it fails.
seal() {
  [ -x "$INTEGRITY" ] || die "$INTEGRITY missing: run ./provision.sh first"
  install -d -m 0700 /etc/cc/integrity
  [ -s "$IKEY" ] || ( umask 077; openssl rand -hex 32 > "$IKEY" )
  local list
  list=$(mktemp)
  printf '%s %s\n' "${KEY#/}" "$KEY" "${CERT#/}" "$CERT" "${CA#/}" "$CA" > "$list"
  sh "$INTEGRITY" generate "$IKEY" "$list" / "$IMANIFEST" >/dev/null
  rm -f "$list"
  chmod 600 "$IMANIFEST"

  local d=/etc/systemd/system/$UNIT.service.d
  install -d -m 0755 "$d"
  cat > "$d/cc-integrity-tls.conf" <<EOF
# Integrity of the TLS key and certificates (tls.sh): PostgreSQL refuses to start on a mismatch.
[Service]
ExecStartPre=+$INTEGRITY verify $IMANIFEST $IKEY
EOF
  systemctl daemon-reload
  systemctl enable --now cc-integrity@db-tls.timer >/dev/null 2>&1 || true
}

restart_db() {
  systemctl restart "$UNIT"
  systemctl is-active -q "$UNIT" || die "$UNIT did not start: journalctl -u $UNIT"
}

cmd_bootstrap() {
  if [ -s "$CERT" ] && [ -s "$KEY" ]; then
    return 0
  fi
  prepare_dir
  info "bootstrap: temporary self-signed certificate (replace it: sudo ./tls.sh request)"
  # PostgreSQL needs a certificate to start with ssl = on. This one is valid for
  # 30 days and not trusted by any client (verify-full fails until the EJBCA
  # certificate is installed), but the database never accepts unencrypted TCP.
  ( umask 027; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$KEY" )
  openssl req -x509 -new -key "$KEY" -sha384 -days 30 \
    -subj "/CN=$CN/O=CC Lab (bootstrap, not trusted)" \
    -addext "subjectAltName=DNS:$CN,IP:$IP" -out "$CERT"
  cp "$CERT" "$CA"
  chown root:postgres "$KEY"; chmod 0640 "$KEY"
  chmod 0644 "$CERT" "$CA"
  seal
}

cmd_csr() {
  prepare_dir
  info "new key pair (ECDSA P-384) and CSR for $CN"
  ( umask 077; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$NEWKEY" )
  openssl req -new -key "$NEWKEY" -sha384 -subj "/CN=$CN" -out "$CSR"
  chmod 0644 "$CSR"
  echo "CSR: $CSR  (the key $NEWKEY stays on this VM)"
}

cmd_install() {
  [ $# -eq 2 ] || die "usage: $0 install CERT CA"
  local cert=$1 ca=$2 key
  [ -s "$cert" ] && [ -s "$ca" ] || die "missing $cert or $ca"

  # The certificate must belong to the new key (last CSR) or to the current one.
  if [ -s "$NEWKEY" ] && [ "$(pubkey_of_cert "$cert")" = "$(pubkey_of_key "$NEWKEY")" ]; then
    key=$NEWKEY
  elif [ "$(pubkey_of_cert "$cert")" = "$(pubkey_of_key "$KEY")" ]; then
    key=$KEY
  else
    die "$cert does not match the key of the last CSR ($NEWKEY) nor the current key"
  fi

  openssl x509 -in "$cert" -noout -issuer | grep -q "$ISSUER" || die "$cert is not issued by the CC Issuing CA"
  openssl verify -CAfile "$ca" -purpose sslserver "$cert" >/dev/null || die "$cert does not verify against $ca (TLS server)"
  openssl x509 -in "$cert" -noout -checkhost "$CN" | grep -q 'does match' || die "$cert is not valid for $CN"
  openssl x509 -in "$cert" -noout -checkip "$IP"   | grep -q 'does match' || die "$cert is not valid for $IP"

  info "installing the certificate"
  install -m 0644 "$cert" "$CERT.new"
  install -m 0644 "$ca" "$CA.new"
  [ "$key" = "$NEWKEY" ] && { chown root:postgres "$NEWKEY"; chmod 0640 "$NEWKEY"; mv "$NEWKEY" "$KEY"; }
  mv "$CERT.new" "$CERT"
  mv "$CA.new" "$CA"
  rm -f "$CSR"
  seal
  restart_db
  cmd_status
}

cmd_request() {
  local ca=${1:-cc@10.10.0.10}
  local remote=${CA_PROJECT:-CC_Project/infra/ca-vm}
  local cp=/root/.ssh/cc-ca-%r@%h
  local ssh_opts=(-o ControlMaster=auto -o "ControlPath=$cp" -o ControlPersist=120)
  install -d -m 0700 /root/.ssh

  cmd_csr
  local tmp
  tmp=$(mktemp -d)
  info "CA VM ($ca): sign the CSR (it may ask for the password of the user, then for sudo)"
  scp "${ssh_opts[@]}" "$CSR" "$ca:/tmp/db.csr"
  ssh "${ssh_opts[@]}" -t "$ca" \
    "cd ~/$remote && sudo make pki-issue NAME=db TYPE=server CSR=/tmp/db.csr CN=$CN SAN='dns:$CN ip:$IP' && rm -f /tmp/db.csr"
  scp "${ssh_opts[@]}" "$ca:$remote/pki/issued/db/cert.pem" "$ca:$remote/pki/issued/db/ca.pem" "$tmp/"
  ssh "${ssh_opts[@]}" -O exit "$ca" 2>/dev/null || true
  cmd_install "$tmp/cert.pem" "$tmp/ca.pem"
  rm -rf "$tmp"
}

cmd_status() {
  echo "certificate: $CERT"
  openssl x509 -in "$CERT" -noout -subject -issuer -serial -startdate -enddate -ext subjectAltName | sed 's/^/  /'
  if openssl x509 -in "$CERT" -noout -issuer | grep -q "$ISSUER"; then
    echo "  -> issued by the CC Issuing CA"
  else
    echo "  -> BOOTSTRAP (self-signed): run sudo ./tls.sh request"
  fi
  if systemctl is-active -q "$UNIT"; then
    runuser -u postgres -- psql -X -At -F ' ' -c "SELECT 'ssl', current_setting('ssl'), 'min', current_setting('ssl_min_protocol_version'), 'curve', current_setting('ssl_ecdh_curve')" 2>/dev/null | sed 's/^/  /'
    echo "  open TCP connections (pg_stat_ssl):"
    runuser -u postgres -- psql -X -At -F ' | ' -c \
      "SELECT a.usename, a.client_addr, s.ssl, s.version, s.cipher FROM pg_stat_ssl s JOIN pg_stat_activity a USING (pid) WHERE a.client_addr IS NOT NULL" 2>/dev/null | sed 's/^/    /'
  fi
}

case ${1:-} in
  bootstrap) cmd_bootstrap ;;
  csr)       cmd_csr ;;
  install)   shift; cmd_install "$@" ;;
  request)   shift; cmd_request "$@" ;;
  status)    cmd_status ;;
  *) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
