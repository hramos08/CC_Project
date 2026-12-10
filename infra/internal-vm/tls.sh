#!/bin/bash
# TLS certificate of ORG-DB (PostgreSQL on the Internal VM), issued by the
# CC Issuing CA (EJBCA on the CA VM). Run on the Internal VM, as root.
#
#   sudo ./tls.sh pin SHA256                once: SHA-256 fingerprint of the CC Root CA, read
#                                           on the CA VM console (out of band, see README)
#   sudo ./tls.sh request [cc@10.10.0.10]   all in one: new key + CSR here, issue on the
#                                           CA VM over SSH (flow 7), install, restart
#   sudo ./tls.sh csr                       only the new key + CSR (manual way, see README)
#   sudo ./tls.sh install CERT CA           install a certificate issued for the last CSR
#   sudo ./tls.sh status                    pin, network mode, certificate, TLS connections
#   sudo ./tls.sh init                      network mode from the installed certificate
#                                           (called by provision.sh)
#
# Network exposure (/etc/cc/tls/db/network.conf, included by postgresql.conf):
#   local    no valid CC certificate: listen_addresses = '', ssl = off. Only the
#            Unix socket (provision.sh, admin); nothing on TCP, no self-signed cert.
#   network  certificate verified up to the PINNED CC Root CA:
#            listen_addresses = '10.30.0.10', ssl = on.
#
# The private key (ECDSA P-384) is generated here and never leaves the VM: only
# the CSR goes to the CA. Files (directory /etc/cc/tls/db root:postgres 0750):
#   db/key.pem       root:postgres 0640  (PostgreSQL reads it, cannot change it)
#   db/cert.pem      leaf + CC Issuing CA (sent to the client as the chain)
#   db/ca.pem        CC Issuing CA + CC Root CA (for clients / tests)
#   db/network.conf  listen_addresses + ssl (see above)
#   cc-root-ca.sha256  pinned fingerprint of the CC Root CA (/etc/cc/tls)
# They are covered by their own HMAC-SHA3-256 manifest (service "db-tls"),
# verified before PostgreSQL starts and every 60 s.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }

DIR=/etc/cc/tls/db
KEY=$DIR/key.pem
NEWKEY=$DIR/key.new.pem
CERT=$DIR/cert.pem
CA=$DIR/ca.pem
CSR=$DIR/db.csr
NETCONF=$DIR/network.conf
PIN=/etc/cc/tls/cc-root-ca.sha256
CN=db.cc.local
IP=10.30.0.10
UNIT=postgresql@17-main
ISSUER="CN=CC Issuing CA"
ROOT_CN="CN=CC Root CA"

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
# "AB:CD:..." / "sha256 Fingerprint=AB:CD..." / "abcd..." -> 64 lowercase hex digits
normalize_fp()   { sed 's/.*=//' <<<"$1" | tr -d ': \n' | tr 'A-F' 'a-f'; }
fp_of_cert()     { normalize_fp "$(openssl x509 -in "$1" -noout -fingerprint -sha256)"; }

# New HMAC manifest of the TLS files that exist; PostgreSQL refuses to start if it fails.
seal() {
  [ -x "$INTEGRITY" ] || die "$INTEGRITY missing: run ./provision.sh first"
  install -d -m 0700 /etc/cc/integrity
  [ -s "$IKEY" ] || ( umask 077; openssl rand -hex 32 > "$IKEY" )
  local list f
  list=$(mktemp)
  for f in "$KEY" "$CERT" "$CA" "$NETCONF" "$PIN"; do
    if [ -e "$f" ]; then printf '%s %s\n' "${f#/}" "$f" >> "$list"; fi
  done
  sh "$INTEGRITY" generate "$IKEY" "$list" / "$IMANIFEST" >/dev/null
  rm -f "$list"
  chmod 600 "$IMANIFEST"

  local d=/etc/systemd/system/$UNIT.service.d
  install -d -m 0755 "$d"
  cat > "$d/cc-integrity-tls.conf" <<EOF
# Integrity of the TLS key, certificates, pin and network mode (tls.sh):
# PostgreSQL refuses to start on a mismatch.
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

# check_chain CERT CA: prints the reason and returns 1 if CERT is not a valid
# ORG-DB server certificate of the CC PKI. The only trust anchor is the CC Root
# CA whose SHA-256 fingerprint was pinned (tls.sh pin): the CA file that comes
# with the certificate is never trusted on its own.
check_chain() {
  local cert=$1 ca=$2 tmp root= f s i rc=0
  [ -s "$PIN" ] || { echo "no pinned CC Root CA fingerprint: sudo ./tls.sh pin <SHA256> (see README)"; return 1; }
  tmp=$(mktemp -d)
  # Split the CA file and take the self-signed certificate (the root).
  awk -v d="$tmp" '/-----BEGIN CERTIFICATE-----/{n++} n{print > (d "/c" n ".pem")}' "$ca"
  for f in "$tmp"/c*.pem; do
    [ -e "$f" ] || continue
    s=$(openssl x509 -in "$f" -noout -subject -nameopt RFC2253 2>/dev/null) || continue
    i=$(openssl x509 -in "$f" -noout -issuer  -nameopt RFC2253 2>/dev/null) || continue
    if [ "${s#subject=}" = "${i#issuer=}" ]; then root=$f; fi
  done
  if [ -z "$root" ]; then
    echo "$ca has no root certificate"; rc=1
  elif [ "$(fp_of_cert "$root")" != "$(cat "$PIN")" ]; then
    echo "the root in $ca ($(openssl x509 -in "$root" -noout -subject)) is NOT the pinned CC Root CA (its SHA-256 is $(fp_of_cert "$root"))"; rc=1
  elif [[ $(openssl x509 -in "$root" -noout -subject) != *"$ROOT_CN"* ]]; then
    echo "the pinned root is not $ROOT_CN"; rc=1
  elif [[ $(openssl x509 -in "$cert" -noout -issuer) != *"$ISSUER"* ]]; then
    echo "$cert is not issued by the CC Issuing CA"; rc=1
  elif ! openssl verify -CAfile "$root" -untrusted "$ca" -purpose sslserver "$cert" >/dev/null 2>&1; then
    echo "$cert does not verify up to the pinned CC Root CA (as a TLS server)"; rc=1
  elif [[ $(openssl x509 -in "$cert" -noout -checkhost "$CN") != *"does match"* ]]; then
    echo "$cert is not valid for $CN"; rc=1
  elif [[ $(openssl x509 -in "$cert" -noout -checkip "$IP") != *"does match"* ]]; then
    echo "$cert is not valid for $IP"; rc=1
  fi
  rm -rf "$tmp"
  return $rc
}

# Write network.conf: TCP + TLS only with a valid certificate of the CC PKI.
write_netconf() {
  prepare_dir
  local why="no certificate"
  if [ -s "$CERT" ] && [ -s "$KEY" ] && [ -s "$CA" ] && why=$(check_chain "$CERT" "$CA") \
     && [ "$(pubkey_of_cert "$CERT")" = "$(pubkey_of_key "$KEY")" ]; then
    cat > "$NETCONF.new" <<EOF
# Written by tls.sh: certificate of the CC PKI verified -> network mode.
listen_addresses = '$IP'
ssl = on
EOF
    info "network mode: listening on $IP:5432, TLS only"
  else
    cat > "$NETCONF.new" <<EOF
# Written by tls.sh: no valid certificate of the CC PKI -> local mode.
# Unix socket only: nothing listens on TCP, so no client can connect over
# the network (with or without TLS) until sudo ./tls.sh request.
listen_addresses = ''
ssl = off
EOF
    info "local mode: no TCP listener until a CC certificate is installed ($why)"
  fi
  chown root:root "$NETCONF.new"; chmod 0644 "$NETCONF.new"
  mv "$NETCONF.new" "$NETCONF"
}

cmd_init() {
  write_netconf
  seal
}

cmd_pin() {
  [ $# -eq 1 ] || die "usage: $0 pin <SHA-256 fingerprint of the CC Root CA>"
  local fp
  fp=$(normalize_fp "$1")
  [[ $fp =~ ^[0-9a-f]{64}$ ]] || die "not a SHA-256 fingerprint (64 hex digits): $1"
  install -d -m 0755 /etc/cc/tls
  echo "$fp" > "$PIN"
  chown root:root "$PIN"; chmod 0644 "$PIN"
  info "pinned CC Root CA (SHA-256): $fp"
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
  local cert=$1 ca=$2 key why
  [ -s "$cert" ] && [ -s "$ca" ] || die "missing $cert or $ca"

  # The certificate must belong to the new key (last CSR) or to the current one.
  if [ -s "$NEWKEY" ] && [ "$(pubkey_of_cert "$cert")" = "$(pubkey_of_key "$NEWKEY")" ]; then
    key=$NEWKEY
  elif [ -s "$KEY" ] && [ "$(pubkey_of_cert "$cert")" = "$(pubkey_of_key "$KEY")" ]; then
    key=$KEY
  else
    die "$cert does not match the key of the last CSR ($NEWKEY) nor the current key"
  fi
  why=$(check_chain "$cert" "$ca") || die "$why"

  info "installing the certificate"
  install -m 0644 "$cert" "$CERT.new"
  install -m 0644 "$ca" "$CA.new"
  if [ "$key" = "$NEWKEY" ]; then chown root:postgres "$NEWKEY"; chmod 0640 "$NEWKEY"; mv "$NEWKEY" "$KEY"; fi
  mv "$CERT.new" "$CERT"
  mv "$CA.new" "$CA"
  rm -f "$CSR"
  write_netconf
  seal
  restart_db
  cmd_status
}

cmd_request() {
  local ca=${1:-cc@10.10.0.10}
  local remote=${CA_PROJECT:-CC_Project/infra/ca-vm}
  local cp=/root/.ssh/cc-ca-%r@%h
  local ssh_opts=(-o ControlMaster=auto -o "ControlPath=$cp" -o ControlPersist=120)
  # Fail before contacting the CA VM: without the pin the answer cannot be checked.
  [ -s "$PIN" ] || die "pin the CC Root CA first: sudo ./tls.sh pin <SHA256> (fingerprint read on the CA VM console, see README)"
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
  # What came over SSH is checked against the pinned root, never trusted as is.
  cmd_install "$tmp/cert.pem" "$tmp/ca.pem"
  rm -rf "$tmp"
}

cmd_status() {
  local why
  if [ -s "$PIN" ]; then echo "pinned CC Root CA (SHA-256): $(cat "$PIN")"; else echo "pinned CC Root CA: NONE (sudo ./tls.sh pin <SHA256>)"; fi
  if grep -q "^listen_addresses = '$IP'" "$NETCONF" 2>/dev/null; then
    echo "network mode: network ($IP:5432, TLS only)"
  else
    echo "network mode: local (Unix socket only, nothing on TCP)"
  fi
  if [ -s "$CERT" ]; then
    echo "certificate: $CERT"
    openssl x509 -in "$CERT" -noout -subject -issuer -serial -startdate -enddate -ext subjectAltName | sed 's/^/  /'
    if why=$(check_chain "$CERT" "$CA"); then echo "  -> valid, chains to the pinned CC Root CA"; else echo "  -> NOT valid: $why"; fi
  else
    echo "certificate: none yet (sudo ./tls.sh request)"
  fi
  if systemctl is-active -q "$UNIT"; then
    runuser -u postgres -- psql -X -At -F ' ' -c "SELECT 'ssl', current_setting('ssl'), 'listen', quote_literal(current_setting('listen_addresses')), 'min', current_setting('ssl_min_protocol_version'), 'curve', current_setting('ssl_ecdh_curve')" 2>/dev/null | sed 's/^/  /'
    echo "  open TCP connections (pg_stat_ssl):"
    runuser -u postgres -- psql -X -At -F ' | ' -c \
      "SELECT a.usename, a.client_addr, s.ssl, s.version, s.cipher FROM pg_stat_ssl s JOIN pg_stat_activity a USING (pid) WHERE a.client_addr IS NOT NULL" 2>/dev/null | sed 's/^/    /'
  fi
}

case ${1:-} in
  init)      cmd_init ;;
  pin)       shift; cmd_pin "$@" ;;
  csr)       cmd_csr ;;
  install)   shift; cmd_install "$@" ;;
  request)   shift; cmd_request "$@" ;;
  status)    cmd_status ;;
  *) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
