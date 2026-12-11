#!/bin/bash
# TLS certificates of the log channel (rsyslog, RELP over TLS 1.3, TCP/6514), issued by the
# CC Issuing CA (EJBCA on the CA VM). The same script on the four VMs, as root:
#
#   Firewall VM  server  log.cc.local       (name only: the clients connect to log.cc.local
#                                           and check the name, tls.authMode="name"; the
#                                           CC-Services profile allows one IP in the SAN)
#   DMZ VM       client  dmz.cc.local       (10.20.0.10)
#   Internal VM  client  internal.cc.local  (10.30.0.10)
#   CA VM        client  ca.cc.local        (10.10.0.10)
#
#   sudo log-tls.sh pin SHA256              once: SHA-256 fingerprint of the CC Root CA,
#                                           read on the CA VM console (out of band)
#   sudo log-tls.sh csr                     new key (ECDSA P-384, stays here) + CSR, and the
#                                           command that signs it on the CA VM
#   sudo log-tls.sh install CERT CA         install the certificate signed for that CSR
#   sudo log-tls.sh request [cc@10.10.0.10] all in one: CSR, sign on the CA VM (over SSH from
#                                           the Internal VM, locally on the CA VM), install
#   sudo log-tls.sh status
#   sudo log-tls.sh init                    directory + manifest (called by provision.sh)
#
# The role comes from the addresses of the VM; override with LOG_ROLE=server|dmz|internal|ca.
#
# Files (/etc/cc/log-tls, root 0755; covered by the HMAC-SHA3-256 manifest
# "log-tls", verified before rsyslog starts and every 60 s):
#   key.pem          private key, root 0600, never leaves the VM
#   cert.pem         leaf + CC Issuing CA (the chain sent in the handshake)
#   ca.pem           CC Issuing CA + CC Root CA (verification of the peer)
#   cc-root-ca.sha256  the pinned fingerprint
# A certificate is installed only if it chains to the PINNED CC Root CA, has the
# right purpose (TLS server / TLS client) and the name of this VM.
#
# Revocation: librelp has no CRL option, so the log server does not check CRLs.
# A client is bound to its VM anyway: nftables on the Firewall VM accepts TCP/6514
# only from the three VM addresses on their own interfaces (anti-spoofing), and the
# log directory is named after the source address. To exclude a VM, remove its
# name from permittedPeer on the server (or issue new certificates for all).
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)

DIR=/etc/cc/log-tls
KEY=$DIR/key.pem
NEWKEY=$DIR/key.new.pem
CERT=$DIR/cert.pem
CA=$DIR/ca.pem
CSR=$DIR/request.csr
PIN=$DIR/cc-root-ca.sha256
ISSUER="CN=CC Issuing CA"
ROOT_CN="CN=CC Root CA"
UNIT=rsyslog.service

INTEGRITY=/opt/integrity/integrity.sh
IKEY=/etc/cc/integrity/log-tls.key
IMANIFEST=/etc/cc/integrity/log-tls.MANIFEST


info() { printf '\033[36m==>\033[0m %s\n' "$*"; }
die()  { printf '\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

has_addr() { ip -4 -o addr show 2>/dev/null | awk '{ split($4, p, "/"); print p[1] }' | grep -qx "$1"; }
role=${LOG_ROLE:-}
if [ -z "$role" ]; then
  if   has_addr 10.10.0.1;  then role=server
  elif has_addr 10.20.0.10; then role=dmz
  elif has_addr 10.30.0.10; then role=internal
  elif has_addr 10.10.0.10; then role=ca
  fi
fi
case $role in
  server)   CN=log.cc.local      TYPE=server PURPOSE=sslserver NAME=log-server IPS= ;;
  dmz)      CN=dmz.cc.local      TYPE=client PURPOSE=sslclient NAME=log-dmz      IPS=10.20.0.10 ;;
  internal) CN=internal.cc.local TYPE=client PURPOSE=sslclient NAME=log-internal IPS=10.30.0.10 ;;
  ca)       CN=ca.cc.local       TYPE=client PURPOSE=sslclient NAME=log-ca       IPS=10.10.0.10 ;;
  *) die "unknown VM (no 10.10.0.1 / 10.20.0.10 / 10.30.0.10 / 10.10.0.10): set LOG_ROLE=server|dmz|internal|ca" ;;
esac
SAN="dns:$CN"
for ip in $IPS; do SAN="$SAN ip:$ip"; done

pubkey_of_key()  { openssl pkey -in "$1" -pubout 2>/dev/null; }
pubkey_of_cert() { openssl x509 -in "$1" -noout -pubkey 2>/dev/null; }
normalize_fp()   { sed 's/.*=//' <<<"$1" | tr -d ': \n' | tr 'A-F' 'a-f'; }
fp_of_cert()     { normalize_fp "$(openssl x509 -in "$1" -noout -fingerprint -sha256)"; }

# root_of CA_FILE DIR: writes the self-signed certificate of CA_FILE to DIR/root.pem.
root_of() {
  local f s i
  awk -v d="$2" '/-----BEGIN CERTIFICATE-----/{n++} n{print > (d "/c" n ".pem")}' "$1"
  for f in "$2"/c*.pem; do
    [ -e "$f" ] || continue
    s=$(openssl x509 -in "$f" -noout -subject -nameopt RFC2253 2>/dev/null) || continue
    i=$(openssl x509 -in "$f" -noout -issuer  -nameopt RFC2253 2>/dev/null) || continue
    if [ "${s#subject=}" = "${i#issuer=}" ]; then cp "$f" "$2/root.pem"; return 0; fi
  done
  echo "$1 has no root certificate"; return 1
}

# check_chain CERT CA: prints the reason and returns 1 if CERT is not the log
# certificate of this VM. The only trust anchor is the pinned CC Root CA.
check_chain() {
  local cert=$1 ca=$2 tmp rc=0 ip
  [ -s "$PIN" ] || { echo "no pinned CC Root CA: sudo $0 pin <SHA256>"; return 1; }
  tmp=$(mktemp -d)
  if ! root_of "$ca" "$tmp" >/dev/null; then
    echo "$ca has no root certificate"; rc=1
  elif [ "$(fp_of_cert "$tmp/root.pem")" != "$(cat "$PIN")" ]; then
    echo "the root in $ca is NOT the pinned CC Root CA (its SHA-256 is $(fp_of_cert "$tmp/root.pem"))"; rc=1
  elif [[ $(openssl x509 -in "$tmp/root.pem" -noout -subject) != *"$ROOT_CN"* ]]; then
    echo "the pinned root is not $ROOT_CN"; rc=1
  elif [[ $(openssl x509 -in "$cert" -noout -issuer) != *"$ISSUER"* ]]; then
    echo "$cert is not issued by the CC Issuing CA"; rc=1
  elif ! openssl verify -CAfile "$tmp/root.pem" -untrusted "$ca" -purpose "$PURPOSE" "$cert" >/dev/null 2>&1; then
    echo "$cert does not verify up to the pinned CC Root CA (purpose $PURPOSE)"; rc=1
  elif [[ $(openssl x509 -in "$cert" -noout -checkhost "$CN") != *"does match"* ]]; then
    echo "$cert is not valid for $CN"; rc=1
  fi
  if [ $rc = 0 ]; then
    for ip in $IPS; do
      [[ $(openssl x509 -in "$cert" -noout -checkip "$ip") == *"does match"* ]] || { echo "$cert is not valid for $ip"; rc=1; break; }
    done
  fi
  rm -rf "$tmp"
  return $rc
}

# New HMAC manifest of the files that exist; rsyslog refuses to start on a mismatch.
seal() {
  [ -x "$INTEGRITY" ] || die "$INTEGRITY missing: run ./provision.sh first"
  install -d -m 0700 /etc/cc/integrity
  [ -s "$IKEY" ] || ( umask 077; openssl rand -hex 32 > "$IKEY" )
  local list f
  list=$(mktemp)
  for f in "$KEY" "$CERT" "$CA" "$PIN"; do
    if [ -e "$f" ]; then printf '%s %s\n' "${f#/}" "$f" >> "$list"; fi
  done
  sh "$INTEGRITY" generate "$IKEY" "$list" / "$IMANIFEST" >/dev/null
  rm -f "$list"
  chmod 600 "$IMANIFEST"
  local d=/etc/systemd/system/$UNIT.d
  install -d -m 0755 "$d"
  cat > "$d/cc-integrity-log-tls.conf" <<EOF
# Integrity of the TLS key, certificates and pin of the log channel
# (log-tls.sh): rsyslog refuses to start on a mismatch.
[Service]
ExecStartPre=+$INTEGRITY verify $IMANIFEST $IKEY
EOF
  systemctl daemon-reload
  systemctl enable --now cc-integrity@log-tls.timer >/dev/null 2>&1 || true
}

restart_rsyslog() {
  systemctl restart "$UNIT"
  systemctl is-active -q "$UNIT" || die "$UNIT did not start: journalctl -u $UNIT"
}

cmd_init() { install -d -m 0755 "$DIR"; seal; }

cmd_pin() {
  [ $# -eq 1 ] || die "usage: $0 pin <SHA-256 fingerprint of the CC Root CA>"
  local fp
  fp=$(normalize_fp "$1")
  [[ $fp =~ ^[0-9a-f]{64}$ ]] || die "not a SHA-256 fingerprint (64 hex digits): $1"
  install -d -m 0755 "$DIR"
  echo "$fp" > "$PIN"; chmod 0644 "$PIN"
  info "pinned CC Root CA (SHA-256): $fp"
  seal
}

sign_cmd() { echo "sudo make pki-issue NAME=$NAME TYPE=$TYPE CSR=$1 CN=$CN SAN=\"$SAN\""; }

cmd_csr() {
  install -d -m 0755 "$DIR"
  info "new key pair (ECDSA P-384) and CSR for $CN ($role)"
  ( umask 077; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$NEWKEY" )
  openssl req -new -key "$NEWKEY" -sha384 -subj "/CN=$CN" -out "$CSR"
  chmod 0644 "$CSR"
  echo "CSR: $CSR  (the key $NEWKEY stays on this VM)"
  echo "sign it on the CA VM (ca-vm/):  $(sign_cmd /tmp/$NAME.csr)"
  echo "then here:  sudo $0 install cert.pem ca.pem   (ca-vm/pki/issued/$NAME/)"
}

cmd_install() {
  [ $# -eq 2 ] || die "usage: $0 install CERT CA"
  local cert=$1 ca=$2 key why
  [ -s "$cert" ] && [ -s "$ca" ] || die "missing $cert or $ca"
  if [ -s "$NEWKEY" ] && [ "$(pubkey_of_cert "$cert")" = "$(pubkey_of_key "$NEWKEY")" ]; then
    key=$NEWKEY
  elif [ -s "$KEY" ] && [ "$(pubkey_of_cert "$cert")" = "$(pubkey_of_key "$KEY")" ]; then
    key=$KEY
  else
    die "$cert does not match the key of the last CSR ($NEWKEY) nor the current key"
  fi
  why=$(check_chain "$cert" "$ca") || die "$why"

  info "installing the log certificate of $CN"
  install -m 0644 "$cert" "$CERT.new"
  install -m 0644 "$ca" "$CA.new"
  if [ "$key" = "$NEWKEY" ]; then chmod 0600 "$NEWKEY"; mv "$NEWKEY" "$KEY"; fi
  mv "$CERT.new" "$CERT"; mv "$CA.new" "$CA"
  rm -f "$CSR"
  seal
  restart_rsyslog
  cmd_status
}

cmd_request() {
  [ -s "$PIN" ] || die "pin the CC Root CA first: sudo $0 pin <SHA256>"
  local tmp
  tmp=$(mktemp -d)
  cmd_csr >/dev/null
  if [ "$role" = ca ]; then
    # On the CA VM itself: the CSR is signed locally, the key never moves.
    local cadir=${CA_DIR:-$HERE/../../ca-vm}
    info "CA VM: signing locally ($cadir)"
    make -s -C "$cadir" pki-issue NAME=$NAME TYPE=$TYPE CSR=$CSR CN=$CN SAN="$SAN"
    cp "$cadir/pki/issued/$NAME/cert.pem" "$cadir/pki/issued/$NAME/ca.pem" "$tmp/"
  else
    local ca=${1:-cc@10.10.0.10} remote=${CA_PROJECT:-CC_Project/infra/ca-vm}
    local ssh_opts=(-o ControlMaster=auto -o "ControlPath=/root/.ssh/cc-ca-%r@%h" -o ControlPersist=120)
    install -d -m 0700 /root/.ssh
    info "CA VM ($ca): sign the CSR (it may ask for the password of the user, then for sudo)"
    scp "${ssh_opts[@]}" "$CSR" "$ca:/tmp/$NAME.csr"
    ssh "${ssh_opts[@]}" -t "$ca" "cd ~/$remote && $(sign_cmd /tmp/$NAME.csr) && rm -f /tmp/$NAME.csr"
    scp "${ssh_opts[@]}" "$ca:$remote/pki/issued/$NAME/cert.pem" "$ca:$remote/pki/issued/$NAME/ca.pem" "$tmp/"
    ssh "${ssh_opts[@]}" -O exit "$ca" 2>/dev/null || true
  fi
  # What came back is checked against the pinned root, never trusted as is.
  cmd_install "$tmp/cert.pem" "$tmp/ca.pem"
  rm -rf "$tmp"
}

cmd_status() {
  local why
  echo "role: $role ($CN, $TYPE certificate, SAN $SAN)"
  if [ -s "$PIN" ]; then echo "pinned CC Root CA (SHA-256): $(cat "$PIN")"; else echo "pinned CC Root CA: NONE ($0 pin <SHA256>)"; fi
  if [ -s "$CERT" ]; then
    openssl x509 -in "$CERT" -noout -subject -serial -enddate | sed 's/^/  /'
    if why=$(check_chain "$CERT" "$CA"); then echo "  -> valid, chains to the pinned CC Root CA"; else echo "  -> NOT valid: $why"; fi
  else
    echo "certificate: none yet ($0 request, or csr + install)"
  fi
  if [ "$role" = server ]; then
    echo "  TLS sessions on 6514:"; ss -Htn state established '( sport = :6514 )' 2>/dev/null | awk '{print "    " $4}'
  else
    echo "  connection to the log server:"; ss -Htn state established '( dport = :6514 )' 2>/dev/null | awk '{print "    " $4}'
  fi
}

case ${1:-} in
  init)    cmd_init ;;
  pin)     shift; cmd_pin "$@" ;;
  csr)     cmd_csr ;;
  install) shift; cmd_install "$@" ;;
  request) shift; cmd_request "$@" ;;
  status)  cmd_status ;;
  *) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
