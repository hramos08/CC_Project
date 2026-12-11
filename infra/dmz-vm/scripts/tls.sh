#!/bin/bash
# TLS material of the DMZ VM, from the CC PKI (EJBCA on the CA VM). Run as root.
#
#   sudo scripts/tls.sh pin SHA256        once: SHA-256 of the CC Root CA, read on the CA VM
#                                         console (out of band), like ../internal-vm/tls.sh pin
#   sudo scripts/tls.sh csr               new nginx key (ECDSA P-384, stays here) + CSR for
#                                         www.cc.local -> requests/nginx.csr (to sign on the CA VM)
#   sudo scripts/tls.sh install CERT CA   install the certificate signed for that CSR
#   sudo scripts/tls.sh crl               download the CRLs of both CAs (flow 5, TCP/8080),
#                                         verify them, give them to the app (also by cc-crl.timer)
#   sudo scripts/tls.sh status
#
# Where things go (all covered by the integrity manifests, except the key):
#   secrets/tls_nginx_key                 nginx private key (Docker secret, never leaves the VM)
#   services/nginx/config/tls/cert.pem    leaf + CC Issuing CA (sent in the handshake)
#   services/nginx/config/tls/ca.pem      CC Issuing CA + CC Root CA (OCSP stapling verify)
#   services/app/config/tls/ca.pem        the same chain: trust anchor of the app -> ORG-DB TLS
#   services/app/config/tls/crls.pem      CRLs of the CC Root CA and the CC Issuing CA
#
# Every certificate is accepted only if it chains to the PINNED CC Root CA: the
# CA file that comes with it is never trusted on its own.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
cd "$(dirname "$0")/.."

PIN=secrets/cc-root-ca.sha256
KEY=secrets/tls_nginx_key
NEWKEY=secrets/tls_nginx_key.new
CSR=requests/nginx.csr
NGX=services/nginx/config/tls
APP=services/app/config/tls
CN=www.cc.local
ISSUER="CN=CC Issuing CA"
ROOT_CN="CN=CC Root CA"
# CRL distribution points of the CAs (../ca-vm/services/ejbca/config/pki.conf),
# reached by IP: flow 5 of the Firewall VM (DMZ -> CA VM TCP/8080).
PUB=http://10.10.0.10:8080/ejbca/publicweb/webdist/certdist
CRL_URLS=("$PUB?cmd=crl&issuer=CN%3DCC%20Issuing%20CA%2CO%3DCC%20Lab%2CC%3DPT"
          "$PUB?cmd=crl&issuer=CN%3DCC%20Root%20CA%2CO%3DCC%20Lab%2CC%3DPT")

info() { printf '\033[36m==>\033[0m %s\n' "$*"; }
die()  { printf '\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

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
  return 1
}

# check_chain CERT CA: same checks as ../internal-vm/tls.sh, for www.cc.local.
check_chain() {
  local cert=$1 ca=$2 tmp rc=0
  [ -s "$PIN" ] || { echo "no pinned CC Root CA: sudo scripts/tls.sh pin <SHA256>"; return 1; }
  tmp=$(mktemp -d)
  if ! root_of "$ca" "$tmp"; then
    echo "$ca has no root certificate"; rc=1
  elif [ "$(fp_of_cert "$tmp/root.pem")" != "$(cat "$PIN")" ]; then
    echo "the root in $ca is NOT the pinned CC Root CA (its SHA-256 is $(fp_of_cert "$tmp/root.pem"))"; rc=1
  elif [[ $(openssl x509 -in "$tmp/root.pem" -noout -subject) != *"$ROOT_CN"* ]]; then
    echo "the pinned root is not $ROOT_CN"; rc=1
  elif [[ $(openssl x509 -in "$cert" -noout -issuer) != *"$ISSUER"* ]]; then
    echo "$cert is not issued by the CC Issuing CA"; rc=1
  elif ! openssl verify -CAfile "$tmp/root.pem" -untrusted "$ca" -purpose sslserver "$cert" >/dev/null 2>&1; then
    echo "$cert does not verify up to the pinned CC Root CA (as a TLS server)"; rc=1
  elif [[ $(openssl x509 -in "$cert" -noout -checkhost "$CN") != *"does match"* ]]; then
    echo "$cert is not valid for $CN"; rc=1
  fi
  rm -rf "$tmp"
  return $rc
}

reseal_and_reload() {   # $@ = services whose files changed
  scripts/gen-manifests.sh "$@"
  local s
  for s in "$@"; do
    if [ -z "$(docker compose ps -q "$s" 2>/dev/null)" ]; then
      docker compose up -d "$s"
    elif [ "$s" = app ]; then
      docker compose kill -s HUP app >/dev/null        # app: new pools with the new files, sessions kept
    else
      docker compose up -d --force-recreate "$s"
    fi
  done
}

cmd_pin() {
  [ $# -eq 1 ] || die "usage: $0 pin <SHA-256 fingerprint of the CC Root CA>"
  local fp
  fp=$(normalize_fp "$1")
  [[ $fp =~ ^[0-9a-f]{64}$ ]] || die "not a SHA-256 fingerprint (64 hex digits): $1"
  install -d -m 0700 secrets
  echo "$fp" > "$PIN"; chmod 0644 "$PIN"
  info "pinned CC Root CA (SHA-256): $fp"
}

cmd_csr() {
  install -d -m 0700 secrets
  install -d -m 0755 requests
  info "new key pair (ECDSA P-384) and CSR for $CN"
  ( umask 077; openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$NEWKEY" )
  openssl req -new -key "$NEWKEY" -sha384 -subj "/CN=$CN" -out "$CSR"
  chmod 0644 "$CSR"
  echo "CSR: $(pwd)/$CSR  (the key stays in $NEWKEY)"
  echo "Sign it on the CA VM (see README, 'Certificates'):"
  echo "  sudo make pki-issue NAME=nginx TYPE=server CSR=/tmp/nginx.csr CN=$CN SAN='dns:$CN'"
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

  info "installing the certificate of $CN and the CC chain"
  install -d -m 0755 "$NGX" "$APP"
  install -m 0644 "$cert" "$NGX/cert.pem"
  install -m 0644 "$ca" "$NGX/ca.pem"
  install -m 0644 "$ca" "$APP/ca.pem"
  if [ "$key" = "$NEWKEY" ]; then
    # Docker Compose (non-swarm) bind-mounts the secret file: it must be readable by
    # the nginx user in the container. secrets/ itself is 0700 (root only on the VM).
    mv "$NEWKEY" "$KEY"; chmod 0644 "$KEY"
  fi
  rm -f "$CSR"
  [ -s "$APP/crls.pem" ] || cmd_crl_fetch || echo "WARNING: no CRLs yet (scripts/tls.sh crl): the app cannot reach ORG-DB until then"
  reseal_and_reload nginx app
  cmd_status
}

# Downloads, verifies and installs the CRLs; returns 1 without changing anything on failure.
cmd_crl_fetch() {
  [ -s "$APP/ca.pem" ] || { echo "no CC chain installed yet (scripts/tls.sh install)" >&2; return 1; }
  local tmp u n=0 f next
  tmp=$(mktemp -d)
  root_of "$APP/ca.pem" "$tmp" || { rm -rf "$tmp"; return 1; }
  [ "$(fp_of_cert "$tmp/root.pem")" = "$(cat "$PIN" 2>/dev/null)" ] || { echo "installed chain is not the pinned root" >&2; rm -rf "$tmp"; return 1; }
  for u in "${CRL_URLS[@]}"; do
    n=$((n + 1)); f=$tmp/crl$n
    if ! curl -fsS --max-time 10 -o "$f.raw" "$u"; then echo "cannot download $u" >&2; rm -rf "$tmp"; return 1; fi
    openssl crl -in "$f.raw" -out "$f.pem" 2>/dev/null || openssl crl -inform DER -in "$f.raw" -out "$f.pem" 2>/dev/null \
      || { echo "not a CRL: $u" >&2; rm -rf "$tmp"; return 1; }
    # Signature of the CRL checked against the pinned chain (a forged CRL is refused).
    openssl crl -in "$f.pem" -noout -CAfile "$APP/ca.pem" 2>&1 | grep -q 'verify OK' \
      || { echo "CRL signature does not verify against the CC chain: $u" >&2; rm -rf "$tmp"; return 1; }
    next=$(openssl crl -in "$f.pem" -noout -nextupdate | cut -d= -f2)
    [ "$(date -d "$next" +%s)" -gt "$(date +%s)" ] || { echo "CRL expired ($next): $u" >&2; rm -rf "$tmp"; return 1; }
  done
  install -d -m 0755 "$APP"
  if [ -s "$APP/crls.pem" ] && cmp -s <(cat "$tmp"/crl*.pem) "$APP/crls.pem"; then
    rm -rf "$tmp"; echo "CRLs unchanged"; return 2
  fi
  cat "$tmp"/crl*.pem > "$APP/crls.pem"; chmod 0644 "$APP/crls.pem"
  rm -rf "$tmp"
  info "CRLs installed: $APP/crls.pem"
}

cmd_crl() {
  local rc=0
  cmd_crl_fetch || rc=$?
  case $rc in
    0) reseal_and_reload app ;;
    2) ;;                                               # unchanged: nothing to do
    *) die "CRLs not updated (the previous ones are kept)" ;;
  esac
}

cmd_status() {
  local why
  if [ -s "$PIN" ]; then echo "pinned CC Root CA (SHA-256): $(cat "$PIN")"; else echo "pinned CC Root CA: NONE"; fi
  if [ -s "$NGX/cert.pem" ]; then
    openssl x509 -in "$NGX/cert.pem" -noout -subject -issuer -enddate -ext subjectAltName | sed 's/^/  /'
    if why=$(check_chain "$NGX/cert.pem" "$NGX/ca.pem"); then echo "  -> valid, chains to the pinned CC Root CA"; else echo "  -> NOT valid: $why"; fi
  else
    echo "nginx certificate: none yet (scripts/tls.sh csr, then install)"
  fi
  if [ -s "$APP/crls.pem" ]; then
    echo "app CRLs ($APP/crls.pem):"
    local k
    for k in 1 2; do
      awk -v k="$k" '/BEGIN X509 CRL/{n++} n==k' "$APP/crls.pem" \
        | openssl crl -noout -issuer -nextupdate 2>/dev/null | paste -sd' ' - | sed 's/^/  /'
    done
  else
    echo "app CRLs: none (scripts/tls.sh crl)"
  fi
}

case ${1:-} in
  pin)     shift; cmd_pin "$@" ;;
  csr)     cmd_csr ;;
  install) shift; cmd_install "$@" ;;
  crl)     cmd_crl ;;
  status)  cmd_status ;;
  *) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
