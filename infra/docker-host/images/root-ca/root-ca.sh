#!/bin/bash
# Offline CC Root CA. Each command is one "ceremony" step.
#
#   init                  create the SoftHSM2 token, the root key pair (EC P-384,
#                         generated inside the token) and the self-signed root
#                         certificate; writes /ceremony/cc-root-ca.pem
#   sign-issuing <csr>    sign the Issuing CA request; writes /ceremony/cc-issuing-ca.pem
#   revoke <cert> [reason]  revoke a certificate issued by the root
#   gencrl                issue a new root CRL; writes /ceremony/cc-root-ca.crl
#   status                token objects, root certificate and certificate database
#
# /ceremony is the only exchange directory with the host. The root state
# (index.txt, serial, crlnumber, issued certificates) is protected by an
# HMAC-SHA3-256 (STATE.hmac) that is checked before and updated after every command.
set -euo pipefail

LIB=/usr/lib/softhsm/libsofthsm2.so
TOKEN=cc-root
KEY_LABEL=cc-root-key
KEY_URI="pkcs11:token=${TOKEN};object=${KEY_LABEL};type=private"
DIR=/var/lib/root-ca
OUT=/ceremony
HMAC="/opt/integrity/hmac-sha3-256.sh"
IKEY=/run/secrets/integrity_key

pin()    { cat /run/secrets/softhsm_user_pin; }

# Runtime copy of the (integrity-checked) OpenSSL configuration with the token PIN.
umask 077
sed "s#__PIN__#$(pin)#" /etc/root-ca/openssl.cnf > /tmp/openssl.cnf
export OPENSSL_CONF=/tmp/openssl.cnf
so_pin() { cat /run/secrets/softhsm_so_pin; }
p11()    { pkcs11-tool --module "$LIB" --token-label "$TOKEN" "$@"; }

# openssl with the root key in SoftHSM2. With pkcs11-provider 1.0 + OpenSSL 3.5,
# openssl sometimes crashes (SIGSEGV, exit 139) while unloading the PKCS#11
# module (C_Finalize), after the output has been written. Only that exit code is
# tolerated, and every caller verifies its output cryptographically afterwards.
p11ssl() {
  local rc
  set +e
  openssl "$@"
  rc=$?
  set -e
  if [ "$rc" -eq 139 ]; then
    echo "note: openssl crashed while unloading the PKCS#11 module; checking the output" >&2
    rc=0
  fi
  return "$rc"
}

state_files() { for f in index.txt index.txt.attr serial crlnumber cc-root-ca.pem; do [ -f "$DIR/$f" ] && cat "$DIR/$f"; done; ls "$DIR/certs" 2>/dev/null; }
state_seal()  { state_files | sh "$HMAC" "$IKEY" > "$DIR/STATE.hmac"; }
state_check() {
  [ -f "$DIR/STATE.hmac" ] || return 0
  if [ "$(state_files | sh "$HMAC" "$IKEY")" != "$(cat "$DIR/STATE.hmac")" ]; then
    echo "INTEGRITY FAIL root CA database ($DIR) was modified outside a ceremony" >&2
    exit 1
  fi
  echo "INTEGRITY OK root CA database"
}

cmd_init() {
  if softhsm2-util --show-slots 2>/dev/null | grep -q "Label: *${TOKEN}\b"; then
    echo "token ${TOKEN} already exists: nothing to do"
    return 0
  fi
  softhsm2-util --init-token --free --label "$TOKEN" --so-pin "$(so_pin)" --pin "$(pin)"

  # Key pair generated inside the token: sensitive and non-extractable.
  p11 --login --pin "$(pin)" --keypairgen --key-type EC:secp384r1 \
      --label "$KEY_LABEL" --id 01 --usage-sign

  install -d -m 0700 "$DIR/certs"
  : > "$DIR/index.txt"
  echo "unique_subject = no" > "$DIR/index.txt.attr"
  openssl rand -hex 16 > "$DIR/serial"      # random 128-bit serial numbers
  echo 01 > "$DIR/crlnumber"

  p11ssl req -new -x509 -key "$KEY_URI" -sha384 -days 7300 \
      -extensions v3_root -out "$DIR/cc-root-ca.pem"
  openssl verify -CAfile "$DIR/cc-root-ca.pem" "$DIR/cc-root-ca.pem"
  state_seal
  cp "$DIR/cc-root-ca.pem" "$OUT/cc-root-ca.pem"
  cmd_gencrl
  echo "Root CA created:"
  openssl x509 -in "$DIR/cc-root-ca.pem" -noout -subject -dates -fingerprint -sha256
}

cmd_sign_issuing() {
  local csr=${1:?usage: sign-issuing <csr file in /ceremony>}
  state_check
  openssl req -in "$OUT/$csr" -noout -verify >/dev/null
  rm -f "$OUT/cc-issuing-ca.pem"
  p11ssl ca -batch -notext -keyfile "$KEY_URI" -extensions v3_issuing -days 1825 \
      -in "$OUT/$csr" -out "$OUT/cc-issuing-ca.pem"
  openssl verify -CAfile "$DIR/cc-root-ca.pem" "$OUT/cc-issuing-ca.pem"
  state_seal
  openssl x509 -in "$OUT/cc-issuing-ca.pem" -noout -subject -issuer -dates -serial
}

cmd_revoke() {
  local cert=${1:?usage: revoke <cert file in /ceremony> [reason]} reason=${2:-cessationOfOperation}
  state_check
  local serial
  serial=$(openssl x509 -in "$OUT/$cert" -noout -serial | cut -d= -f2)
  p11ssl ca -keyfile "$KEY_URI" -revoke "$OUT/$cert" -crl_reason "$reason"
  grep -q "^R.*[[:space:]]${serial}[[:space:]]" "$DIR/index.txt" \
    || { echo "revocation of $serial not recorded" >&2; exit 1; }
  state_seal
  cmd_gencrl
}

cmd_gencrl() {
  state_check
  rm -f "$OUT/cc-root-ca.crl"
  p11ssl ca -gencrl -keyfile "$KEY_URI" -out "$OUT/cc-root-ca.crl"
  openssl crl -in "$OUT/cc-root-ca.crl" -CAfile "$DIR/cc-root-ca.pem" -noout 2>&1 | grep -q '^verify OK' \
    || { echo "root CRL signature does not verify" >&2; exit 1; }
  echo "root CRL signature verified"
  state_seal
  openssl crl -in "$OUT/cc-root-ca.crl" -noout -issuer -lastupdate -nextupdate -crlnumber
}

cmd_status() {
  state_check || true
  p11 --list-objects 2>/dev/null || echo "no token yet"
  [ -f "$DIR/cc-root-ca.pem" ] && openssl x509 -in "$DIR/cc-root-ca.pem" -noout -subject -dates
  echo "--- index.txt"; cat "$DIR/index.txt" 2>/dev/null || true
}

case "${1:-status}" in
  init)         cmd_init ;;
  sign-issuing) shift; cmd_sign_issuing "$@" ;;
  revoke)       shift; cmd_revoke "$@" ;;
  gencrl)       cmd_gencrl ;;
  status)       cmd_status ;;
  *) echo "usage: root-ca {init|sign-issuing <csr>|revoke <cert> [reason]|gencrl|status}" >&2; exit 2 ;;
esac
