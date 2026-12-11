#!/bin/bash
# SSH CA: OpenSSH certificates for the administrators (user certificates) and for
# the SSH server of the Internal VM (host certificate). OpenSSH does not use X.509,
# so this CA is independent of EJBCA, as planned in Assignment #1; it lives on the
# same VM, with the same protections (root-only keys, sealed records).
#
#   pki/ssh-ca.sh init                                       create the two CA keys (once)
#   pki/ssh-ca.sh sign-user KEY ID PRINCIPALS [VALIDITY]     user certificate (default +30d)
#   pki/ssh-ca.sh sign-host KEY ID NAMES [VALIDITY]          host certificate (default +365d)
#   pki/ssh-ca.sh revoke SERIAL                              revoke + new KRL
#   pki/ssh-ca.sh list                                       issued certificates
#   pki/ssh-ca.sh verify                                     integrity of the CA records
#
# Usually through make: make ssh-ca, make ssh-sign-user, make ssh-sign-host,
# make ssh-revoke, make ssh-list (see `make help`).
#
# Files:
#   secrets/ssh-ca/{user_ca,host_ca}     private keys, Ed25519, root 0600 (dir 0700)
#   pki/trust/ssh_user_ca.pub            trusted by sshd (TrustedUserCAKeys)
#   pki/trust/ssh_host_ca.pub            trusted by the clients (@cert-authority)
#   pki/trust/ssh_revoked.krl            Key Revocation List (sshd RevokedKeys)
#   pki/issued/ssh/<id>-cert.pub         issued certificates
#   pki/state/ssh-ca.index, .serial      record of every certificate (serial, type,
#                                        id, principals, validity, key, status)
# The private keys, public keys, index, serial and KRL are sealed with
# HMAC-SHA3-256 (/etc/cc/integrity/ssh-ca.{key,MANIFEST}); every command that
# changes them checks the seal first and refuses to sign on a mismatch.
. "$(dirname "$0")/lib.sh"

SSHCA=secrets/ssh-ca
USER_CA=$SSHCA/user_ca
HOST_CA=$SSHCA/host_ca
ISSUED=pki/issued/ssh
INDEX=$STATE/ssh-ca.index
SERIAL=$STATE/ssh-ca.serial
KRL=$TRUST/ssh_revoked.krl
INTEGRITY=/opt/integrity/integrity.sh
IKEY=/etc/cc/integrity/ssh-ca.key
IMANIFEST=/etc/cc/integrity/ssh-ca.MANIFEST

# Names and principals: letters, digits, '.', '_', '-' (no spaces or shell syntax).
valid_name() { [[ $1 =~ ^[A-Za-z0-9._-]{1,64}$ ]]; }
fp()         { ssh-keygen -l -E sha256 -f "$1" | awk '{print $2}'; }

seal() {
  [ -x "$INTEGRITY" ] || die "$INTEGRITY missing: run ./provision.sh first"
  install -d -m 0700 /etc/cc/integrity
  [ -s "$IKEY" ] || ( umask 077; openssl rand -hex 32 > "$IKEY" )
  local list f
  list=$(mktemp)
  for f in "$USER_CA" "$USER_CA.pub" "$HOST_CA" "$HOST_CA.pub" "$INDEX" "$SERIAL" "$KRL" \
           "$TRUST/ssh_user_ca.pub" "$TRUST/ssh_host_ca.pub"; do
    [ -e "$f" ] && printf '%s %s\n' "$f" "$HOST_DIR/$f" >> "$list"
  done
  sh "$INTEGRITY" generate "$IKEY" "$list" "$HOST_DIR" "$IMANIFEST" >/dev/null
  rm -f "$list"
  chmod 600 "$IMANIFEST"
  systemctl enable --now cc-integrity@ssh-ca.timer >/dev/null 2>&1 || true   # check every 60 s
}

check_seal() {
  [ -s "$IMANIFEST" ] || die "SSH CA not initialised: make ssh-ca"
  sh "$INTEGRITY" verify "$IMANIFEST" "$IKEY" >/dev/null 2>&1 \
    || { sh "$INTEGRITY" verify "$IMANIFEST" "$IKEY" || true; die "SSH CA records were modified outside ssh-ca.sh: not signing"; }
}

# KRL from every revoked serial of the index, one section per CA.
write_krl() {
  local tmp u h
  tmp=$(mktemp -d)
  u=$tmp/user; h=$tmp/host; : > "$u"; : > "$h"
  awk -F'\t' '$8 == "revoked" && $2 == "user" {print "serial: " $1}' "$INDEX" >> "$u"
  awk -F'\t' '$8 == "revoked" && $2 == "host" {print "serial: " $1}' "$INDEX" >> "$h"
  ssh-keygen -q -k -f "$tmp/krl" -s "$USER_CA.pub" "$u"
  ssh-keygen -q -k -u -f "$tmp/krl" -s "$HOST_CA.pub" "$h"
  install -m 0644 "$tmp/krl" "$KRL"
  rm -rf "$tmp"
}

cmd_init() {
  install -d -m 0700 "$SSHCA"
  install -d -m 0755 "$ISSUED"
  local k
  for k in "$USER_CA" "$HOST_CA"; do
    if [ ! -s "$k" ]; then
      ssh-keygen -q -t ed25519 -N '' -C "CC Lab SSH $(basename "$k" | tr _ ' ')" -f "$k"
      info "created $k"
    fi
    chmod 600 "$k"
  done
  install -m 0644 "$USER_CA.pub" "$TRUST/ssh_user_ca.pub"
  install -m 0644 "$HOST_CA.pub" "$TRUST/ssh_host_ca.pub"
  [ -s "$SERIAL" ] || echo 0 > "$SERIAL"
  [ -e "$INDEX" ] || : > "$INDEX"
  if [ -s "$IMANIFEST" ]; then check_seal; fi
  write_krl
  seal
  echo
  echo "SSH user CA (type this on the Internal VM console: sudo ./ssh-ca.sh pin <value>):"
  echo "  $(fp "$USER_CA.pub")"
  echo "SSH host CA (check it on the administrator's computer, ../INSTALL.md step 9):"
  echo "  $(fp "$HOST_CA.pub")"
}

# sign TYPE KEY ID NAMES VALIDITY
sign() {
  local type=$1 key=$2 id=$3 names=$4 validity=$5 ca opts n serial tmp out
  check_seal
  [ -r "$key" ] || die "no public key: $key"
  valid_name "$id" || die "bad ID: $id"
  for n in ${names//,/ }; do valid_name "$n" || die "bad principal / name: $n"; done
  ssh-keygen -l -f "$key" >/dev/null 2>&1 || die "$key is not an OpenSSH public key"
  [[ $(awk '{print $1}' "$key") == ssh-ed25519 ]] || die "only Ed25519 keys are certified (the server accepts only ssh-ed25519)"
  # Never certify a CA key (it would make the CA key usable as a login key).
  for ca in "$USER_CA.pub" "$HOST_CA.pub"; do
    [ "$(fp "$key")" != "$(fp "$ca")" ] || die "refusing to certify a CA key"
  done

  serial=$(( $(cat "$SERIAL") + 1 ))
  tmp=$(mktemp -d)
  cp "$key" "$tmp/key.pub"
  if [ "$type" = user ]; then
    # Only what an administrator needs: a terminal and local forwarding (-L, -J,
    # limited by PermitOpen on the server). No agent / X11 forwarding, no ~/.ssh/rc.
    ca=$USER_CA; opts=(-O clear -O permit-pty -O permit-port-forwarding)
  else
    ca=$HOST_CA; opts=(-h)
  fi
  ssh-keygen -q -s "$ca" -I "$id" -n "$names" -V "$validity" -z "$serial" "${opts[@]}" "$tmp/key.pub"
  out=$ISSUED/$id-cert.pub
  install -m 0644 "$tmp/key.pub" "$ISSUED/$id.pub"
  install -m 0644 "$tmp/key-cert.pub" "$out"
  rm -rf "$tmp"

  local valid
  valid=$(ssh-keygen -L -f "$out" | sed -n 's/^ *Valid: //p')
  echo "$serial" > "$SERIAL"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$serial" "$type" "$id" "$names" "$valid" \
    "$(fp "$key")" "$(date -u +%FT%TZ)" valid >> "$INDEX"
  seal
  info "$type certificate $out (serial $serial)"
  ssh-keygen -L -f "$out" | sed -n '2,12p'
}

cmd_revoke() {
  local serial=${1:?usage: ssh-ca.sh revoke SERIAL}
  [[ $serial =~ ^[0-9]+$ ]] || die "bad serial: $serial"
  check_seal
  awk -F'\t' -v s="$serial" '$1 == s' "$INDEX" | grep -q . || die "no certificate with serial $serial"
  local tmp
  tmp=$(mktemp)
  awk -F'\t' -v OFS='\t' -v s="$serial" '$1 == s {$8 = "revoked"} {print}' "$INDEX" > "$tmp"
  cat "$tmp" > "$INDEX"; rm -f "$tmp"
  write_krl
  seal
  info "serial $serial revoked; new KRL $KRL"
  ssh-keygen -Q -l -f "$KRL" | grep -v '^#' | grep -v '^$' || true
  echo "Install it on the Internal VM: sudo ./ssh-ca.sh krl"
}

cmd_list() {
  check_seal
  printf 'SERIAL\tTYPE\tID\tPRINCIPALS\tVALID\tSTATUS\n'
  awk -F'\t' -v OFS='\t' '{print $1, $2, $3, $4, $5, $8}' "$INDEX"
}

case "${1:-}" in
  init)      cmd_init ;;
  sign-user) shift; [ $# -ge 3 ] || die "usage: sign-user KEY ID PRINCIPALS [VALIDITY]"; sign user "$1" "$2" "$3" "${4:--5m:+30d}" ;;
  sign-host) shift; [ $# -ge 3 ] || die "usage: sign-host KEY ID NAMES [VALIDITY]";      sign host "$1" "$2" "$3" "${4:--5m:+365d}" ;;
  revoke)    shift; cmd_revoke "$@" ;;
  list)      cmd_list ;;
  verify)    check_seal; info "SSH CA records: integrity OK" ;;
  *) sed -n '2,/^\. /p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
