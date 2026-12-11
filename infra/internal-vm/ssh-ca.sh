#!/bin/bash
# OpenSSH certificates of the SSH server of the Internal VM, issued by the CC SSH
# CA (CA VM, pki/ssh-ca.sh). Run on the Internal VM, as root (from the console).
#
#   sudo ./ssh-ca.sh pin SHA256:...           once: fingerprint of the SSH user CA, read on
#                                             the CA VM console (make ssh-ca prints it)
#   sudo ./ssh-ca.sh request [cc@10.10.0.10]  host certificate of this server + certificate
#                                             of the admin key, signed on the CA VM over SSH
#                                             (flow 7); checked, installed, sshd reloaded
#   sudo ./ssh-ca.sh krl [cc@10.10.0.10]      fetch and install the current KRL (revocations)
#   sudo ./ssh-ca.sh admin-key FILE           Ed25519 public key of the administrator
#                                             (provision.sh with ADMIN_PUBKEY)
#   sudo ./ssh-ca.sh bootstrap on|off         the admin key may only print its certificate
#   sudo ./ssh-ca.sh status                   pin, CAs, certificates, KRL, sessions
#   sudo ./ssh-ca.sh init                     files that sshd_config needs (provision.sh)
#
# Login policy (sshd_config): only user certificates signed by the pinned user CA,
# with the principal of the account (/etc/ssh/cc/principals/<user>), valid now and
# not in the KRL. The private keys never come here: only public keys go to the CA.
#
# Bootstrap: an administrator gets the certificate on the computer it logs in from
# with the same key, through a "restrict,command=cat <certificate>" entry: that key
# can print its own (public) certificate and nothing else (no shell, no forwarding):
#   ssh -i ~/.ssh/cc_admin admin@<firewall-wan-ip> > ~/.ssh/cc_admin-cert.pub.new
# The entry expires after 24 h; `bootstrap off` removes it at once (renewals: on again).
# While it exists, a client that offers the plain key before the certificate gets
# the certificate printed instead of a session: use CertificateFile (INSTALL step 8).
#
# Files (/etc/ssh/cc, root 0755; every file root, read-only for the users):
#   user_ca.pub          trusted user CA (TrustedUserCAKeys), must match the pin
#   host_ca.pub          host CA, for the clients (@cert-authority)
#   revoked.krl          Key Revocation List of the CC SSH CA (RevokedKeys)
#   principals/admin     "admin": principal a certificate needs for the account admin
#   keys/admin.pub       the administrator's public key (what the CA certifies)
#   authorized_keys/admin  bootstrap entry only (AuthorizedKeysFile)
#   certs/admin-cert.pub   the administrator's certificate (delivered by the bootstrap)
#   /etc/ssh/ssh_host_ed25519_key-cert.pub   host certificate (HostCertificate)
#   /etc/cc/ssh-user-ca.sha256               the pin
# Covered by their own HMAC-SHA3-256 manifest (service "ssh-ca"): checked before
# sshd starts and every 60 s.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }

D=/etc/ssh/cc
USER=admin
HOSTKEY=/etc/ssh/ssh_host_ed25519_key
HOSTCERT=$HOSTKEY-cert.pub
HOST_ID=internal-vm
HOST_NAMES=ssh.cc.local,10.30.0.10
PIN=/etc/cc/ssh-user-ca.sha256
INTEGRITY=/opt/integrity/integrity.sh
IKEY=/etc/cc/integrity/ssh-ca.key
IMANIFEST=/etc/cc/integrity/ssh-ca.MANIFEST

info() { printf '\033[36m==>\033[0m %s\n' "$*"; }
die()  { printf '\033[31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

fp()        { ssh-keygen -l -E sha256 -f "$1" 2>/dev/null | awk '{print $2}'; }
cert_info() { ssh-keygen -L -f "$1" 2>/dev/null; }
cert_type() { cert_info "$1" | sed -n 's/^ *Type: [^ ]* \(user\|host\) certificate$/\1/p'; }
cert_key()  { cert_info "$1" | sed -n 's/^ *Public key: [^ ]* \(SHA256:[^ ]*\).*/\1/p'; }
cert_ca()   { cert_info "$1" | sed -n 's/^ *Signing CA: [^ ]* \(SHA256:[^ ]*\).*/\1/p'; }
cert_principals() { cert_info "$1" | sed -n '/^ *Principals:/,/^ *Critical Options:/p' | sed '1d;$d' | tr -d ' '; }
cert_valid() {   # valid now? ("from X to Y", local time, or "forever")
  local v from to now
  v=$(cert_info "$1" | sed -n 's/^ *Valid: //p')
  [ "$v" = forever ] && return 0
  from=$(sed -n 's/^from \([^ ]*\) to .*/\1/p' <<<"$v"); to=$(sed -n 's/.* to \([^ ]*\)$/\1/p' <<<"$v")
  now=$(date +%Y-%m-%dT%H:%M:%S)
  [[ -n $from && -n $to && ! $now < $from && $now < $to ]]
}
not_revoked() { ssh-keygen -Q -f "$D/revoked.krl" "$1" >/dev/null 2>&1; }

seal() {
  [ -x "$INTEGRITY" ] || die "$INTEGRITY missing: run ./provision.sh first"
  install -d -m 0700 /etc/cc/integrity
  [ -s "$IKEY" ] || ( umask 077; openssl rand -hex 32 > "$IKEY" )
  local list f
  list=$(mktemp)
  for f in "$D"/user_ca.pub "$D"/host_ca.pub "$D"/revoked.krl "$D"/principals/* "$D"/keys/* \
           "$D"/authorized_keys/* "$D"/certs/* "$HOSTCERT" "$PIN"; do
    [ -f "$f" ] && printf '%s %s\n' "${f#/}" "$f" >> "$list"
  done
  sh "$INTEGRITY" generate "$IKEY" "$list" / "$IMANIFEST" >/dev/null
  rm -f "$list"
  chmod 600 "$IMANIFEST"
  local d=/etc/systemd/system/ssh.service.d
  install -d -m 0755 "$d"
  cat > "$d/cc-integrity-ssh-ca.conf" <<EOF
# Integrity of the trusted CA, principals, KRL and certificates (ssh-ca.sh):
# sshd refuses to start on a mismatch.
[Service]
ExecStartPre=+$INTEGRITY verify $IMANIFEST $IKEY
EOF
  systemctl daemon-reload
  systemctl enable --now cc-integrity@ssh-ca.timer >/dev/null 2>&1 || true
}

reload_sshd() {
  sshd -t || die "sshd -t failed: sshd not reloaded"
  if systemctl is-active -q ssh; then systemctl reload ssh; else systemctl restart ssh; fi
}

cmd_init() {
  install -d -m 0755 "$D" "$D/principals" "$D/keys" "$D/authorized_keys" "$D/certs"
  echo "$USER" > "$D/principals/$USER"
  [ -e "$D/user_ca.pub" ] || : > "$D/user_ca.pub"        # no CA trusted yet: no login
  [ -e "$D/authorized_keys/$USER" ] || : > "$D/authorized_keys/$USER"
  # sshd refuses every key if the RevokedKeys file is missing: start with an empty KRL.
  [ -s "$D/revoked.krl" ] || ssh-keygen -q -k -f "$D/revoked.krl" /dev/null
  chown -R root:root "$D"; chmod -R go-w "$D"; chmod 0644 "$D"/*.pub "$D"/revoked.krl
  seal
}

cmd_pin() {
  [ $# -eq 1 ] || die "usage: $0 pin SHA256:<fingerprint of the SSH user CA>"
  local v=$1
  [[ $v == SHA256:* ]] || v="SHA256:$v"
  [[ $v =~ ^SHA256:[A-Za-z0-9+/]{43}$ ]] || die "not an OpenSSH SHA-256 fingerprint (SHA256: + 43 characters): $1"
  install -d -m 0755 /etc/cc
  echo "$v" > "$PIN"; chmod 0644 "$PIN"
  info "pinned SSH user CA: $v"
  seal
}

cmd_admin_key() {
  local f=${1:?usage: $0 admin-key FILE}
  [ -r "$f" ] || die "cannot read $f"
  [[ $(awk '{print $1}' "$f") == ssh-ed25519 ]] || die "$f: only Ed25519 keys (ssh-ed25519) are accepted"
  ssh-keygen -l -f "$f" >/dev/null 2>&1 || die "$f is not an OpenSSH public key"
  cmd_init >/dev/null
  awk '{print $1, $2, "'"$USER"'"}' "$f" > "$D/keys/$USER.pub"
  chmod 0644 "$D/keys/$USER.pub"
  info "admin key: $(fp "$D/keys/$USER.pub")"
  cmd_bootstrap on
}

cmd_bootstrap() {
  case ${1:-} in
    on)
      [ -s "$D/keys/$USER.pub" ] || die "no admin key: sudo ./ssh-ca.sh admin-key FILE"
      # Expires by itself after 24 h (expiry-time, UTC), even without "bootstrap off".
      local until
      until=$(date -u -d '+1 day' +%Y%m%d%H%MZ)
      printf 'restrict,expiry-time="%s",command="/usr/bin/cat %s" %s\n' "$until" "$D/certs/$USER-cert.pub" \
        "$(cat "$D/keys/$USER.pub")" > "$D/authorized_keys/$USER"
      info "bootstrap on until $until (UTC): the admin key can only print its certificate" ;;
    off)
      : > "$D/authorized_keys/$USER"
      info "bootstrap off: only certificates log in" ;;
    *) die "usage: $0 bootstrap on|off" ;;
  esac
  chmod 0644 "$D/authorized_keys/$USER"
  seal
  systemctl is-active -q ssh && reload_sshd || true
}

# install DIR: user_ca.pub host_ca.pub revoked.krl host-cert.pub admin-cert.pub
cmd_install() {
  local dir=${1:?usage: $0 install DIR}
  local u=$dir/user_ca.pub h=$dir/host_ca.pub k=$dir/revoked.krl hc=$dir/host-cert.pub ac=$dir/admin-cert.pub
  [ -s "$PIN" ] || die "pin the SSH user CA first: sudo ./ssh-ca.sh pin SHA256:..."
  [ -s "$D/keys/$USER.pub" ] || die "no admin key: sudo ./ssh-ca.sh admin-key FILE"
  local f; for f in "$u" "$h" "$k" "$hc" "$ac"; do [ -s "$f" ] || die "missing $f"; done

  # 1. The user CA must be the one whose fingerprint was typed from the CA VM console.
  [ "$(fp "$u")" = "$(cat "$PIN")" ] || die "user CA $(fp "$u") does not match the pin $(cat "$PIN"): refused"
  [ "$(fp "$h")" != "$(fp "$u")" ] || die "host CA and user CA are the same key: refused"
  ssh-keygen -Q -l -f "$k" >/dev/null 2>&1 || die "$k is not a KRL"
  # 2. Host certificate: for THIS host key, signed by the host CA, our names, valid now.
  [ "$(cert_type "$hc")" = host ] || die "$hc is not a host certificate"
  [ "$(cert_key "$hc")" = "$(fp "$HOSTKEY.pub")" ] || die "host certificate is for another key"
  [ "$(cert_ca "$hc")" = "$(fp "$h")" ] || die "host certificate is not signed by the host CA"
  for f in ${HOST_NAMES//,/ }; do cert_principals "$hc" | grep -qx "$f" || die "host certificate lacks the name $f"; done
  cert_valid "$hc" || die "host certificate is not valid now"
  # 3. Admin certificate: for the admin key, signed by the pinned user CA, principal admin.
  [ "$(cert_type "$ac")" = user ] || die "$ac is not a user certificate"
  [ "$(cert_key "$ac")" = "$(fp "$D/keys/$USER.pub")" ] || die "admin certificate is for another key"
  [ "$(cert_ca "$ac")" = "$(cat "$PIN")" ] || die "admin certificate is not signed by the pinned user CA"
  cert_principals "$ac" | grep -qx "$USER" || die "admin certificate lacks the principal $USER"
  cert_valid "$ac" || die "admin certificate is not valid now"
  ssh-keygen -Q -f "$k" "$hc" "$ac" >/dev/null 2>&1 || die "a certificate is revoked in the KRL"

  install -m 0644 "$u" "$D/user_ca.pub"
  install -m 0644 "$h" "$D/host_ca.pub"
  install -m 0644 "$k" "$D/revoked.krl"
  install -m 0644 "$hc" "$HOSTCERT"
  install -m 0644 "$ac" "$D/certs/$USER-cert.pub"
  seal
  reload_sshd
  info "installed: user CA $(fp "$u"), host certificate, admin certificate, KRL"
  cmd_status
}

ssh_opts=(-o ControlMaster=auto -o "ControlPath=/root/.ssh/cc-ca-%r@%h" -o ControlPersist=120)
remote=${CA_PROJECT:-CC_Project/infra/ca-vm}

cmd_request() {
  local ca=${1:-cc@10.10.0.10} tmp
  [ -s "$PIN" ] || die "pin the SSH user CA first: sudo ./ssh-ca.sh pin SHA256:... (make ssh-ca on the CA VM prints it)"
  [ -s "$D/keys/$USER.pub" ] || die "no admin key: sudo ./ssh-ca.sh admin-key FILE"
  install -d -m 0700 /root/.ssh
  tmp=$(mktemp -d)
  info "CA VM ($ca): sign the host key and the admin key (it may ask for the password of the user, then for sudo)"
  scp "${ssh_opts[@]}" "$HOSTKEY.pub" "$ca:/tmp/cc-ssh-host.pub"
  scp "${ssh_opts[@]}" "$D/keys/$USER.pub" "$ca:/tmp/cc-ssh-admin.pub"
  ssh "${ssh_opts[@]}" -t "$ca" "cd ~/$remote && sudo make -s ssh-sign-host KEY=/tmp/cc-ssh-host.pub ID=$HOST_ID NAMES=$HOST_NAMES \
    && sudo make -s ssh-sign-user KEY=/tmp/cc-ssh-admin.pub ID=$USER PRINCIPALS=$USER && rm -f /tmp/cc-ssh-host.pub /tmp/cc-ssh-admin.pub"
  scp "${ssh_opts[@]}" "$ca:$remote/pki/trust/ssh_user_ca.pub" "$tmp/user_ca.pub"
  scp "${ssh_opts[@]}" "$ca:$remote/pki/trust/ssh_host_ca.pub" "$tmp/host_ca.pub"
  scp "${ssh_opts[@]}" "$ca:$remote/pki/trust/ssh_revoked.krl" "$tmp/revoked.krl"
  scp "${ssh_opts[@]}" "$ca:$remote/pki/issued/ssh/$HOST_ID-cert.pub" "$tmp/host-cert.pub"
  scp "${ssh_opts[@]}" "$ca:$remote/pki/issued/ssh/$USER-cert.pub" "$tmp/admin-cert.pub"
  ssh "${ssh_opts[@]}" -O exit "$ca" 2>/dev/null || true
  # What came over SSH is checked (pin, keys, names, validity), never trusted as is.
  cmd_install "$tmp"
  rm -rf "$tmp"
}

cmd_krl() {
  local ca=${1:-cc@10.10.0.10} tmp
  install -d -m 0700 /root/.ssh
  tmp=$(mktemp -d)
  scp "${ssh_opts[@]}" "$ca:$remote/pki/trust/ssh_revoked.krl" "$tmp/revoked.krl"
  ssh "${ssh_opts[@]}" -O exit "$ca" 2>/dev/null || true
  ssh-keygen -Q -l -f "$tmp/revoked.krl" >/dev/null 2>&1 || die "not a KRL"
  install -m 0644 "$tmp/revoked.krl" "$D/revoked.krl"
  rm -rf "$tmp"
  seal
  reload_sshd
  info "KRL installed:"
  ssh-keygen -Q -l -f "$D/revoked.krl" | grep -v '^#' | grep -v '^$' | sed 's/^/  /' || true
  for f in "$HOSTCERT" "$D/certs/$USER-cert.pub"; do
    [ -s "$f" ] && ! not_revoked "$f" && echo "  WARNING: $f is now revoked: sudo ./ssh-ca.sh request"
  done
  return 0
}

cmd_status() {
  local f
  if [ -s "$PIN" ]; then echo "pinned SSH user CA: $(cat "$PIN")"; else echo "pinned SSH user CA: NONE (sudo ./ssh-ca.sh pin SHA256:...)"; fi
  if [ -s "$D/user_ca.pub" ]; then echo "trusted user CA:    $(fp "$D/user_ca.pub")"; else echo "trusted user CA:    none (no certificate can log in yet): sudo ./ssh-ca.sh request"; fi
  [ -s "$D/host_ca.pub" ] && echo "host CA (clients):  $(fp "$D/host_ca.pub")"
  for f in "$HOSTCERT" "$D/certs/$USER-cert.pub"; do
    if [ -s "$f" ]; then
      echo "$f:"
      cert_info "$f" | grep -E '^ *(Type|Key ID|Serial|Valid):' | sed 's/^ */  /'
      echo "  principals: $(cert_principals "$f" | paste -sd, -)"
      if ! cert_valid "$f"; then echo "  -> NOT valid now (expired?): sudo ./ssh-ca.sh request"
      elif ! not_revoked "$f"; then echo "  -> REVOKED (KRL)"
      else echo "  -> valid"; fi
    fi
  done
  echo "KRL: $(ssh-keygen -Q -l -f "$D/revoked.krl" 2>/dev/null | grep -cE '^(serial|key|id|hash)' || true) revocation entries"
  local exp now
  exp=$(sed -n 's/.*expiry-time="\([0-9]*\)Z".*/\1/p' "$D/authorized_keys/$USER" 2>/dev/null); now=$(date -u +%Y%m%d%H%M)
  if [ -n "$exp" ] && [[ $now < $exp ]]; then echo "bootstrap: on until ${exp}Z (the admin key can only print its certificate)"; else echo "bootstrap: off"; fi
  echo "open SSH sessions: $(loginctl list-sessions --no-legend 2>/dev/null | while read -r s _; do loginctl show-session "$s" -p Service -p State; done | grep -c 'Service=sshd' || true) (limit 5)"
}

case ${1:-} in
  init)      cmd_init ;;
  pin)       shift; cmd_pin "$@" ;;
  admin-key) shift; cmd_admin_key "$@" ;;
  bootstrap) shift; cmd_bootstrap "$@" ;;
  install)   shift; cmd_install "$@" ;;
  request)   shift; cmd_request "$@" ;;
  krl)       shift; cmd_krl "$@" ;;
  status)    cmd_status ;;
  *) sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
