#!/bin/bash
# Internal VM (Internal zone, 10.30.0.10): ORG-DB (PostgreSQL 17) and OpenSSH,
# both native on Debian trixie, with the host firewall (nftables).
#
#   sudo ./provision.sh                 first installation (safe to run again)
#   sudo ./provision.sh config          re-install the configuration + manifests and
#                                       restart the services (after an intended change)
#   sudo ADMIN_PUBKEY=/path/admin.pub ./provision.sh   also register the admin's Ed25519
#                                       public key (certified later by ./ssh-ca.sh request)
#
# Run it from the VM console: it replaces sshd_config and the host firewall.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
COMMON=$HERE/../common/integrity
SECRETS=/etc/cc/secrets
info() { printf '\033[36m==>\033[0m %s\n' "$*"; }

install_config() {
  info "host firewall (nftables)"
  sh "$COMMON/vm-install.sh" host "$HERE/services/host" nftables.service
  systemctl enable nftables >/dev/null
  systemctl restart nftables

  info "ORG-DB configuration"
  sh "$COMMON/vm-install.sh" db "$HERE/services/db" postgresql@17-main.service
  # network.conf (listen_addresses + ssl): without a certificate of the CC PKI,
  # PostgreSQL listens only on the Unix socket (no TCP, no self-signed certificate).
  # ./tls.sh pin + ./tls.sh request switch it to 10.30.0.10 with TLS.
  "$HERE/tls.sh" init
  systemctl restart postgresql@17-main

  info "OpenSSH configuration (certificates only, 5 sessions, PermitOpen)"
  # /etc/ssh/cc: trusted CA, principals, KRL (ssh-ca.sh), needed by sshd_config.
  "$HERE/ssh-ca.sh" init
  sh "$COMMON/vm-install.sh" ssh "$HERE/services/ssh" ssh.service
  sshd -t
  systemctl restart ssh

  info "rsyslog: security logs to the Firewall VM (RELP over TLS 1.3)"
  # Certificate of the log channel: ../common/logging/log-tls.sh (pin + request).
  # Until then the messages wait in the disk queue of the forwarding action.
  "$HERE/../common/logging/log-tls.sh" init
  sh "$COMMON/vm-install.sh" rsyslog "$HERE/services/rsyslog" rsyslog.service
  # Until the log certificate is installed (log-tls.sh, INSTALL.md step 8),
  # rsyslogd -N1 reports its TLS files in /etc/cc/log-tls as missing: only that
  # error is tolerated (rsyslog runs, the RELP channel starts after the install).
  local rs_out
  if ! rs_out=$(rsyslogd -N1 2>&1); then
    if grep 'error' <<<"$rs_out" | grep -qv "/etc/cc/log-tls/.* couldn't be accessed"; then
      echo "$rs_out" >&2; exit 1
    fi
    echo "rsyslog: no log certificate yet, the RELP channel starts after log-tls.sh install (step 8)"
  fi
  systemctl restart rsyslog
}

if [ "${1:-}" = config ]; then
  install_config
  exit 0
fi

# --- Packages ---------------------------------------------------------------
info "packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
# libpam-systemd: SSH sessions registered in systemd-logind (counted by cc-ssh-maxsessions)
# rsyslog-relp: forwarding of the logs to the Firewall VM (Fail2ban)
apt-get install -y -q --no-install-recommends postgresql-17 openssh-server libpam-systemd nftables openssl \
  rsyslog rsyslog-relp

# --- Names ------------------------------------------------------------------
grep -q 'pki.cc.local' /etc/hosts || echo '10.10.0.10  pki.cc.local' >> /etc/hosts
grep -q 'db.cc.local'  /etc/hosts || echo '10.30.0.10  db.cc.local'  >> /etc/hosts
grep -q 'log.cc.local' /etc/hosts || echo '10.30.0.1   log.cc.local' >> /etc/hosts   # Firewall VM (log server)

# --- Secrets (root only) ----------------------------------------------------
install -d -m 0700 "$SECRETS"
for s in db_app_rw_password db_app_ro_password; do
  if [ ! -s "$SECRETS/$s" ]; then
    ( umask 077; openssl rand -base64 48 | tr -d '/+=\n' | cut -c1-40 > "$SECRETS/$s" )
    echo "created  $SECRETS/$s"
  fi
done

# --- SSH: Ed25519 host key only, administrator account ----------------------
[ -s /etc/ssh/ssh_host_ed25519_key ] || ssh-keygen -q -t ed25519 -N '' -C cc-internal-vm -f /etc/ssh/ssh_host_ed25519_key
rm -f /etc/ssh/ssh_host_rsa_key* /etc/ssh/ssh_host_ecdsa_key*
if ! id admin >/dev/null 2>&1; then
  useradd --create-home --shell /bin/bash admin
  passwd -l admin >/dev/null
fi
# The administrator is not in the postgres group: the database files
# (/var/lib/postgresql, 0700 postgres) are not readable from an SSH session.
# Keys in ~/.ssh are not used (AuthorizedKeysFile is root-owned, /etc/ssh/cc).
rm -f ~admin/.ssh/authorized_keys

# --- Configuration + integrity ---------------------------------------------
install_config
if [ -n "${ADMIN_PUBKEY:-}" ]; then
  info "administrator key (certified by the SSH CA with ./ssh-ca.sh request)"
  "$HERE/ssh-ca.sh" admin-key "$ADMIN_PUBKEY"
fi

# --- ORG-DB: database, roles and table --------------------------------------
info "ORG-DB: database org, roles app_rw / app_ro"
chmod 700 /var/lib/postgresql/17/main
# The passwords go through stdin (not psql -v), so they never appear in `ps`.
{ printf '\\set rw_pw %s\n\\set ro_pw %s\n' "$(cat "$SECRETS/db_app_rw_password")" "$(cat "$SECRETS/db_app_ro_password")"
  cat "$HERE/services/db/setup.sql"; } | runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1

info "Internal VM ready"
grep -q "^listen_addresses = '10.30.0.10'" /etc/cc/tls/db/network.conf \
  || echo "NEXT: ORG-DB listens only on the Unix socket (no TCP) until it has a CC certificate. Once the CA VM is ready:
      sudo ./tls.sh pin <SHA-256 of the CC Root CA, read on the CA VM console>
      sudo ./tls.sh request"
[ -s /etc/ssh/cc/user_ca.pub ] \
  || echo "NEXT: SSH accepts only certificates of the CC SSH CA. Once 'make ssh-ca' ran on the CA VM:
      sudo ./ssh-ca.sh pin SHA256:<SSH user CA fingerprint, read on the CA VM console>
      sudo ./ssh-ca.sh request"
[ -s /etc/cc/log-tls/cert.pem ] \
  || echo "NEXT: the logs reach the Firewall VM (Fail2ban) once the log channel has its certificate:
      sudo ../common/logging/log-tls.sh pin <SHA-256 of the CC Root CA>
      sudo ../common/logging/log-tls.sh request"
echo "Copy $SECRETS/db_app_rw_password and db_app_ro_password to dmz-vm/secrets/ on the DMZ VM (the app's Docker secrets)."
ip -4 -brief addr | grep -q '10.30.0.10/24' || echo "WARNING: 10.30.0.10/24 is not configured (gateway 10.30.0.1, the Firewall VM)"
