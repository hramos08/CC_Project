#!/bin/bash
# CA VM (CA zone, 10.10.0.10): EJBCA (container, host network) + EJBCA-DB
# (native PostgreSQL 17 on 127.0.0.1) + host firewall (nftables). Debian trixie.
#
#   sudo ./provision.sh          first installation (safe to run again), then: sudo make pki-setup
#   sudo ./provision.sh config   re-install the native configuration + manifests and restart
#
# Run it from the VM console: it replaces the host firewall.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
COMMON=$HERE/../common/integrity
cd "$HERE"
info() { printf '\033[36m==>\033[0m %s\n' "$*"; }

install_config() {
  info "host firewall (nftables)"
  sh "$COMMON/vm-install.sh" host "$HERE/services/host" nftables.service
  systemctl enable nftables >/dev/null
  systemctl restart nftables

  info "EJBCA-DB configuration"
  sh "$COMMON/vm-install.sh" ejbca-db "$HERE/services/ejbca-db" postgresql@17-main.service
  systemctl restart postgresql@17-main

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

info "packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends postgresql-17 nftables openssl curl bc make rsyslog rsyslog-relp \
  docker.io docker-compose docker-buildx
systemctl enable --now docker >/dev/null

grep -q 'pki.cc.local' /etc/hosts || echo '10.10.0.10  pki.cc.local' >> /etc/hosts
grep -q 'log.cc.local' /etc/hosts || echo '10.10.0.1   log.cc.local' >> /etc/hosts   # Firewall VM (log server)

info "secrets"
scripts/gen-secrets.sh

install_config

info "EJBCA-DB: role and database ejbca"
chmod 700 /var/lib/postgresql/17/main
# The password goes through stdin (\set), so it never appears in `ps`.
{ printf '\\set pw %s\n' "$(cat secrets/ejbca_db_password)"; cat services/ejbca-db/setup.sql; } \
  | runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1

info "EJBCA"
mkdir -p pki/trust
scripts/gen-manifests.sh
docker compose up -d --build

info "CA VM ready. Next: sudo make pki-setup"
ip -4 -brief addr | grep -q '10.10.0.10/24' || echo "WARNING: 10.10.0.10/24 is not configured (gateway 10.10.0.1, the Firewall VM)"
