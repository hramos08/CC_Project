#!/bin/bash
# Firewall VM: router between the Internet and the three zones, nftables
# (default deny) + Fail2ban. Debian trixie.
#
#   sudo ./provision.sh          first installation (safe to run again)
#   sudo ./provision.sh config   re-install the configuration + manifests and reload
#                                (after an intended change in services/*/config)
#
# Run it from the VM console: it replaces the firewall.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
COMMON=$HERE/../common/integrity
info() { printf '\033[36m==>\033[0m %s\n' "$*"; }

install_config() {
  info "firewall (nftables)"
  # No unit argument: cc-firewall-load does the check itself, so that a failure
  # loads the lockdown ruleset instead of leaving the VM with no rules.
  sh "$COMMON/vm-install.sh" firewall "$HERE/services/firewall"
  # Debian's nftables.service would load /etc/nftables.conf without the check.
  systemctl disable --now nftables.service >/dev/null 2>&1 || true
  systemctl mask nftables.service >/dev/null
  sysctl --system >/dev/null
  systemctl daemon-reload
  systemctl enable cc-firewall.service >/dev/null
  systemctl restart cc-firewall.service

  info "Fail2ban"
  sh "$COMMON/vm-install.sh" fail2ban "$HERE/services/fail2ban" fail2ban.service
  systemctl restart fail2ban
}

if [ "${1:-}" = config ]; then
  install_config
  exit 0
fi

info "packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends nftables fail2ban openssl

install_config

info "Firewall VM ready"
for a in 10.10.0.1/24 10.20.0.1/24 10.30.0.1/24; do
  ip -4 -brief addr | grep -q "$a" || echo "WARNING: $a is not configured (see README.md, Network)"
done
nft list table inet cc_fw >/dev/null && echo "nft list ruleset   # to see the rules"
