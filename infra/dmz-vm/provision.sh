#!/bin/bash
# DMZ VM (DMZ, 10.20.0.10): nginx + app in containers with the VM's network,
# host firewall (nftables). Debian trixie.
#
#   sudo ./provision.sh          first installation (safe to run again)
#   sudo ./provision.sh config   re-install the host firewall + manifest
#
# Before `make up`, copy the ORG-DB passwords of the Internal VM to secrets/
# (/etc/cc/secrets/db_app_rw_password, db_app_ro_password).
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$HERE"
info() { printf '\033[36m==>\033[0m %s\n' "$*"; }

install_config() {
  info "host firewall (nftables)"
  sh "$HERE/../common/integrity/vm-install.sh" host "$HERE/services/host" nftables.service
  systemctl enable nftables >/dev/null
  systemctl restart nftables
}

if [ "${1:-}" = config ]; then install_config; exit 0; fi

info "packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q --no-install-recommends nftables openssl curl make \
  docker.io docker-compose docker-buildx
systemctl enable --now docker >/dev/null

grep -q 'pki.cc.local' /etc/hosts || echo '10.10.0.10  pki.cc.local' >> /etc/hosts
grep -q 'db.cc.local'  /etc/hosts || echo '10.30.0.10  db.cc.local'  >> /etc/hosts

install_config

info "secrets + manifests"
[ -f .env ] || cp .env.example .env
scripts/gen-secrets.sh
scripts/gen-manifests.sh

info "nginx + app"
docker compose up -d --build

info "DMZ VM ready"
ip -4 -brief addr | grep -q '10.20.0.10/24' || echo "WARNING: 10.20.0.10/24 is not configured (gateway 10.20.0.1, the Firewall VM)"
grep -q TODO <(scripts/gen-secrets.sh) && echo "TODO: copy the ORG-DB passwords from the Internal VM to secrets/, then: docker compose restart app" || true
