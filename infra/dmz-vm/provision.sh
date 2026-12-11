#!/bin/bash
# DMZ VM (DMZ, 10.20.0.10): nginx + app in containers with the VM's network,
# host firewall (nftables). Debian trixie.
#
#   sudo ./provision.sh          first installation (safe to run again)
#   sudo ./provision.sh config   re-install the host firewall + manifest
#
# Then (README, "Certificates"): copy the ORG-DB passwords of the Internal VM to
# secrets/, scripts/tls.sh pin + csr, sign the CSR on the CA VM, scripts/tls.sh
# install. nginx starts only once it has its certificate.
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

info "CRL refresh timer (cc-crl.timer, every hour)"
sed "s|@DMZ@|$HERE|" systemd/cc-crl.service > /etc/systemd/system/cc-crl.service
install -m 0644 systemd/cc-crl.timer /etc/systemd/system/cc-crl.timer
systemctl daemon-reload
systemctl enable --now cc-crl.timer >/dev/null

info "images"
docker compose build
if [ -s services/nginx/config/tls/cert.pem ] && [ -s secrets/tls_nginx_key ]; then
  info "nginx + app"
  docker compose up -d
else
  # Without its certificate nginx cannot serve TLS: only the app is started
  # (it listens on 127.0.0.1 only, so nothing is exposed yet).
  info "app (nginx waits for its certificate: scripts/tls.sh)"
  docker compose up -d app
fi

info "DMZ VM ready"
ip -4 -brief addr | grep -q '10.20.0.10/24' || echo "WARNING: 10.20.0.10/24 is not configured (gateway 10.20.0.1, the Firewall VM)"
grep -q TODO <(scripts/gen-secrets.sh) && echo "TODO: copy the ORG-DB passwords from the Internal VM to secrets/, then: docker compose restart app" || true
[ -s services/nginx/config/tls/cert.pem ] || echo "NEXT: certificate of www.cc.local (README, 'Certificates'):
      sudo scripts/tls.sh pin <SHA-256 of the CC Root CA, read on the CA VM console>
      sudo scripts/tls.sh csr      # then sign requests/nginx.csr on the CA VM
      sudo scripts/tls.sh install cert.pem ca.pem"

