#!/bin/bash
# Deletes the whole PKI of this deployment (root token and database, EJBCA
# database, issued certificates, trust files) so that pki/setup-ca.sh can build
# it again from scratch. Development only.
. "$(dirname "$0")/lib.sh"

read -r -p "Delete the CC PKI (root key, CAs, all issued certificates)? [y/N] " a
[ "$a" = y ] || { echo "cancelled"; exit 0; }

dc rm -sf ejbca ejbca-db
docker volume rm -f cc_ejbca_db_data cc_root_ca_tokens cc_root_ca_state >/dev/null

for f in cc-root-ca.pem cc-root-ca.crl cc-issuing-ca.pem cc-issuing-ca.crl cc-chain.pem cc-crls.pem ejbca-db-root.pem; do
  rm -f "pki/trust/$f"
done
for f in cc-root-ca.pem cc-root-ca.crl cc-issuing-ca.csr cc-issuing-ca.pem; do
  rm -f "pki/ceremony/$f"
done
rm -f pki/state/ca-db.hmac pki/state/managementca-pin-changed
rm -f secrets/superadmin.p12 secrets/superadmin_p12_password
for f in key.pem cert.pem leaf.pem ca.pem; do
  rm -f "secrets/tls/ejbca-db/$f"
done

scripts/gen-secrets.sh | grep -v '^keep'     # new bootstrap certificate for ejbca-db
echo "PKI deleted. Next: docker compose up -d ejbca && pki/setup-ca.sh"
