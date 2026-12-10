#!/bin/bash
# Deletes the whole PKI of this deployment (both CAs, the EJBCA database, issued
# certificates, trust files) so that pki/setup-ca.sh can build it again from
# scratch. Development only.
. "$(dirname "$0")/lib.sh"

read -r -p "Delete the CC PKI (root and issuing CA keys, all issued certificates)? [y/N] " a
[ "$a" = y ] || { echo "cancelled"; exit 0; }

dc rm -sf ejbca
runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -c 'DROP DATABASE IF EXISTS ejbca'
{ printf '\\set pw %s\n' "$(cat secrets/ejbca_db_password)"; cat services/ejbca-db/setup.sql; } \
  | runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1

for f in cc-root-ca.pem cc-root-ca.crl cc-issuing-ca.pem cc-issuing-ca.crl cc-chain.pem cc-crls.pem; do
  rm -f "pki/trust/$f"
done
rm -f pki/state/ca-db.hmac pki/state/managementca-pin-changed
rm -f secrets/superadmin.p12 secrets/superadmin_p12_password
dc up -d ejbca
echo "PKI deleted. Next: sudo pki/setup-ca.sh"
