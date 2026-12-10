#!/bin/bash
# Root CRL renewal (yearly, or after revoking the Issuing CA): a short ceremony in
# which the CC Root CA is activated in EJBCA, signs the CRL and goes offline again.
# EJBCA publishes the new CRL at the CDP of the Issuing CA certificate.
#
#   pki/root-crl.sh                    new root CRL
#   pki/root-crl.sh revoke-issuing     revoke the CC Issuing CA (compromise) + new root CRL
. "$(dirname "$0")/lib.sh"

root_online
trap root_offline EXIT
if [ "${1:-}" = revoke-issuing ]; then
  info "root ceremony: revoke the CC Issuing CA (reason cACompromise)"
  serial=$(openssl x509 -in "$TRUST/cc-issuing-ca.pem" -noout -serial | cut -d= -f2)
  ejbca ra revokecert --dn "$ROOT_CA_DN" -s "$serial" -r 2
fi
info "root ceremony: new CRL"
ejbca ca createcrl --caname "$ROOT_CA_NAME" >/dev/null
refresh_trust
openssl crl -in "$TRUST/cc-root-ca.crl" -CAfile "$TRUST/cc-root-ca.pem" -noout 2>&1 | grep -q 'verify OK' \
  || die "root CRL does not verify"
ca_db_seal
openssl crl -in "$TRUST/cc-root-ca.crl" -noout -crlnumber -lastupdate -nextupdate
