#!/bin/bash
# Root CRL renewal (yearly, or after revoking the Issuing CA): a short offline
# ceremony, then the new CRL is published through EJBCA (CDP of the Issuing CA
# certificate) and copied to the trust directory.
#
#   pki/root-crl.sh                    new CRL
#   pki/root-crl.sh revoke-issuing     revoke the CC Issuing CA (compromise) + new CRL
. "$(dirname "$0")/lib.sh"

if [ "${1:-}" = revoke-issuing ]; then
  info "root ceremony: revoke the CC Issuing CA"
  cp "$TRUST/cc-issuing-ca.pem" "$CEREMONY/cc-issuing-ca.pem"
  dc run --rm root-ca revoke cc-issuing-ca.pem cACompromise
else
  info "root ceremony: new CRL"
  dc run --rm root-ca gencrl
fi
openssl crl -in "$CEREMONY/cc-root-ca.crl" -CAfile "$TRUST/cc-root-ca.pem" -noout 2>&1 | grep -q 'verify OK' \
  || die "root CRL does not verify"
cp "$CEREMONY/cc-root-ca.crl" "$TRUST/cc-root-ca.crl"
put_file "$TRUST/cc-root-ca.crl" root.crl
ejbca ca importcrl --caname "$ROOT_CA_NAME" -f "$WORK/root.crl" -o ADAPTIVE
refresh_trust
ca_db_seal
openssl crl -in "$TRUST/cc-root-ca.crl" -noout -crlnumber -lastupdate -nextupdate
