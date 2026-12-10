#!/bin/bash
# Revokes the current certificate of a service and publishes a new CRL.
#
#   pki/revoke-cert.sh <name> [reason]
#
# reason: unspecified(0) keyCompromise(1) affiliationChanged(3) superseded(4)
#         cessationOfOperation(5, default) certificateHold(6)
. "$(dirname "$0")/lib.sh"

name=${1:?usage: $0 <name> [reason code]}
reason=${2:-5}
leaf="$TLS/$name/leaf.pem"; [ -f "$leaf" ] || leaf="pki/issued/$name/leaf.pem"
[ -f "$leaf" ] || die "no certificate for $name ($leaf)"

serial=$(openssl x509 -in "$leaf" -noout -serial | cut -d= -f2)
info "revoking $name, serial $serial, reason $reason"
ejbca ra revokecert --dn "$ISSUING_CA_DN" -s "$serial" -r "$reason"
ejbca ca createcrl --caname "$ISSUING_CA_NAME" >/dev/null
refresh_trust
ca_db_seal
openssl crl -in "$TRUST/cc-issuing-ca.crl" -noout -crlnumber -lastupdate
openssl crl -in "$TRUST/cc-issuing-ca.crl" -noout -text | grep -A2 "Serial Number: *$serial" || true
