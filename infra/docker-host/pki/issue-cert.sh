#!/bin/bash
# Issues a TLS certificate for a service from a CSR (CC Issuing CA).
#
#   pki/issue-cert.sh <name> <server|client> <common name> [dns:<name> | ip:<addr>]...
#
#   e.g. pki/issue-cert.sh nginx server www.cc.local dns:www.cc.local dns:localhost
#
# 1. The key pair (ECDSA P-384) and the CSR are generated with OpenSSL for the
#    service, in secrets/tls/<name>/. The private key is never sent to the CA.
# 2. The CSR is submitted to EJBCA: end entity <name> in the CC-Services end
#    entity profile, certificate profile CC-TLS-Server or CC-TLS-Client.
# 3. The certificate (+ issuing CA, so the service can send the chain) is written
#    to secrets/tls/<name>/cert.pem and verified against the CC Root CA.
. "$(dirname "$0")/lib.sh"

[ $# -ge 3 ] || die "usage: $0 <name> <server|client> <common name> [dns:<name>|ip:<addr>]..."
name=$1 kind=$2 cn=$3
shift 3
case $kind in
  server) profile=$CERT_PROFILE_SERVER ;;
  client) profile=$CERT_PROFILE_CLIENT ;;
  *) die "type must be server or client" ;;
esac

san=""
for a in "$@"; do
  case $a in
    dns:*) san="${san:+$san,}dNSName=${a#dns:}" ;;
    ip:*)  san="${san:+$san,}iPAddress=${a#ip:}" ;;
    *) die "bad SAN '$a' (use dns:<name> or ip:<addr>)" ;;
  esac
done
dn="CN=${cn},${SERVICE_DN_SUFFIX}"

dir="$TLS/$name"
mkdir -p "$dir"
chmod 700 "$TLS" "$dir"

info "key pair and CSR for $name ($dn)"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$dir/key.new.pem"
openssl req -new -key "$dir/key.new.pem" -sha384 -subj "/CN=${cn}" -out "$dir/request.csr"
put_file "$dir/request.csr" "$name.csr"

info "EJBCA: end entity $name, profile $profile"
# The one-time enrolment code is generated inside the container.
ejbca_sh "$name" "$dn" "$san" "$profile" "$ISSUING_CA_NAME" "$EE_PROFILE" "$WORK" <<'EOS'
set -euo pipefail
name=$1 dn=$2 san=$3 profile=$4 ca=$5 eep=$6 work=$7
E=/opt/keyfactor/bin/ejbca.sh
msg() { sed -n 's/^.*(main) //p'; }
code=$(head -c 24 /dev/urandom | base64 | tr -d '/+=')
if $E ra findendentity --username "$name" >/dev/null 2>&1; then
  $E ra setendentitystatus --username "$name" -S 10 | msg     # NEW: allowed to enrol again
  $E ra setpwd --username "$name" --password "$code" | msg
else
  args=(--username "$name" --dn "$dn" --caname "$ca" --type 1 --token USERGENERATED
        --password "$code" --certprofile "$profile" --eeprofile "$eep")
  [ -n "$san" ] && args+=(--altname "$san")
  $E ra addendentity "${args[@]}" | msg
fi
rm -f "$work/$name.pem"
$E createcert --username "$name" --password "$code" -c "$work/$name.csr" -f "$work/$name.pem" | msg
test -s "$work/$name.pem"
EOS

get_file "$name.pem" "$dir/leaf.pem"
cat "$dir/leaf.pem" "$TRUST/cc-issuing-ca.pem" > "$dir/cert.new.pem"
openssl verify -CAfile "$TRUST/cc-root-ca.pem" -untrusted "$TRUST/cc-issuing-ca.pem" "$dir/leaf.pem" >/dev/null \
  || die "issued certificate does not verify against the CC Root CA"

mv "$dir/key.new.pem" "$dir/key.pem"
mv "$dir/cert.new.pem" "$dir/cert.pem"
cp "$TRUST/cc-chain.pem" "$dir/ca.pem"
chmod 644 "$dir"/*.pem     # readable by the (non-root) service user; the directory is 0700
rm -f "$dir/request.csr"

ca_db_seal
openssl x509 -in "$dir/leaf.pem" -noout -subject -issuer -serial -enddate -ext subjectAltName,extendedKeyUsage,crlDistributionPoints,authorityInfoAccess
echo "files: $dir/key.pem  $dir/cert.pem (leaf + issuing CA)  $dir/ca.pem (chain)"
