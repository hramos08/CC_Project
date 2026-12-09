#!/bin/bash
# Tests of the PKI policies (evidence for the report, section 3 f).
#
#   PKI policy (Table 1)                         tests
#   secure access to the CA private keys         1, 2, 3
#   integrity of the CA configuration/database   4, 5, 6
#   full lifecycle: issuance/verification/revoc. 7, 8, 9, 10
#   CRL and OCSP                                 8, 9, 10
#   + admin plane and EJBCA <-> DB transport     11, 12
. "$(dirname "$0")/lib.sh"
set +e

pass=0; fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
ko() { echo "  FAIL  $*"; fail=$((fail + 1)); }
check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else ko "$d"; fi; }

T=pki/state/test
mkdir -p "$T"
# Throw-away containers on the CA zone (the PKI publishes no ports to the host).
in_ca_zone() {   # in_ca_zone <entrypoint> args...
  local ep=$1; shift
  docker run --rm --network cc_ca_zone -v "$HOST_DIR/$TRUST:/trust:ro" -v "$HOST_DIR/$T:/t:ro" \
    --entrypoint "$ep" cc/nginx:base "$@"
}
ocsp_status() {
  in_ca_zone openssl ocsp -issuer /trust/cc-issuing-ca.pem -cert /t/leaf.pem \
    -url "$OCSP_URL" -CAfile /trust/cc-chain.pem 2>&1
}

echo "== 1. Root CA key in SoftHSM2 (offline root container)"
objs=$(dc run --rm --entrypoint sh root-ca -c \
  'pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --token-label cc-root --login --pin "$(cat /run/secrets/softhsm_user_pin)" --list-objects --type privkey' 2>/dev/null)
[[ $objs == *"never extractable"* && $objs == *sensitive* ]] && ok "root private key is sensitive and never extractable" || ko "root key attributes: $objs"
out=$(dc run --rm --entrypoint sh root-ca -c \
  'pkcs11-tool --module /usr/lib/softhsm/libsofthsm2.so --token-label cc-root --login --pin "$(cat /run/secrets/softhsm_user_pin)" --read-object --type privkey --label cc-root-key' 2>&1)
[[ $out == *"error"* || $out == *"not"* || $out == *"CKR_"* ]] && ok "reading the root private key out of the token fails" || ko "private key could be read: $out"
mode=$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$(dc run -d --rm --entrypoint sleep root-ca 5 2>/dev/null)" 2>/dev/null)
[ "$mode" = none ] && ok "root-ca container has no network (network_mode=$mode)" || ko "root-ca network mode: $mode"
perm=$(dc run --rm --entrypoint stat root-ca -c '%a %U' /var/lib/softhsm/tokens 2>/dev/null | tr -d '\r')
[ "$perm" = "700 rootca" ] && ok "token directory is 0700, owned by the dedicated user rootca" || ko "token directory: $perm"

echo "== 2. Issuing CA key (EJBCA soft token, PIN from a Docker secret)"
tok=$(ejbca cryptotoken list)
echo "$tok" | grep -q "CC Issuing CA" && ok "Issuing CA crypto token present and listed" || ko "crypto tokens: $tok"
p=$(stat -f '%Lp' secrets/ejbca_issuing_ca_pin 2>/dev/null || stat -c '%a' secrets/ejbca_issuing_ca_pin)
d=$(stat -f '%Lp' secrets 2>/dev/null || stat -c '%a' secrets)
[ "$d" = 700 ] && ok "secrets directory on the host is 0700 (PIN file $p)" || ko "secrets directory mode $d"

echo "== 3. CA services not exposed"
[ -z "$(docker port "$(dc ps -q ejbca)")" ] && ok "ejbca publishes no ports" || ko "ejbca publishes ports"
[ -z "$(docker port "$(dc ps -q ejbca-db)")" ] && ok "ejbca-db publishes no ports" || ko "ejbca-db publishes ports"

echo "== 4. Configuration integrity"
out=$(dc exec -T ejbca sh /opt/integrity/integrity.sh verify 2>&1); [[ $out == "INTEGRITY OK"* ]] && ok "ejbca: $out" || ko "ejbca: $out"
out=$(dc exec -T ejbca-db sh /opt/integrity/integrity.sh verify 2>&1); [[ $out == "INTEGRITY OK"* ]] && ok "ejbca-db: $out" || ko "ejbca-db: $out"
out=$(dc run --rm root-ca status 2>&1 | grep -E "INTEGRITY" | head -2 | tr '\n' ' ')
[[ $out == *"INTEGRITY OK 2 file(s)"*"INTEGRITY OK root CA database"* ]] && ok "root-ca: $out" || ko "root-ca: $out"

echo "== 5. Root CA database (index.txt) integrity"
dc run --rm --entrypoint sh root-ca -c 'cp /var/lib/root-ca/index.txt /tmp/i && echo "V	991231235959Z		FF	unknown	/CN=forged" >> /var/lib/root-ca/index.txt' >/dev/null 2>&1
out=$(dc run --rm root-ca status 2>&1)
[[ $out == *"INTEGRITY FAIL root CA database"* ]] && ok "forged entry in the root index.txt is detected" || ko "forged root entry not detected"
dc run --rm --entrypoint sh root-ca -c 'sed -i "/CN=forged/d" /var/lib/root-ca/index.txt' >/dev/null 2>&1
out=$(dc run --rm root-ca status 2>&1); [[ $out == *"INTEGRITY OK root CA database"* ]] && ok "root database OK again after restoring it" || ko "root database not restored"

echo "== 6. CA database (EJBCA-DB) integrity"
out=$(pki/ca-db-integrity.sh verify 2>&1); [[ $out == "INTEGRITY OK"* ]] && ok "$out" || ko "$out"

echo "== 7. Issuance from a CSR (private key generated on the service side)"
pki/issue-cert.sh pki-test server pki-test.cc.local dns:pki-test.cc.local >/dev/null 2>&1 && ok "certificate issued for pki-test" || ko "issuance failed"
cp "$TLS/pki-test/leaf.pem" "$T/leaf.pem"
check "chain verifies: leaf -> CC Issuing CA -> CC Root CA" \
  openssl verify -CAfile "$TRUST/cc-root-ca.pem" -untrusted "$TRUST/cc-issuing-ca.pem" "$T/leaf.pem"
check "certificate public key matches the key kept by the service" \
  bash -c "[ \"\$(openssl x509 -in $T/leaf.pem -noout -pubkey)\" = \"\$(openssl pkey -in $TLS/pki-test/key.pem -pubout)\" ]"
alg=$(openssl x509 -in "$T/leaf.pem" -noout -text | grep -m1 -E 'ASN1 OID|NIST CURVE' | tr -d ' ')
[[ $alg == *secp384r1* || $alg == *P-384* ]] && ok "key is ECDSA P-384 ($alg)" || ko "key: $alg"
docker compose exec -T ejbca bash -c 'openssl req -new -newkey rsa:2048 -nodes -keyout /dev/null -subj /CN=rsa -out /opt/keyfactor/tmp/cc/rsa.csr 2>/dev/null; E=/opt/keyfactor/bin/ejbca.sh; $E ra setendentitystatus --username pki-test -S 10 >/dev/null 2>&1; $E ra setpwd --username pki-test --password x1 >/dev/null 2>&1; $E createcert --username pki-test --password x1 -c /opt/keyfactor/tmp/cc/rsa.csr -f /opt/keyfactor/tmp/cc/rsa.pem' > "$T/rsa.log" 2>&1
grep -qiE "not allowed|Illegal key|invalid key|key algorithm" "$T/rsa.log" && ok "a CSR with an RSA-2048 key is refused by the profile (ECDSA P-384 only)" || ko "RSA CSR result: $(sed -n 's/^.*(main) //p' "$T/rsa.log" | tail -2)"

echo "== 8. Status before revocation: OCSP and CRL"
out=$(ocsp_status); [[ $out == *": good"* ]] && ok "OCSP: good" || ko "OCSP: $out"
crl_url=$(openssl x509 -in "$T/leaf.pem" -noout -ext crlDistributionPoints | grep -o 'http[^ ]*')
in_ca_zone curl -fsS -o /dev/null "$crl_url" && ok "CRL downloadable from the CDP URL in the certificate" || ko "CDP URL $crl_url"

echo "== 9. Revocation"
pki/revoke-cert.sh pki-test 1 >/dev/null 2>&1 && ok "certificate revoked (reason keyCompromise)" || ko "revocation failed"
out=$(ocsp_status); [[ $out == *": revoked"* ]] && ok "OCSP: revoked" || ko "OCSP after revocation: $out"
serial=$(openssl x509 -in "$T/leaf.pem" -noout -serial | cut -d= -f2)
openssl crl -in "$TRUST/cc-issuing-ca.crl" -noout -text | grep -qi "$serial" && ok "serial $serial is in the new CRL" || ko "serial not in CRL"
in_ca_zone sh -c "curl -fsS '$crl_url' | openssl crl -inform DER -noout -text" 2>/dev/null | grep -qi "$serial" \
  && ok "CRL published at the CDP URL contains the serial" || ko "published CRL does not list the serial"
out=$(openssl verify -crl_check_all -CRLfile "$TRUST/cc-crls.pem" -CAfile "$TRUST/cc-root-ca.pem" -untrusted "$TRUST/cc-issuing-ca.pem" "$T/leaf.pem" 2>&1)
[[ $out == *"certificate revoked"* ]] && ok "openssl verify with CRLs: certificate revoked" || ko "verify with CRLs: $out"

echo "== 10. CA database integrity after the legitimate revocation, and after tampering"
out=$(pki/ca-db-integrity.sh verify 2>&1); [[ $out == "INTEGRITY OK"* ]] && ok "baseline re-sealed by the revocation script" || ko "$out"
dec=$(python3 -c "print(int('$serial', 16))")      # EJBCA stores serial numbers in decimal
# Attacker with database access marks the revoked certificate as active again (status 40 -> 20).
dc exec -T ejbca-db psql -X -q -d ejbca -c "UPDATE certificatedata SET status=20, revocationdate=-1, revocationreason=-1 WHERE serialnumber='$dec'" >/dev/null 2>&1
out=$(pki/ca-db-integrity.sh verify 2>&1); [[ $out == "INTEGRITY FAIL"* ]] && ok "direct UPDATE that 'un-revokes' the certificate is detected" || ko "tampering not detected: $out"
pki/revoke-cert.sh pki-test 1 >/dev/null 2>&1   # restore through the normal procedure
out=$(ocsp_status); [[ $out == *": revoked"* ]] && ok "certificate revoked again through the PKI procedure" || ko "OCSP: $out"

echo "== 11. Administration interface (8443): client certificate required"
# EJBCA answers HTTP 200 in both cases, so the page content is checked.
cp secrets/superadmin.p12 "$T/sa.p12"; chmod 644 "$T/sa.p12"
body=$(in_ca_zone curl -sk -L https://pki.cc.local:8443/ejbca/adminweb/ 2>/dev/null)
[[ $body == *"Authorization Denied"* && $body == *"No client certificate was presented"* ]] \
  && ok "without client certificate: 'Authorization Denied - No client certificate was presented'" || ko "admin UI without certificate: ${body:0:200}"
body=$(in_ca_zone curl -sk -L --cert-type P12 --cert "/t/sa.p12:$(cat secrets/superadmin_p12_password)" https://pki.cc.local:8443/ejbca/adminweb/ 2>/dev/null)
[[ $body != *"Authorization Denied"* && $body == *"Certificate Authorities"* ]] \
  && ok "with the SuperAdmin certificate: admin home page (CA functions) is shown" || ko "with certificate: $(echo "$body" | sed 's/<[^>]*>//g' | tr -s ' \n' | head -c 200)"
rm -f "$T/sa.p12"

echo "== 12. EJBCA <-> EJBCA-DB: TLS 1.3, server certificate from the CC Issuing CA"
line=$(dc logs --no-log-prefix ejbca-db 2>/dev/null | grep "connection authorized: user=ejbca" | tail -1)
[[ $line == *"protocol=TLSv1.3"* ]] && ok "${line##*SSL enabled }" || ko "last EJBCA connection: $line"
issuer=$(in_ca_zone sh -c 'echo | openssl s_client -starttls postgres -connect ejbca-db:5432 2>/dev/null | openssl x509 -noout -issuer')
[[ $issuer == *"CC Issuing CA"* ]] && ok "ejbca-db presents a certificate issued by the CC Issuing CA" || ko "ejbca-db certificate issuer: $issuer"
out=$(docker run --rm --network cc_ca_zone -e PGCONNECT_TIMEOUT=3 --entrypoint psql cc/postgres:base "host=ejbca-db user=ejbca dbname=ejbca sslmode=disable" -c 'select 1' 2>&1)
[[ $out == *"rejects connection"* || $out == *"no pg_hba.conf entry"* ]] && ok "non-TLS connection rejected" || ko "non-TLS: $out"

echo
echo "Result: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
