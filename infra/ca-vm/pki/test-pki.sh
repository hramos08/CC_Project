#!/bin/bash
# Tests of the PKI policies (evidence for the report, section 3 f). Run on the CA VM:
#   sudo pki/test-pki.sh
#
#   PKI policy (Table 1)                         tests
#   secure access to the CA private keys         1, 2, 3
#   integrity of the CA configuration/database   4, 5, 6
#   full lifecycle: issuance/verification/revoc. 7, 8, 9, 10
#   CRL and OCSP                                 8, 9, 10
#   + admin plane and EJBCA <-> DB isolation     11, 12
. "$(dirname "$0")/lib.sh"
set +e

pass=0; fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
ko() { echo "  FAIL  $*"; fail=$((fail + 1)); }
check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else ko "$d"; fi; }

T=pki/state/test
mkdir -p "$T"
ocsp_status() {
  openssl ocsp -issuer "$TRUST/cc-issuing-ca.pem" -cert "$T/leaf.pem" \
    -url "$OCSP_URL" -CAfile "$TRUST/cc-chain.pem" 2>&1
}

echo "== 1. Root CA kept offline in EJBCA"
# Any certificate (profile ENDUSER) from the root: either adding the end entity
# or issuing must be refused because the root's crypto token is offline.
out=$(dc exec -T ejbca bash -c 'cd /tmp && openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout /dev/null -subj /CN=rogue -out /opt/keyfactor/tmp/cc/rogue.csr 2>/dev/null; E=/opt/keyfactor/bin/ejbca.sh; $E ra addendentity --username rogue-sub --dn CN=rogue --caname "CC Root CA" --type 1 --token USERGENERATED --password x1 --certprofile ENDUSER --eeprofile EMPTY 2>&1; $E createcert --username rogue-sub --password x1 -c /opt/keyfactor/tmp/cc/rogue.csr -f /opt/keyfactor/tmp/cc/rogue.pem 2>&1; $E ra delendentity --username rogue-sub -force >/dev/null 2>&1; test -s /opt/keyfactor/tmp/cc/rogue.pem && echo "(main) ISSUED"; rm -f /opt/keyfactor/tmp/cc/rogue.*' | sed -n 's/^.*(main) //p')
[[ $out == *ISSUED* ]] && ko "root issued a certificate while offline" || ok "no certificate issued by the root while offline"
# EJBCA CA status (CAConstants): 1 = active, 5 = offline.
st=$(psql_ejbca -c "select status from cadata where name='$ROOT_CA_NAME'" 2>/dev/null)
[ "$st" = 5 ] && ok "CC Root CA status in EJBCA: offline (5)" || ko "CC Root CA status in EJBCA: ${st:-?} (expected 5 = offline)"
[ "$(stat -c '%a %U' secrets/ejbca_root_ca_pin)" = "600 root" ] && ok "root token PIN: root-only file on the VM (0600)" || ko "root PIN file: $(stat -c '%a %U' secrets/ejbca_root_ca_pin)"
dc exec -T ejbca test -e /run/secrets/ejbca_root_ca_pin && ko "root PIN is visible inside the container" || ok "root PIN is not mounted in the ejbca container"

echo "== 2. CA keys in EJBCA crypto tokens (PINs from secrets)"
tok=$(ejbca cryptotoken list)
for n in "$ROOT_CA_NAME" "$ISSUING_CA_NAME"; do
  echo "$tok" | grep -q "$n" && ok "crypto token of $n present" || ko "crypto tokens: $tok"
done
d=$(stat -c '%a' secrets)
[ "$d" = 700 ] && ok "secrets directory on the VM is 0700" || ko "secrets directory mode $d"

echo "== 3. CA services not exposed"
ss -Hltn 'sport = :5432' | grep -q '127.0.0.1:5432' && ! ss -Hltn 'sport = :5432' | grep -qv '127.0.0.1:5432' \
  && ok "EJBCA-DB listens only on 127.0.0.1" || ko "EJBCA-DB listen: $(ss -Hltn 'sport = :5432')"
hc=$(nft list chain inet cc_host input 2>/dev/null)   # once: "nft | grep -q" fails with pipefail (SIGPIPE)
grep -q 'policy drop' <<<"$hc" && ok "host firewall: input policy drop" || ko "host firewall input policy"
grep -q 'ip saddr 10.20.0.10 tcp dport 8080' <<<"$hc" && ok "8080 (OCSP/CRL) only from Nginx" || ko "8080 rule"
grep -q 'ip saddr 10.30.0.10 tcp dport { 22, 8443 }' <<<"$hc" && ok "8443/22 only from the SSH server (Internal VM)" || ko "8443 rule"

echo "== 4. Configuration integrity"
out=$(dc exec -T ejbca sh /opt/integrity/integrity.sh verify 2>&1); [[ $out == "INTEGRITY OK"* ]] && ok "ejbca: $out" || ko "ejbca: $out"
for s in ejbca-db host; do
  out=$(sh /opt/integrity/integrity.sh verify "/etc/cc/integrity/$s.MANIFEST" "/etc/cc/integrity/$s.key" 2>&1)
  [[ $out == "INTEGRITY OK"* ]] && ok "$s: $out" || ko "$s: $out"
done

echo "== 5. Configuration files of EJBCA-DB owned by root"
[ "$(stat -c '%U %a' /etc/postgresql/17/main/pg_hba.conf)" = "root 644" ] && ok "pg_hba.conf root 0644 (postgres cannot change it)" || ko "pg_hba.conf: $(stat -c '%U %a' /etc/postgresql/17/main/pg_hba.conf)"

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
curl -fsS -o /dev/null "$crl_url" && ok "CRL downloadable from the CDP URL in the certificate" || ko "CDP URL $crl_url"

echo "== 9. Revocation"
pki/revoke-cert.sh pki-test 1 >/dev/null 2>&1 && ok "certificate revoked (reason keyCompromise)" || ko "revocation failed"
out=$(ocsp_status); [[ $out == *": revoked"* ]] && ok "OCSP: revoked" || ko "OCSP after revocation: $out"
serial=$(openssl x509 -in "$T/leaf.pem" -noout -serial | cut -d= -f2)
openssl crl -in "$TRUST/cc-issuing-ca.crl" -noout -text | grep -qi "$serial" && ok "serial $serial is in the new CRL" || ko "serial not in CRL"
curl -fsS "$crl_url" | openssl crl -inform DER -noout -text 2>/dev/null | grep -qi "$serial" \
  && ok "CRL published at the CDP URL contains the serial" || ko "published CRL does not list the serial"
out=$(openssl verify -crl_check_all -CRLfile "$TRUST/cc-crls.pem" -CAfile "$TRUST/cc-root-ca.pem" -untrusted "$TRUST/cc-issuing-ca.pem" "$T/leaf.pem" 2>&1)
[[ $out == *"certificate revoked"* ]] && ok "openssl verify with CRLs: certificate revoked" || ko "verify with CRLs: $out"

echo "== 10. CA database integrity after the legitimate revocation, and after tampering"
out=$(pki/ca-db-integrity.sh verify 2>&1); [[ $out == "INTEGRITY OK"* ]] && ok "baseline re-sealed by the revocation script" || ko "$out"
dec=$(BC_LINE_LENGTH=0 bc <<< "ibase=16; ${serial^^}")      # EJBCA stores serial numbers in decimal
# Attacker with database access marks the revoked certificate as active again (status 40 -> 20).
psql_ejbca -c "UPDATE certificatedata SET status=20, revocationdate=-1, revocationreason=-1 WHERE serialnumber='$dec'" >/dev/null 2>&1
out=$(pki/ca-db-integrity.sh verify 2>&1); [[ $out == "INTEGRITY FAIL"* ]] && ok "direct UPDATE that 'un-revokes' the certificate is detected" || ko "tampering not detected: $out"
pki/revoke-cert.sh pki-test 1 >/dev/null 2>&1   # restore through the normal procedure
out=$(ocsp_status); [[ $out == *": revoked"* ]] && ok "certificate revoked again through the PKI procedure" || ko "OCSP: $out"

echo "== 11. Administration interface (8443): client certificate required"
# EJBCA answers HTTP 200 in both cases, so the page content is checked.
body=$(curl -sk -L https://pki.cc.local:8443/ejbca/adminweb/ 2>/dev/null)
[[ $body == *"Authorization Denied"* && $body == *"No client certificate was presented"* ]] \
  && ok "without client certificate: 'Authorization Denied - No client certificate was presented'" || ko "admin UI without certificate: ${body:0:200}"
body=$(curl -sk -L --cert-type P12 --cert "secrets/superadmin.p12:$(cat secrets/superadmin_p12_password)" https://pki.cc.local:8443/ejbca/adminweb/ 2>/dev/null)
[[ $body != *"Authorization Denied"* && $body == *"Certificate Authorities"* ]] \
  && ok "with the SuperAdmin certificate: admin home page (CA functions) is shown" || ko "with certificate: $(echo "$body" | sed 's/<[^>]*>//g' | tr -s ' \n' | head -c 200)"

echo "== 12. EJBCA <-> EJBCA-DB: same VM, loopback only"
# Debian's PostgreSQL logs to /var/log/postgresql, not the journal: ask the server.
addr=$(psql_ejbca -c "select distinct coalesce(host(client_addr),'local') from pg_stat_activity where usename='ejbca'" 2>/dev/null | tr '\n' ' ')
[[ $addr == "127.0.0.1 " ]] && ok "EJBCA's connections come from 127.0.0.1 (same VM)" || ko "EJBCA connections from: ${addr:-none}"
out=$(PGCONNECT_TIMEOUT=3 psql "host=10.10.0.10 user=ejbca dbname=ejbca" -c 'select 1' 2>&1)
[[ $out == *"refused"* || $out == *"could not connect"* ]] && ok "EJBCA-DB unreachable on the VM address 10.10.0.10" || ko "via 10.10.0.10: $out"

echo "== 13. SSH CA (OpenSSH certificates)"
if [ -s secrets/ssh-ca/user_ca ]; then
  [ "$(stat -c '%U %a' secrets/ssh-ca)" = "root 700" ] && [ "$(stat -c '%U %a' secrets/ssh-ca/user_ca)" = "root 600" ] \
    && [ "$(stat -c '%U %a' secrets/ssh-ca/host_ca)" = "root 600" ] && ok "SSH CA private keys: root only (dir 0700, keys 0600)" \
    || ko "SSH CA permissions: $(stat -c '%U %a %n' secrets/ssh-ca secrets/ssh-ca/*)"
  [ "$(ssh-keygen -lf secrets/ssh-ca/user_ca.pub | awk '{print $2}')" != "$(ssh-keygen -lf secrets/ssh-ca/host_ca.pub | awk '{print $2}')" ] \
    && ok "separate user CA and host CA keys" || ko "user CA = host CA"
  out=$(pki/ssh-ca.sh verify 2>&1); [[ $out == *"integrity OK"* ]] && ok "SSH CA records (keys, index, serial, KRL): integrity OK" || ko "SSH CA: $out"
  ssh-keygen -Q -l -f pki/trust/ssh_revoked.krl >/dev/null 2>&1 && ok "KRL readable: $(awk -F'\t' '$8=="revoked"' pki/state/ssh-ca.index | wc -l) revoked of $(wc -l < pki/state/ssh-ca.index) issued" || ko "KRL unreadable"
  t=$(mktemp -d); ssh-keygen -q -t rsa -b 3072 -N '' -f "$t/rsa"
  out=$(pki/ssh-ca.sh sign-user "$t/rsa.pub" test-rsa admin 2>&1); [[ $out == *"only Ed25519"* ]] && ok "non-Ed25519 key refused" || ko "RSA key: $out"
  out=$(pki/ssh-ca.sh sign-user secrets/ssh-ca/user_ca.pub test-ca admin 2>&1); [[ $out == *"CA key"* ]] && ok "signing a CA key refused" || ko "CA key: $out"
  out=$(pki/ssh-ca.sh sign-user "$t/rsa.pub" 'x;rm' admin 2>&1); [[ $out == *"bad ID"* ]] && ok "ID with shell characters refused" || ko "bad ID: $out"
  rm -rf "$t"
else
  echo "  INFO  SSH CA not created yet: sudo make ssh-ca"
fi

echo
echo "Result: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
