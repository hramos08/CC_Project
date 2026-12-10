#!/bin/bash
# Tests of the Internal VM (evidence for the report, section 3 f). Run on the VM:
#   sudo ./test.sh
set -u
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
cd "$(dirname "$0")"

pass=0; fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
ko() { echo "  FAIL  $*"; fail=$((fail + 1)); }
verify() { sh /opt/integrity/integrity.sh verify "/etc/cc/integrity/$1.MANIFEST" "/etc/cc/integrity/$1.key" 2>&1; }

echo "== Services"
for u in postgresql@17-main ssh nftables; do
  systemctl is-active -q "$u" && ok "$u is active" || ko "$u is $(systemctl is-active "$u")"
done
for s in db db-tls ssh host; do
  systemctl is-active -q "cc-integrity@$s.timer" && ok "integrity timer of $s is active" || ko "integrity timer of $s is not active"
done

echo "== Configuration integrity (HMAC-SHA3-256)"
for s in db db-tls ssh host; do
  out=$(verify "$s"); [[ $out == "INTEGRITY OK"* ]] && ok "$s: $out" || ko "$s: $out"
done
conf=/etc/postgresql/17/main/pg_hba.conf
cp "$conf" /root/pg_hba.bak
echo "host all all 0.0.0.0/0 trust" >> "$conf"
out=$(verify db); [[ $out == *"INTEGRITY FAIL $conf"* ]] && ok "modified pg_hba.conf detected" || ko "not detected: $out"
systemctl restart postgresql@17-main 2>/dev/null
systemctl is-active -q postgresql@17-main && ko "PostgreSQL started with a modified configuration" || ok "PostgreSQL refuses to start with a modified configuration"
cp /root/pg_hba.bak "$conf"; rm -f /root/pg_hba.bak
systemctl start postgresql@17-main
man=/etc/cc/integrity/db.MANIFEST
cp "$man" /root/man.bak
sed -i '/pg_hba/d' "$man"
out=$(verify db); [[ $out == *"manifest was modified"* ]] && ok "removing a line from the manifest is detected" || ko "manifest change not detected: $out"
cp /root/man.bak "$man"; rm -f /root/man.bak
[ "$(stat -c '%U %a' /etc/postgresql/17/main/postgresql.conf)" = "root 644" ] && ok "postgresql.conf owned by root (postgres cannot change it)" || ko "postgresql.conf: $(stat -c '%U %a' /etc/postgresql/17/main/postgresql.conf)"

echo "== ORG-DB"
ss -Hltn 'sport = :5432' | grep -q '10.30.0.10:5432' && ! ss -Hltn 'sport = :5432' | grep -q '0.0.0.0:5432' \
  && ok "PostgreSQL listens only on 10.30.0.10" || ko "listen: $(ss -Hltn 'sport = :5432')"
out=$(PGCONNECT_TIMEOUT=3 PGPASSWORD=x psql "host=10.30.0.10 user=app_rw dbname=org" -c 'select 1' 2>&1)
[[ $out == *"no pg_hba.conf entry"* || $out == *"rejects connection"* ]] && ok "connection from 10.30.0.10 (not the app) rejected by pg_hba.conf" || ko "unexpected: $out"
out=$(runuser -u postgres -- psql -X -At -d org -c "SET ROLE app_ro; INSERT INTO news(title, body) VALUES ('x','x')" 2>&1)
[[ $out == *"permission denied"* ]] && ok "app_ro: INSERT on news -> permission denied" || ko "app_ro INSERT: $out"
out=$(runuser -u postgres -- psql -X -At -d org -c "BEGIN; SET ROLE app_rw; INSERT INTO news(title, body) VALUES ('x','x'); ROLLBACK" 2>&1)
[[ $out != *ERROR* ]] && ok "app_rw: INSERT on news allowed" || ko "app_rw INSERT: $out"
[ "$(stat -c '%U %a' /var/lib/postgresql/17/main)" = "postgres 700" ] && ok "data directory 0700 postgres" || ko "data directory: $(stat -c '%U %a' /var/lib/postgresql/17/main)"
id -nG admin 2>/dev/null | grep -qw postgres && ko "admin is in the postgres group" || ok "admin (SSH) has no access to the database files"

echo "== ORG-DB: TLS"
TLS=/etc/cc/tls/db
q() { runuser -u postgres -- psql -X -At -c "$1" 2>&1; }
[ "$(q 'SHOW ssl')" = on ] && ok "ssl = on" || ko "ssl = $(q 'SHOW ssl')"
[ "$(q 'SHOW ssl_min_protocol_version')" = TLSv1.3 ] && ok "minimum protocol TLSv1.3" || ko "ssl_min_protocol_version = $(q 'SHOW ssl_min_protocol_version')"
n=$(q "SELECT count(*) FROM pg_hba_file_rules WHERE type IN ('host', 'hostnossl') AND auth_method <> 'reject'")
m=$(q "SELECT count(*) FROM pg_hba_file_rules WHERE type = 'hostssl' AND auth_method = 'scram-sha-256'")
[ "$n" = 0 ] && [ "$m" -ge 1 ] && ok "pg_hba.conf: TCP only with hostssl + scram-sha-256 (no host/hostnossl accepts)" || ko "pg_hba.conf: $n non-TLS rules accept, $m hostssl rules"
[ "$(stat -c '%U:%G %a' $TLS/key.pem)" = "root:postgres 640" ] && ok "server key root:postgres 0640 (PostgreSQL reads it, cannot change it)" || ko "key: $(stat -c '%U:%G %a' $TLS/key.pem)"
openssl pkey -in $TLS/key.pem -noout -text 2>/dev/null | grep -q 'NIST CURVE: P-384' && ok "server key ECDSA P-384" || ko "server key is not P-384"
if openssl x509 -in $TLS/cert.pem -noout -issuer | grep -q 'CN=CC Issuing CA'; then
  ok "certificate issued by the CC Issuing CA (EJBCA)"
else
  ko "no certificate of the CC Issuing CA: sudo ./tls.sh request"
fi
pin=$(cat /etc/cc/tls/cc-root-ca.sha256 2>/dev/null)
[[ $pin =~ ^[0-9a-f]{64}$ ]] && ok "CC Root CA fingerprint pinned ($pin)" || ko "no pinned CC Root CA: sudo ./tls.sh pin <SHA256>"
./tls.sh status 2>/dev/null | grep -q 'valid, chains to the pinned CC Root CA' \
  && ok "certificate chains to the PINNED CC Root CA (TLS server, db.cc.local, 10.30.0.10)" || ko "certificate does not chain to the pinned root: ./tls.sh status"
grep -q "^listen_addresses = '10.30.0.10'" $TLS/network.conf && grep -q '^ssl = on' $TLS/network.conf \
  && ok "network.conf: TCP on 10.30.0.10 only with ssl = on (written by tls.sh after the check)" || ko "network.conf: $(grep -v '^#' $TLS/network.conf | tr '\n' ' ')"
out=$(q "ALTER SYSTEM SET ssl = off")
[[ $out == *"not allowed"* ]] \
  && ok "ALTER SYSTEM disabled (ssl / listen_addresses cannot be changed outside the protected files)" || ko "ALTER SYSTEM: $out"
# A certificate from another CA with the same names (CC Root CA / CC Issuing CA)
# but a different root key must be refused by the pin.
fk=$(mktemp -d)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout $fk/r.key -subj "/CN=CC Root CA" -days 1 \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign -out $fk/r.pem 2>/dev/null
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout $fk/i.key -subj "/CN=CC Issuing CA" -out $fk/i.csr 2>/dev/null
printf 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n' > $fk/ca.ext
openssl x509 -req -in $fk/i.csr -CA $fk/r.pem -CAkey $fk/r.key -CAcreateserial -days 1 -extfile $fk/ca.ext -out $fk/i.pem 2>/dev/null
openssl req -new -key $TLS/key.pem -subj "/CN=db.cc.local" -out $fk/l.csr 2>/dev/null
printf 'extendedKeyUsage=serverAuth\nsubjectAltName=DNS:db.cc.local,IP:10.30.0.10\n' > $fk/l.ext
openssl x509 -req -in $fk/l.csr -CA $fk/i.pem -CAkey $fk/i.key -CAcreateserial -days 1 -extfile $fk/l.ext -out $fk/l.pem 2>/dev/null
cat $fk/l.pem $fk/i.pem > $fk/cert.pem; cat $fk/i.pem $fk/r.pem > $fk/ca.pem
out=$(./tls.sh install $fk/cert.pem $fk/ca.pem 2>&1)
[[ $out == *"NOT the pinned CC Root CA"* ]] && ok "certificate of a fake 'CC Root CA' (same names, other key) refused by the pin" || ko "fake CA: $out"
rm -rf $fk
hs=$(timeout 5 openssl s_client -starttls postgres -connect 10.30.0.10:5432 -servername db.cc.local \
       -CAfile $TLS/ca.pem -verify_hostname db.cc.local -verify_return_error </dev/null 2>&1)
if [[ $hs == *"Verify return code: 0"* && $hs == *"TLSv1.3"* ]]; then
  ok "TLS 1.3 handshake, certificate valid for db.cc.local: $(grep -m1 -o 'Cipher is [A-Z0-9_]*' <<<"$hs"), $(grep -m1 -o 'Peer Temp Key: [^,]*, [a-z0-9]*' <<<"$hs")"
else
  ko "TLS 1.3 handshake: $(grep -m1 -iE 'verify error|alert|error' <<<"$hs")"
fi
hs=$(timeout 5 openssl s_client -starttls postgres -connect 10.30.0.10:5432 -tls1_2 </dev/null 2>&1)
[[ $hs == *"Cipher is (NONE)"* || $hs == *"alert protocol version"* ]] && ok "TLS 1.2 refused" || ko "TLS 1.2 accepted"
out=$(PGCONNECT_TIMEOUT=3 PGPASSWORD=x psql "host=10.30.0.10 user=app_rw dbname=org sslmode=disable" -c 'select 1' 2>&1)
[[ $out == *"no encryption"* ]] && ok "connection without TLS rejected (hostnossl reject)" || ko "without TLS: $out"
out=$(PGCONNECT_TIMEOUT=3 PGPASSWORD=x psql "host=db.cc.local hostaddr=10.30.0.10 user=app_rw dbname=org sslmode=verify-full sslrootcert=$TLS/ca.pem" -c 'select 1' 2>&1)
[[ $out == *"SSL encryption"* ]] && ok "libpq sslmode=verify-full accepts the server (then pg_hba rejects this address)" || ko "verify-full: $out"
conf=$TLS/cert.pem
cp "$conf" /root/cert.bak
echo "# x" >> "$conf"
out=$(verify db-tls); [[ $out == *"INTEGRITY FAIL $conf"* ]] && ok "modified TLS certificate detected" || ko "not detected: $out"
cp /root/cert.bak "$conf"; rm -f /root/cert.bak

echo "== SSH"
out=$(ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
          -o PreferredAuthentications=password admin@10.30.0.10 true 2>&1)
[[ $out == *"Permission denied (publickey)"* ]] && ok "password authentication refused" || ko "unexpected: $out"
kex=$(ssh -vv -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
          admin@10.30.0.10 true 2>&1 | grep -m1 'kex: algorithm:' | awk '{print $NF}' | tr -d '\r')
[ "$kex" = mlkem768x25519-sha256 ] && ok "key exchange negotiated: $kex" || ko "key exchange negotiated: ${kex:-none}"
pgrep -x sshd >/dev/null && ! [ -f /.dockerenv ] && ok "sshd runs natively on the VM (no container)" || ko "sshd not running natively"

echo "== Host firewall"
hc=$(nft list chain inet cc_host input 2>/dev/null)   # once: "nft | grep -q" fails with pipefail (SIGPIPE)
grep -q 'policy drop' <<<"$hc" && ok "input policy drop" || ko "input policy is not drop"
grep -q 'ip saddr 10.20.0.10 tcp dport 5432' <<<"$hc" && ok "5432 only from the DMZ VM (10.20.0.10)" || ko "5432 rule missing"

echo
echo "Result: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
