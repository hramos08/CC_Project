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
for s in db ssh host; do
  systemctl is-active -q "cc-integrity@$s.timer" && ok "integrity timer of $s is active" || ko "integrity timer of $s is not active"
done

echo "== Configuration integrity (HMAC-SHA3-256)"
for s in db ssh host; do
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

echo "== SSH"
out=$(ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
          -o PreferredAuthentications=password admin@10.30.0.10 true 2>&1)
[[ $out == *"Permission denied (publickey)"* ]] && ok "password authentication refused" || ko "unexpected: $out"
kex=$(ssh -vv -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
          admin@10.30.0.10 true 2>&1 | grep -m1 'kex: algorithm:' | awk '{print $NF}' | tr -d '\r')
[ "$kex" = mlkem768x25519-sha256 ] && ok "key exchange negotiated: $kex" || ko "key exchange negotiated: ${kex:-none}"
pgrep -x sshd >/dev/null && ! [ -f /.dockerenv ] && ok "sshd runs natively on the VM (no container)" || ko "sshd not running natively"

echo "== Host firewall"
nft list chain inet cc_host input | grep -q 'policy drop' && ok "input policy drop" || ko "input policy is not drop"
nft list chain inet cc_host input | grep -q 'ip saddr 10.20.0.10 tcp dport 5432' && ok "5432 only from the DMZ VM (10.20.0.10)" || ko "5432 rule missing"

echo
echo "Result: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
