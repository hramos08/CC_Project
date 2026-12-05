#!/bin/bash
# Tests of the base infrastructure (evidence for the report, section 3 f).
# Run from anywhere with the stack up:  scripts/test-base.sh
set -u
cd "$(dirname "$0")/.."

pass=0; fail=0
ok()   { echo "  PASS  $*"; pass=$((pass + 1)); }
ko()   { echo "  FAIL  $*"; fail=$((fail + 1)); }
warn() { echo "  WARN  $*"; warns=$((warns + 1)); }
warns=0
# Docker Desktop (macOS/Windows) NATs container traffic inside its own VM and
# ignores enable_ip_masquerade=false; egress is only enforced on a Linux host.
desktop=false
docker info --format '{{.OperatingSystem}}' 2>/dev/null | grep -q 'Docker Desktop' && desktop=true
dc()   { docker compose "$@"; }

# expect_tcp SERVICE IP PORT open|blocked
expect_tcp() {
  local svc=$1 ip=$2 port=$3 want=$4 got
  if dc exec -T "$svc" timeout 3 bash -c "echo > /dev/tcp/$ip/$port" 2>/dev/null; then got=open; else got=blocked; fi
  report "$svc -> $ip:$port" "$got" "$want"
}
report() {  # report LABEL GOT WANT
  if [ "$2" = "$3" ]; then ok "$1 is $2"
  elif [ "$EGRESS" = 1 ] && $desktop; then warn "$1 is $2 (expected $3; not enforced by Docker Desktop)"
  else ko "$1 is $2 (expected $3)"; fi
}
EGRESS=0
expect_tcp_node() {  # the app image has no bash: use node
  local ip=$1 port=$2 want=$3 got
  if dc exec -T app node -e "
    const s=require('net').connect({host:'$ip',port:$port,timeout:3000});
    s.on('connect',()=>process.exit(0));s.on('timeout',()=>process.exit(1));s.on('error',()=>process.exit(1));" 2>/dev/null
  then got=open; else got=blocked; fi
  report "app -> $ip:$port" "$got" "$want"
}

echo "== Health of the containers"
for s in db ejbca-db app nginx ssh; do
  st=$(docker inspect -f '{{.State.Health.Status}}' "$(dc ps -q "$s")" 2>/dev/null)
  [ "$st" = healthy ] && ok "$s is healthy" || ko "$s is ${st:-not running}"
done

echo "== Configuration integrity (HMAC-SHA3-256)"
for s in db ejbca-db app nginx ssh; do
  out=$(dc exec -T "$s" sh /opt/integrity/integrity.sh verify 2>&1)
  [[ $out == "INTEGRITY OK"* ]] && ok "$s: $out" || ko "$s: $out"
done

conf=services/nginx/config/nginx.conf
backup=$(mktemp)
cp "$conf" "$backup"
sed -i.tmp 's/worker_connections 1024/worker_connections 1025/' "$conf" && rm -f "$conf.tmp"
out=$(dc exec -T nginx sh /opt/integrity/integrity.sh verify 2>&1)
[[ $out == *"INTEGRITY FAIL /etc/nginx/cc/nginx.conf"* ]] && ok "modified nginx.conf detected while running" || ko "modified nginx.conf not detected: $out"
dc restart nginx >/dev/null 2>&1; sleep 3
if dc logs --no-log-prefix --tail 5 nginx | grep -q "refusing to start"; then ok "nginx refuses to start with a modified configuration"; else ko "nginx started with a modified configuration"; fi
cp "$backup" "$conf"; rm -f "$backup"
dc up -d nginx >/dev/null 2>&1

man=services/db/integrity/MANIFEST
backup=$(mktemp)
cp "$man" "$backup"
sed -i.tmp '/pg_hba/d' "$man" && rm -f "$man.tmp"
out=$(dc exec -T db sh /opt/integrity/integrity.sh verify 2>&1)
[[ $out == *"manifest was modified"* ]] && ok "removing a line from the manifest is detected" || ko "manifest change not detected: $out"
cp "$backup" "$man"; rm -f "$backup"

echo "== Network segmentation"
expect_tcp nginx 10.20.0.20 3000 open      # DMZ: nginx -> app
expect_tcp nginx 10.30.0.10 5432 blocked   # DMZ cannot reach the Internal zone
expect_tcp_node  10.30.0.10 5432 open      # app -> ORG-DB
expect_tcp_node  10.10.0.20 5432 blocked   # app cannot reach the CA zone
expect_tcp ssh   10.30.0.10 5432 open      # same zone (pg_hba.conf rejects it, see below)
expect_tcp db    10.20.0.20 3000 blocked   # Internal zone cannot reach the DMZ

echo "== No outbound Internet access from the containers"
EGRESS=1
expect_tcp nginx    1.1.1.1 443 blocked
expect_tcp_node     1.1.1.1 443 blocked
expect_tcp db       1.1.1.1 443 blocked
expect_tcp ejbca-db 1.1.1.1 443 blocked   # ca_zone is an internal network
EGRESS=0

echo "== PostgreSQL source restriction (pg_hba.conf)"
out=$(docker run --rm --network cc_internal_zone --ip 10.30.0.99 -e PGCONNECT_TIMEOUT=3 \
        postgres:17.12-trixie psql "host=10.30.0.10 user=postgres dbname=postgres" -c 'select 1' 2>&1)
[[ $out == *"rejects connection"* ]] && ok "connection from 10.30.0.99 rejected by pg_hba.conf" || ko "unexpected: $out"

echo "== Least privilege"
for s in db ejbca-db app nginx; do
  u=$(dc exec -T "$s" id -un 2>/dev/null)
  [ "$u" != root ] && ok "$s runs as '$u'" || ko "$s runs as root"
done
for s in db ejbca-db app nginx ssh; do
  ro=$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$(dc ps -q "$s")")
  nnp=$(docker inspect -f '{{.HostConfig.SecurityOpt}}' "$(dc ps -q "$s")")
  [ "$ro" = true ] && [[ $nnp == *no-new-privileges* ]] && ok "$s: read-only rootfs, no-new-privileges" || ko "$s: ro=$ro opts=$nnp"
done
if dc exec -T nginx sh -c 'echo x > /etc/nginx/cc/x' 2>/dev/null; then ko "nginx config dir is writable"; else ok "nginx config dir is read-only"; fi

echo "== SSH"
port=$(grep -E '^SSH_PORT=' .env 2>/dev/null | cut -d= -f2); port=${port:-2222}
out=$(ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
          -o PreferredAuthentications=password -p "$port" admin@127.0.0.1 true 2>&1)
[[ $out == *"Permission denied (publickey)"* ]] && ok "password authentication refused" || ko "unexpected: $out"
kex=$(ssh -vv -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
          -p "$port" admin@127.0.0.1 true 2>&1 | grep -m1 'kex: algorithm:' | awk '{print $NF}' | tr -d '\r')
[ "$kex" = mlkem768x25519-sha256 ] && ok "key exchange negotiated: $kex" || ko "key exchange negotiated: ${kex:-none}"

echo
echo "Result: $pass passed, $fail failed, $warns warnings"
[ "$fail" -eq 0 ]
