#!/bin/bash
# Tests of the Docker host / DMZ (evidence for the report, section 3 f).
# Run from anywhere with the stack up:  scripts/test-base.sh
# The VMs have their own tests: ../internal-vm/test.sh and ../ca-vm/pki/test-pki.sh.
set -u
cd "$(dirname "$0")/.."

pass=0; fail=0
ok()   { echo "  PASS  $*"; pass=$((pass + 1)); }
ko()   { echo "  FAIL  $*"; fail=$((fail + 1)); }
warn() { echo "  WARN  $*"; warns=$((warns + 1)); }
warns=0
# The flows to the VMs and to the Internet exist only in the lab (ipvlan on the
# DMZ segment, Firewall VM as gateway). With docker-compose.dev.yml (Docker
# Desktop) they are reported as warnings.
desktop=true
[ "$(docker network inspect -f '{{.Driver}}' cc_dmz 2>/dev/null)" = ipvlan ] && desktop=false
dc()   { docker compose "$@"; }

# expect_tcp SERVICE IP PORT open|blocked
expect_tcp() {
  local svc=$1 ip=$2 port=$3 want=$4 got
  if dc exec -T "$svc" timeout 3 bash -c "echo > /dev/tcp/$ip/$port" 2>/dev/null; then got=open; else got=blocked; fi
  report "$svc -> $ip:$port" "$got" "$want"
}
report() {  # report LABEL GOT WANT
  if [ "$2" = "$3" ]; then ok "$1 is $2"
  elif [ "$LAB" = 1 ] && $desktop; then warn "$1 is $2 (expected $3; lab only, not in dev mode)"
  else ko "$1 is $2 (expected $3)"; fi
}
LAB=0
expect_tcp_node() {  # the app image has no bash: use node
  local ip=$1 port=$2 want=$3 got
  if dc exec -T app node -e "
    const s=require('net').connect({host:'$ip',port:$port,timeout:3000});
    s.on('connect',()=>process.exit(0));s.on('timeout',()=>process.exit(1));s.on('error',()=>process.exit(1));" 2>/dev/null
  then got=open; else got=blocked; fi
  report "app -> $ip:$port" "$got" "$want"
}

echo "== Health of the containers"
for s in app nginx; do
  st=$(docker inspect -f '{{.State.Health.Status}}' "$(dc ps -q "$s")" 2>/dev/null)
  [ "$st" = healthy ] && ok "$s is healthy" || ko "$s is ${st:-not running}"
done

echo "== Configuration integrity (HMAC-SHA3-256)"
for s in app nginx; do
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

man=services/nginx/integrity/MANIFEST
backup=$(mktemp)
cp "$man" "$backup"
sed -i.tmp '/nginx.conf/d' "$man" && rm -f "$man.tmp"
out=$(dc exec -T nginx sh /opt/integrity/integrity.sh verify 2>&1)
[[ $out == *"manifest was modified"* ]] && ok "removing a line from the manifest is detected" || ko "manifest change not detected: $out"
cp "$backup" "$man"; rm -f "$backup"

echo "== Network segmentation (through the Firewall VM)"
expect_tcp nginx 10.20.0.20 3000 open      # DMZ: nginx -> app (same segment)
LAB=1
expect_tcp nginx 10.10.0.10 8080 open      # nginx -> EJBCA OCSP/CRL (CA VM)
expect_tcp nginx 10.30.0.10 5432 blocked   # nginx cannot reach ORG-DB
expect_tcp_node  10.30.0.10 5432 open      # app -> ORG-DB (Internal VM)
expect_tcp_node  10.10.0.10 8080 blocked   # app cannot reach the CA VM
expect_tcp_node  10.10.0.10 8443 blocked   # EJBCA admin UI only through the SSH tunnel
expect_tcp_node  10.30.0.10 22   blocked   # SSH only from outside (DNAT), not from the DMZ

echo "== No outbound Internet access from the containers"
expect_tcp nginx    1.1.1.1 443 blocked
expect_tcp_node     1.1.1.1 443 blocked
LAB=0

echo "== Least privilege"
for s in app nginx; do
  u=$(dc exec -T "$s" id -un 2>/dev/null)
  [ "$u" != root ] && ok "$s runs as '$u'" || ko "$s runs as root"
done
for s in app nginx; do
  ro=$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$(dc ps -q "$s")")
  nnp=$(docker inspect -f '{{.HostConfig.SecurityOpt}}' "$(dc ps -q "$s")")
  [ "$ro" = true ] && [[ $nnp == *no-new-privileges* ]] && ok "$s: read-only rootfs, no-new-privileges" || ko "$s: ro=$ro opts=$nnp"
done
if dc exec -T nginx sh -c 'echo x > /etc/nginx/cc/x' 2>/dev/null; then ko "nginx config dir is writable"; else ok "nginx config dir is read-only"; fi

echo
echo "Result: $pass passed, $fail failed, $warns warnings"
[ "$fail" -eq 0 ]
