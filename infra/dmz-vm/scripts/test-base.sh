#!/bin/bash
# Tests of the DMZ VM (evidence for the report, section 3 f). Run on the DMZ VM.
# Run from anywhere with the stack up:  scripts/test-base.sh
# The VMs have their own tests: ../internal-vm/test.sh and ../ca-vm/pki/test-pki.sh.
set -u
cd "$(dirname "$0")/.."

pass=0; fail=0
ok()   { echo "  PASS  $*"; pass=$((pass + 1)); }
ko()   { echo "  FAIL  $*"; fail=$((fail + 1)); }
warn() { echo "  WARN  $*"; warns=$((warns + 1)); }
warns=0
# Flows to the other VMs and to the Internet need the Firewall VM; if this host is
# not 10.20.0.10 (e.g. a local test on a laptop) they are reported as warnings.
desktop=true
ip -4 -br addr 2>/dev/null | grep -q '10.20.0.10/' && desktop=false
dc()   { docker compose "$@"; }

# expect_tcp SERVICE IP PORT open|blocked
expect_tcp() {
  local svc=$1 ip=$2 port=$3 want=$4 got
  if dc exec -T "$svc" timeout 3 bash -c "echo > /dev/tcp/$ip/$port" 2>/dev/null; then got=open; else got=blocked; fi
  report "$svc -> $ip:$port" "$got" "$want"
}
report() {  # report LABEL GOT WANT
  if [ "$2" = "$3" ]; then ok "$1 is $2"
  elif [ "$LAB" = 1 ] && $desktop; then warn "$1 is $2 (expected $3; needs the lab network)"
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
# The refused start left nginx in Docker's restart loop, whose back-off delay grows:
# "up -d" does not cut it short, so restart it now and wait until it runs again
# (otherwise the next tests exec into a container that is still "restarting").
dc restart nginx >/dev/null 2>&1
for _ in $(seq 30); do dc exec -T nginx true >/dev/null 2>&1 && break; sleep 1; done

man=services/nginx/integrity/MANIFEST
backup=$(mktemp)
cp "$man" "$backup"
sed -i.tmp '/nginx.conf/d' "$man" && rm -f "$man.tmp"
out=$(dc exec -T nginx sh /opt/integrity/integrity.sh verify 2>&1)
[[ $out == *"manifest was modified"* ]] && ok "removing a line from the manifest is detected" || ko "manifest change not detected: $out"
cp "$backup" "$man"; rm -f "$backup"

echo "== Listening sockets (host network)"
if ss -Hltn 'sport = :3000' | grep -q '127.0.0.1:3000' && ! ss -Hltn 'sport = :3000' | grep -qv '127.0.0.1:3000'; then
  ok "app listens only on 127.0.0.1:3000 (reachable only from nginx)"
else ko "app sockets: $(ss -Hltn 'sport = :3000')"; fi
hc=$(nft list chain inet cc_host input 2>/dev/null)   # once: "nft | grep -q" fails with pipefail (SIGPIPE)
grep -q 'policy drop' <<<"$hc" && ok "host firewall: input policy drop" || ko "host firewall input policy"

echo "== TLS material (step 3)"
ss -Hltn 'sport = :8443' | grep -q ':8443' && ok "nginx listens on 8443 (HTTPS)" || ko "nothing on 8443"
st=$(scripts/tls.sh status 2>&1)
[[ $st == *"valid, chains to the pinned CC Root CA"* ]] && ok "nginx certificate chains to the pinned CC Root CA" || ko "nginx certificate: $(grep -m1 -E 'NOT|none' <<<"$st")"
[[ $st == *"issuer=CN=CC Issuing CA"*"nextUpdate"* ]] && ok "app has the CRLs of the CC CAs ($(grep -c nextUpdate <<<"$st"))" || ko "app CRLs missing: scripts/tls.sh crl"
systemctl is-active -q cc-crl.timer && ok "cc-crl.timer active (CRLs refreshed every hour)" || ko "cc-crl.timer not active"
hs=$(timeout 5 openssl s_client -connect 127.0.0.1:8443 -servername www.cc.local -CAfile services/nginx/config/tls/ca.pem \
       -verify_hostname www.cc.local -verify_return_error </dev/null 2>&1)
[[ $hs == *"Verify return code: 0"* && $hs == *X25519MLKEM768* ]] && ok "TLS 1.3 handshake with X25519MLKEM768, certificate valid for www.cc.local" \
  || ko "handshake: $(grep -m1 -iE 'error|alert|group' <<<"$hs")"
[ "$(stat -c %a secrets 2>/dev/null)" = 700 ] && ok "secrets/ (nginx key, passwords) is 0700" || ko "secrets/ is $(stat -c %a secrets)"
r=$(dc exec -T app node -e "fetch('http://127.0.0.1:3000/health').then(r=>console.log(r.status))" 2>/dev/null)
[ "$r" = 200 ] && ok "app answers on 127.0.0.1:3000 (behind nginx)" || ko "app health: $r"

echo "== Network segmentation (through the Firewall VM)"
expect_tcp nginx 127.0.0.1 3000 open      # nginx -> app (loopback)
LAB=1
expect_tcp nginx 10.10.0.10 8080 open      # DMZ -> EJBCA OCSP/CRL (CA VM)
expect_tcp_node  10.30.0.10 5432 open      # DMZ -> ORG-DB (Internal VM)
expect_tcp_node  10.10.0.10 8443 blocked   # EJBCA admin UI only through the SSH tunnel
expect_tcp_node  10.10.0.10 5432 blocked   # EJBCA-DB is not on the network
expect_tcp_node  10.30.0.10 22   blocked   # SSH only from outside (DNAT), not from the DMZ

echo "== No outbound Internet access"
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
