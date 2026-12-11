#!/bin/bash
# Tests of the log channel (rsyslog, RELP over TLS 1.3) and of Fail2ban
# (evidence for the report). Run as root, first on the DMZ, Internal and CA VMs
# (each sends a marker line), then on the Firewall VM (checks that the markers
# arrived, the TLS policy, the jails and the ban):
#   sudo ../common/logging/test-logs.sh
# The role comes from the addresses of the VM, as in log-tls.sh (LOG_ROLE=...).
set -u
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
HERE=$(cd "$(dirname "$0")" && pwd)

pass=0; fail=0
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
ko() { echo "  FAIL  $*"; fail=$((fail + 1)); }
verify() { sh /opt/integrity/integrity.sh verify "/etc/cc/integrity/$1.MANIFEST" "/etc/cc/integrity/$1.key" 2>&1; }

has_addr() { ip -4 -o addr show 2>/dev/null | awk '{ split($4, p, "/"); print p[1] }' | grep -qx "$1"; }
role=${LOG_ROLE:-}
if [ -z "$role" ]; then
  if   has_addr 10.10.0.1;  then role=server
  elif has_addr 10.20.0.10; then role=dmz
  elif has_addr 10.30.0.10; then role=internal
  elif has_addr 10.10.0.10; then role=ca
  fi
fi
case $role in
  server) svcs="rsyslog log-tls fail2ban" conf=/etc/rsyslog.d/10-cc-log-server.conf ;;
  dmz|internal|ca) svcs="rsyslog log-tls" conf=/etc/rsyslog.d/10-cc-log-forward.conf ;;
  *) echo "unknown VM: set LOG_ROLE=server|dmz|internal|ca" >&2; exit 2 ;;
esac
echo "role: $role"

echo "== Services and integrity"
units=rsyslog; [ "$role" = server ] && units="rsyslog fail2ban"
for u in $units; do systemctl is-active -q "$u" && ok "$u is active" || ko "$u is $(systemctl is-active "$u")"; done
for s in $svcs; do
  systemctl is-active -q "cc-integrity@$s.timer" && ok "integrity timer of $s is active" || ko "integrity timer of $s is not active"
  out=$(verify "$s"); [[ $out == "INTEGRITY OK"* ]] && ok "$s: $out" || ko "$s: $out"
done
cp "$conf" /root/cc-log-conf.bak
echo "# test" >> "$conf"
out=$(verify rsyslog); [[ $out == *"INTEGRITY FAIL $conf"* ]] && ok "modified $conf detected" || ko "not detected: $out"
cp /root/cc-log-conf.bak "$conf"; rm -f /root/cc-log-conf.bak
systemctl cat rsyslog 2>/dev/null | grep -q 'log-tls.MANIFEST' && ok "rsyslog checks the TLS files (log-tls) before it starts" || ko "no ExecStartPre for log-tls"
[ "$(stat -c '%U %a' /etc/cc/log-tls/key.pem 2>/dev/null)" = "root 600" ] && ok "private key root 0600" || ko "private key: $(stat -c '%U %a' /etc/cc/log-tls/key.pem 2>&1)"
st=$("$HERE/log-tls.sh" status 2>&1)
grep -q -- '-> valid, chains to the pinned CC Root CA' <<<"$st" && ok "log certificate valid ($(grep -m1 subject= <<<"$st" | sed 's/^ *//'))" || ko "log certificate: $(grep -m1 -E 'NOT valid|none yet' <<<"$st")"

if [ "$role" != server ]; then
  echo "== Forwarding to the Firewall VM"
  gw=$(getent hosts log.cc.local | awk '{print $1}')
  case $role in dmz) want=10.20.0.1 ;; internal) want=10.30.0.1 ;; ca) want=10.10.0.1 ;; esac
  [ "$gw" = "$want" ] && ok "log.cc.local = $gw (Firewall VM in this zone)" || ko "log.cc.local = '$gw' (expected $want)"
  marker="CC-LOG-TEST $role $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  logger -p auth.notice -t cc-log-test "$marker"
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    ss -Htn state established '( dport = :6514 )' | grep -q "$want:6514" && break; sleep 1
  done
  ss -Htn state established '( dport = :6514 )' | grep -q "$want:6514" \
    && ok "RELP/TLS connection established to $want:6514" || ko "no connection to $want:6514 (journalctl -u rsyslog)"
  echo "  INFO  marker sent: \"$marker\" (checked by test-logs.sh on the Firewall VM)"
  if [ "$role" = dmz ] && command -v docker >/dev/null; then
    for c in $(docker ps -q 2>/dev/null); do
      n=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$c")
      d=$(docker inspect -f '{{.HostConfig.LogConfig.Type}}' "$c")
      [ "$d" = journald ] && ok "container $n logs to journald (tag $n)" || ko "container $n uses the $d log driver"
    done
  fi
else
  echo "== Log server (RELP over TLS 1.3, 6514)"
  ss -Hltn '( sport = :6514 )' | grep -q 6514 && ok "listening on 6514" || ko "nothing listens on 6514"
  rules=$(nft list chain inet cc_fw input 2>/dev/null)
  for a in 10.10.0.10 10.20.0.10 10.30.0.10; do
    grep -q "ip saddr $a tcp dport 6514" <<<"$rules" && ok "nftables input: 6514 accepted from $a" || ko "no 6514 rule for $a"
  done
  [ "$(grep -c 'dport 6514' <<<"$rules")" = 3 ] && ok "6514 accepted only from the three VMs" || ko "unexpected 6514 rules: $(grep 'dport 6514' <<<"$rules")"
  # stdin open for 1 s: in TLS 1.3 the server refuses a missing client certificate
  # with an alert sent after the handshake; with </dev/null s_client could close
  # the connection before reading it (the "certificate required" check was flaky).
  s() { sleep 1 | timeout 6 openssl s_client -connect 10.10.0.1:6514 -servername log.cc.local -CAfile /etc/cc/log-tls/ca.pem "$@" 2>&1; }
  out=$(s)
  grep -q 'Protocol: TLSv1.3' <<<"$out" && ok "TLS 1.3" || ko "protocol: $(grep -m1 Protocol <<<"$out")"
  grep -q 'Negotiated TLS1.3 group: X25519MLKEM768' <<<"$out" && ok "key exchange X25519MLKEM768 (hybrid post-quantum)" || ko "group: $(grep -m1 'group' <<<"$out")"
  grep -q 'Verify return code: 0 (ok)' <<<"$out" && ok "server certificate verifies against the CC chain" || ko "server certificate: $(grep -m1 'Verify return' <<<"$out")"
  grep -q 'certificate required' <<<"$out" && ok "client without a certificate refused (certificate required)" || ko "client without a certificate was not refused"
  out=$(s -tls1_2); grep -qE 'alert protocol version|no protocols available' <<<"$out" && ok "TLS 1.2 refused" || ko "TLS 1.2 not refused"
  out=$(s -groups P-256); grep -q 'handshake failure' <<<"$out" && ok "classical P-256 only: refused" || ko "P-256 not refused"
  # The server certificate as a client certificate: chain OK, but not a permitted name.
  out=$(s -cert /etc/cc/log-tls/cert.pem -key /etc/cc/log-tls/key.pem; sleep 1)
  journalctl -u rsyslog --since "-20s" --no-pager 2>/dev/null | grep -qE "no permited name|not permitted|certificate verify failed|Certificate error" \
    && ok "valid CC certificate with a name not in permittedPeer (log.cc.local): refused" || ko "log.cc.local accepted as a client"

  echo "== Logs received (markers of test-logs.sh on each VM, last 24 h)"
  for v in "10.20.0.10 DMZ" "10.30.0.10 Internal" "10.10.0.10 CA"; do
    set -- $v
    f=/var/log/cc/$1/cc-log-test.log
    last=$(tail -1 "$f" 2>/dev/null)
    if [ -n "$last" ] && [ $(( $(date +%s) - $(date -d "${last%% *}" +%s 2>/dev/null || echo 0) )) -lt 86400 ]; then
      ok "$2 VM -> $f: ${last#* }"
    else
      ko "no recent marker from the $2 VM in $f (run test-logs.sh there first)"
    fi
  done
  for f in /var/log/cc/10.30.0.10/sshd-session.log /var/log/cc/10.20.0.10/app.log /var/log/cc/10.20.0.10/nginx.log; do
    [ -s "$f" ] && ok "$f: $(wc -l < "$f") line(s)" || echo "  INFO  $f is still empty"
  done

  echo "== Fail2ban: jails"
  jails=$(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:\s*//p' | tr -d ' ')
  [ "$jails" = "cc-app-login,cc-nginx-login-limit,cc-nginx-modsecurity,cc-sshd" ] && ok "jails: $jails" || ko "jails: $jails"
  for j in cc-sshd cc-app-login cc-nginx-login-limit; do
    m=$(fail2ban-client get $j maxretry); t=$(fail2ban-client get $j findtime); b=$(fail2ban-client get $j bantime)
    [ "$m" = 3 ] && [ "$t" = 600 ] && [ "$b" = 1800 ] && ok "$j: banned after 3 failures in 10 min, for 30 min" || ko "$j: maxretry $m findtime $t bantime $b"
  done
  ig=$(fail2ban-client get cc-sshd ignoreip | tr -d '|`-' | xargs)
  for z in 10.10.0.0/24 10.20.0.0/24 10.30.0.0/24; do grep -q "$z" <<<"$ig" && ok "never bans the zone $z" || ko "ignoreip without $z"; done

  echo "== Fail2ban: filters (lines in the format of the log server)"
  t=$(mktemp -d); now=$(date +%Y-%m-%dT%H:%M:%S.000000%:z)
  chk() {   # filter  expected  description  lines...
    local flt=$1 want=$2 what=$3 got; shift 3
    printf "$now %s\n" "$@" > "$t/l"
    got=$(fail2ban-regex "$t/l" /etc/fail2ban/filter.d/$flt.conf 2>/dev/null | sed -n 's/^Lines: .* \([0-9]*\) matched.*/\1/p')
    [ "$got" = "$want" ] && ok "$flt: $what ($got matched)" || ko "$flt: $what (matched $got, expected $want)"
  }
  chk cc-sshd 4 "failed connections" \
    "internal sshd-session: Connection closed by authenticating user admin 203.0.113.7 port 50122 [preauth]" \
    "internal sshd-session: Connection closed by invalid user root 203.0.113.7 port 50124 [preauth]" \
    "internal sshd-session: Disconnecting authenticating user admin 203.0.113.7 port 50126: Too many authentication failures [preauth]" \
    "internal sshd-session: Disconnected from invalid user oracle 203.0.113.7 port 50128 [preauth]"
  chk cc-sshd 0 "not counted: success, session limit, scanner" \
    "internal sshd-session: Accepted publickey for admin from 203.0.113.7 port 50130 ssh2: ED25519-CERT SHA256:x ID admin (serial 4) CA ED25519 SHA256:y" \
    "internal sshd-session: fatal: Access denied for user admin by PAM account configuration [preauth]" \
    "internal sshd-session: Connection closed by 203.0.113.7 port 50132 [preauth]"
  printf "$now %s\n" "internal sshd-session: Connection closed by invalid user x 198.51.100.9 port 1 [preauth] 203.0.113.7 port 50134 [preauth]" > "$t/l"
  got=$(fail2ban-regex -o ip "$t/l" /etc/fail2ban/filter.d/cc-sshd.conf 2>/dev/null | xargs)
  [ "$got" = 203.0.113.7 ] && ok "cc-sshd: address injected in the user name ignored, real peer counted ($got)" || ko "cc-sshd: injected user name gave '$got'"
  chk cc-app-login 3 "LOGIN FAIL (password, unknown user, TOTP)" \
    "dmz app: LOGIN FAIL ip=203.0.113.8 user=alice reason=password" \
    "dmz app: LOGIN FAIL ip=203.0.113.8 user=<invalid> reason=user" \
    "dmz app: LOGIN FAIL ip=203.0.113.8 user=bob reason=totp"
  chk cc-app-login 0 "not counted: LOGIN OK, other programs" \
    "dmz app: LOGIN OK ip=203.0.113.8 user=alice" \
    "dmz nginx: LOGIN FAIL ip=203.0.113.8 user=alice reason=password"
  chk cc-nginx-modsecurity 1 "ModSecurity denial" \
    'dmz nginx: 2026/12/11 01:46:47 [error] 782#782: *109 [client 203.0.113.9] ModSecurity: Access denied with code 403 (phase 2). Matched "x"'
  chk cc-nginx-modsecurity 0 "address injected in the request (access log) not counted" \
    'dmz nginx: 198.51.100.5 - [11/Dec/2026:01:46:52 +0000] "GET /?2026/12/11 01:46:47 [error] 1#1: *1 [client 203.0.113.99] ModSecurity: Access denied with code 403 HTTP/2.0" 404 1'
  chk cc-nginx-limit 1 "limit_req zone login" \
    'dmz nginx: 2026/12/11 01:46:52 [error] 784#784: *151 limiting requests, excess: 10.976 by zone "login", client: 203.0.113.10, server: www.cc.local, request: "POST /login HTTP/2.0", host: "www.cc.local:8443"'
  chk cc-nginx-limit 0 "zone site (general rate limit) not counted" \
    'dmz nginx: 2026/12/11 01:46:52 [error] 784#784: *152 limiting requests, excess: 40.5 by zone "site", client: 203.0.113.10, server: www.cc.local, request: "GET / HTTP/2.0", host: "www.cc.local:8443"'
  rm -rf "$t"

  echo "== Fail2ban: ban in nftables (forward hook)"
  ip=192.0.2.123
  fail2ban-client set cc-sshd banip $ip >/dev/null 2>&1
  nft list set inet f2b-table addr-set-cc-sshd 2>/dev/null | grep -q "$ip" && ok "banned address in inet f2b-table" || ko "$ip not in addr-set-cc-sshd"
  nft list chain inet f2b-table f2b-chain 2>/dev/null | grep -q 'hook forward priority filter - 1' && ok "f2b-chain: hook forward, priority -1 (before inet cc_fw)" || ko "f2b-chain hook: $(nft list chain inet f2b-table f2b-chain 2>&1 | grep hook)"
  nft list chain inet f2b-table f2b-chain 2>/dev/null | grep -q '@addr-set-cc-sshd drop' && ok "banned addresses dropped (all ports)" || ko "no drop rule for addr-set-cc-sshd"
  fail2ban-client set cc-sshd unbanip $ip >/dev/null 2>&1
  nft list set inet f2b-table addr-set-cc-sshd 2>/dev/null | grep -q "$ip" && ko "$ip still banned" || ok "unban removes it"
  jl=/etc/fail2ban/jail.d/10-cc-jails.local
  cp "$jl" /root/cc-jails.bak; sed -i 's/^maxretry = 5/maxretry = 500/' "$jl"
  out=$(verify fail2ban); [[ $out == *"INTEGRITY FAIL $jl"* ]] && ok "modified jail (maxretry 500) detected" || ko "not detected: $out"
  cp /root/cc-jails.bak "$jl"; rm -f /root/cc-jails.bak
fi

echo
echo "Result: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
