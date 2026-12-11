#!/bin/bash
# Performance of the web service and cost of its security measures (evidence for
# the report, section 3 g). Run on the DMZ VM, as root:
#
#   sudo scripts/perf-web.sh                 N=50 samples per scenario (N=... to change)
#   sudo LOGIN_USER=alice scripts/perf-web.sh   also time the login of an existing user
#
# or from a client on the Internet side (network scenarios only, no CPU/memory):
#   WEB=<Firewall VM WAN address> HTTPS_PORT=443 CA=cc-root-ca.pem scripts/perf-web.sh
# From a client, F makes only 2 failed logins (Fail2ban bans after 3; on the VM the
# requests come from 127.0.0.1, which is never banned). LOGINS=n to change.
#
# Scenarios (each request is a new curl process, i.e. a new TCP + TLS connection,
# unless stated):
#   A  app alone: HTTP to 127.0.0.1:3000, no TLS, no nginx, no WAF   (baseline, DMZ VM only)
#   B  nginx: TLS 1.3 + X25519MLKEM768 + ModSecurity + headers       (the production path)
#   C  the same with X25519 only, D with secp384r1 only              (cost of the key exchange)
#   E  nginx, one keep-alive connection for all requests              (TLS handshake paid once)
#   F  login POST (Argon2id 64 MiB): unknown user [and LOGIN_USER]    (cost of password hashing)
#   G  CPU / memory of nginx and app: idle, under a flood of TLS handshakes, during logins
#
# The requests are paced below the nginx rate limit (20 req/s, burst 40) and the
# login limit (10/min): the limits are security measures, measured by the attacks.
# Results: $OUT (CSV of every sample + summary.txt).
set -u
H=www.cc.local
N=${N:-50}
OUT=${OUT:-/tmp/cc-perf-$(date +%Y%m%d-%H%M%S)}
mkdir -p "$OUT"
LOCAL=0
if [ -z "${WEB:-}" ]; then
  [ "$(id -u)" = 0 ] || { echo "run as root on the DMZ VM (or set WEB= and CA= on a client)" >&2; exit 1; }
  cd "$(dirname "$0")/.."
  LOCAL=1; WEB=127.0.0.1; HTTPS_PORT=${HTTPS_PORT:-8443}
  CA=${CA:-services/nginx/config/tls/ca.pem}
fi
HTTPS_PORT=${HTTPS_PORT:-443}
CA=${CA:?set CA to the CC Root CA (PEM)}
URL=https://$H:$HTTPS_PORT/login
C=(curl -s -o /dev/null --cacert "$CA" --resolve "$H:$HTTPS_PORT:$WEB" -A cc-perf)
W='%{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total} %{http_code}\n'
SUM=$OUT/summary.txt

log() { printf '%s\n' "$*" | tee -a "$SUM"; }
# stats FILE COLUMN: n, mean, median, p95, min, max of a column (seconds -> ms)
stats() {
  awk -v c="$2" '$5 ~ /^2|^3|^4/ {print $c * 1000}' "$1" | sort -n | awk '
    { v[NR] = $1; s += $1 }
    END { if (NR == 0) { print "n=0"; exit }
          p = int(NR * 0.95); if (p < 1) p = 1
          printf "n=%d  mean=%.2f  median=%.2f  p95=%.2f  min=%.2f  max=%.2f ms\n", NR, s/NR, v[int((NR+1)/2)], v[p], v[1], v[NR] }'
}
codes() { awk '{print $5}' "$1" | sort | uniq -c | awk '{printf "%s x%s  ", $2, $1}'; }

run_new() {   # name, extra curl args...: N new connections
  local name=$1; shift
  local f=$OUT/$name.csv i
  : > "$f"
  for ((i = 0; i < N; i++)); do "${C[@]}" "$@" -w "$W" "$URL" >> "$f"; sleep 0.08; done
  log "$name  (HTTP $(codes "$f"))"
  log "    TCP connect          $(stats "$f" 1)"
  [ "$name" = A-app-http ] || log "    TCP + TLS handshake  $(stats "$f" 2)"
  log "    first byte           $(stats "$f" 3)"
  log "    total                $(stats "$f" 4)"
  sleep 3   # refill the rate-limit bucket
}

# Hybrid groups: "Negotiated TLS1.3 group: X"; classical ones: "Peer Temp Key: [ECDH, ]X, n bits".
group_of() {
  timeout 5 openssl s_client -connect "$WEB:$HTTPS_PORT" -servername $H -CAfile "$CA" -groups "$1" </dev/null 2>/dev/null \
    | sed -n -e 's/^Negotiated TLS1.3 group: //p' -e 's/^Peer Temp Key: \(ECDH, \)\{0,1\}\([^,]*\),.*/\2/p' | head -1
}

ctr() { docker ps --filter "label=com.docker.compose.service=$1" -q | head -1; }
dstats() {   # label: one docker stats sample of nginx and app
  local l=$1 n a
  n=$(ctr nginx); a=$(ctr app)
  docker stats --no-stream --format '{{.CPUPerc}} {{.MemUsage}}' "$n" "$a" 2>/dev/null | paste -sd'|' - \
    | awk -F'|' -v l="$l" '{printf "    %-28s nginx: CPU %s  ·  app: CPU %s\n", l, $1, $2}' | tee -a "$SUM"
}

log "== Web service performance ($(date -u +%Y-%m-%dT%H:%M:%SZ), $( [ $LOCAL = 1 ] && echo "on the DMZ VM, loopback" || echo "client -> $WEB:$HTTPS_PORT"), N=$N)"
log "   $( [ $LOCAL = 1 ] && echo "DMZ VM" || echo "client"): $(nproc 2>/dev/null) CPU(s), $(free -m 2>/dev/null | awk '/^Mem:/{print $2 " MiB RAM"}'), $(openssl version | cut -d' ' -f1-2), $(curl --version | head -1 | cut -d' ' -f1-2)"
for g in X25519MLKEM768 X25519 secp384r1; do log "   key exchange offered $g -> negotiated: $(group_of $g)"; done
log ""

if [ $LOCAL = 1 ]; then
  f=$OUT/A-app-http.csv; : > "$f"
  for ((i = 0; i < N; i++)); do curl -s -o /dev/null -A cc-perf -w "$W" http://127.0.0.1:3000/login >> "$f"; done
  log "A-app-http  (HTTP $(codes "$f"))  - baseline, no TLS / nginx / WAF"
  log "    total                $(stats "$f" 4)"
fi
run_new B-nginx-tls13-mlkem --curves X25519MLKEM768
run_new C-nginx-tls13-x25519 --curves X25519
run_new D-nginx-tls13-p384 --curves secp384r1

# E: one connection, N requests (curl reuses it); the first pays the handshake.
f=$OUT/E-keepalive.csv
urls=(); for ((i = 0; i < N && i < 35; i++)); do urls+=(-o /dev/null "$URL"); done
curl -s --cacert "$CA" --resolve "$H:$HTTPS_PORT:$WEB" -A cc-perf --curves X25519MLKEM768 -w "$W" "${urls[@]}" > "$f"
tail -n +2 "$f" > "$OUT/E-keepalive-reused.csv"
log "E-keepalive  (HTTP $(codes "$f")) - $(wc -l < "$f") requests on one TLS connection"
log "    first request total  $(head -1 "$f" | awk '{printf "%.2f ms (handshake %.2f ms)", $4*1000, $2*1000}')"
log "    next requests total  $(stats "$OUT/E-keepalive-reused.csv" 4)"
sleep 3

# F: login. GET the form (anonymous session + CSRF token), then POST a wrong password.
login() {   # user -> "get_total post_total code"
  local j=$OUT/jar t g p csrf
  rm -f "$j"
  g=$("${C[@]}" -c "$j" -b "$j" -w '%{time_total}' "$URL")
  csrf=$(curl -s --cacert "$CA" --resolve "$H:$HTTPS_PORT:$WEB" -A cc-perf -c "$j" -b "$j" "$URL" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -1)
  p=$("${C[@]}" -c "$j" -b "$j" --data-urlencode "csrf=$csrf" --data-urlencode "username=$1" \
        --data-urlencode "password=perf-wrong-password-$RANDOM" --data-urlencode "totp=000000" \
        -w '%{time_total} %{http_code}' "$URL")
  echo "$g $p"
}
f=$OUT/F-login.csv; : > "$f"
users=(perf-nobody); [ -n "${LOGIN_USER:-}" ] && users+=("$LOGIN_USER")
LOGINS=${LOGINS:-$( [ $LOCAL = 1 ] && echo 4 || echo $(( 2 / ${#users[@]} )) )}
for u in "${users[@]}"; do for ((i = 0; i < LOGINS; i++)); do echo "$u $(login "$u")" >> "$f"; sleep 1; done; done
log "F-login  (POST wrong password; nginx allows 10/min, so few samples)"
for u in "${users[@]}"; do
  log "    $(awk -v u="$u" '$1 == u { n++; g += $2; p += $3; c = c " " $4 } END { printf "user %-12s GET %.1f ms  ·  POST (Argon2id) %.1f ms  ·  HTTP%s", u, g/n*1000, p/n*1000, c }' "$f")"
done
[ ${#users[@]} = 2 ] && log "    $(awk '{ p[$1] += $3; n[$1]++ } END { for (u in p) m[++k] = p[u] / n[u] * 1000; d = m[1] - m[2]; if (d < 0) d = -d; printf "existing vs unknown user: %.1f ms apart (the same Argon2id work is done for unknown users)", d }' "$f")"

if [ $LOCAL = 1 ] && command -v docker >/dev/null; then
  log ""
  log "G-resources (docker stats; CPU 100% = one core)"
  dstats "idle"
  pids=()
  for i in 1 2 3 4; do openssl s_time -connect 127.0.0.1:$HTTPS_PORT -new -time 12 > "$OUT/G-s_time-$i.txt" 2>&1 & pids+=($!); done
  sleep 6; dstats "4 clients, TLS handshakes"
  wait "${pids[@]}"
  log "    $(cat "$OUT"/G-s_time-*.txt | awk '/connections in [0-9]+ real seconds/ { c += $1; t = $4 } END { if (t > 0) printf "TLS 1.3 full handshakes, 4 clients: %d in %d s = %.0f per second", c, t, c / t }')"
  # Argon2id (64 MiB per hash) is visible in the memory peak of the app container.
  a=$(ctr app)
  for i in 1 2 3; do login perf-nobody >/dev/null & done; wait
  log "    app memory now / peak since start: $(docker exec "$a" cat /sys/fs/cgroup/memory.current /sys/fs/cgroup/memory.peak 2>/dev/null | awk '{ printf "%s%.0f MiB", (NR > 1 ? " / " : ""), $1 / 1048576 }') (Argon2id: 64 MiB per login being checked)"
fi

log ""
log "Samples: $OUT/*.csv (connect appconnect starttransfer total code, in seconds)"
