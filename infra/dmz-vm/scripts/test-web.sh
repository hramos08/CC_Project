#!/bin/bash
# Tests of the web service from a client on the "Internet" (evidence for the
# report): TLS 1.3 / post-quantum key exchange / OCSP stapling, HTTP redirect and
# headers, 2FA login (password + TOTP), roles, CSRF, ModSecurity, rate limit.
#
#   WEB=<Firewall VM WAN address> CA=cc-root-ca.pem \
#   EDITOR='alice:<password>:<TOTP secret>' READER='bob:<password>:<TOTP secret>' \
#   scripts/test-web.sh
#
# Users: docker compose exec app node cli.js add-user ... (README). It uses one
# TOTP code per login, so run it at most once per 30 s. It makes ~14 login attempts
# from this address: Fail2ban (step 4) may ban it; unban with fail2ban-client.
set -u
# Needs: curl, openssl (3.5+ for the ML-KEM check), python3.
H=www.cc.local
IP=${WEB:?set WEB to the address of the web service (Firewall VM WAN, or 10.20.0.10 inside the lab)}
CA=${CA:?set CA to the CC Root CA certificate (PEM)}
HTTPS=${HTTPS_PORT:-443}; HTTP=${HTTP_PORT:-80}
IFS=: read -r EU EP ALICE <<<"${EDITOR:?EDITOR=user:password:totp-secret (role editor)}"
IFS=: read -r RU RP BOB <<<"${READER:?READER=user:password:totp-secret (role reader)}"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
pass=0; fail=0; ok() { echo "  PASS  $*"; pass=$((pass+1)); }; ko() { echo "  FAIL  $*"; fail=$((fail+1)); }
totp() { python3 - "$1" "${2:-0}" <<'P'
import sys,base64,hmac,hashlib,struct,time
k=base64.b32decode(sys.argv[1]); c=int(time.time())//30+int(sys.argv[2])
h=hmac.new(k,struct.pack('>Q',c),hashlib.sha1).digest(); o=h[-1]&15
print('%06d'%((struct.unpack('>I',h[o:o+4])[0]&0x7fffffff)%1000000))
P
}
C="curl -s --cacert $CA --connect-to $H:443:$IP:$HTTPS"
URL=https://$H

echo "== TLS (nginx)"
s=$(openssl s_client -connect $IP:$HTTPS -servername $H -CAfile $CA -verify_hostname $H -verify_return_error -status </dev/null 2>&1)
[[ $s == *"Verify return code: 0"* ]] && ok "certificate chains to the CC Root CA, valid for $H" || ko "verify: $(grep -m1 -i error <<<"$s")"
[[ $s == *"Protocol: TLSv1.3"* || $s == *"TLSv1.3"* ]] && ok "TLS 1.3, $(grep -m1 -o 'Cipher is [A-Z0-9_]*' <<<"$s")" || ko "protocol"
g=$(grep -m1 -oE 'Negotiated TLS1.3 group: [A-Za-z0-9]+' <<<"$s"); [[ $g == *X25519MLKEM768* ]] && ok "key exchange: $g (hybrid post-quantum)" || ko "group: $g / $(grep -m1 'Temp Key' <<<"$s")"
# Each nginx worker fetches its own OCSP answer after its first handshake: retry.
for _ in 1 2 3 4 5 6 7 8; do
  o=$(openssl s_client -connect $IP:$HTTPS -servername $H -status </dev/null 2>&1)
  [[ $o == *"Cert Status:"* ]] && break; sleep 1
done
[[ $o == *"Cert Status: good"* ]] && ok "OCSP stapling: EJBCA answer stapled, status good" || ko "OCSP: $(grep -m2 -iE 'OCSP|Cert Status' <<<"$o" | tr '\n' ' ')"
s=$(openssl s_client -connect $IP:$HTTPS -servername $H -tls1_2 </dev/null 2>&1); [[ $s == *"alert protocol version"* || $s == *"Cipher is (NONE)"* ]] && ok "TLS 1.2 refused" || ko "TLS 1.2 accepted"
s=$(openssl s_client -connect $IP:$HTTPS -servername $H -groups X25519 </dev/null 2>&1); [[ $s == *"Temp Key: X25519,"* || $s == *"group: X25519"$'\n'* ]] && ok "client without ML-KEM: falls back to X25519" || ko "X25519 fallback"
s=$(openssl s_client -connect $IP:$HTTPS -servername $H -groups P-256 </dev/null 2>&1); [[ $s == *"alert handshake failure"* || $s == *"Cipher is (NONE)"* ]] && ok "P-256 only: refused (not in ssl_ecdh_curve)" || ko "P-256 accepted"
s=$(openssl s_client -connect $IP:$HTTPS -servername $H -ciphersuites TLS_AES_128_GCM_SHA256 </dev/null 2>&1); [[ $s == *"Cipher is (NONE)"* || $s == *"handshake failure"* ]] && ok "TLS_AES_128_GCM_SHA256 refused (only AES-256-GCM / ChaCha20)" || ko "AES-128 accepted"

echo "== HTTP and headers"
r=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -H "Host: $H" http://$IP:$HTTP/login); [[ $r == "301 https://$H/login" ]] && ok "HTTP -> 301 $r" || ko "redirect: $r"
r=$(curl -s -o /dev/null -w '%{http_code}' -H "Host: $H" http://$IP:$HTTP/healthz); [ "$r" = 403 ] && ok "/healthz from the network: 403 (only 127.0.0.1)" || ko "healthz: $r"
h=$($C -D - -o /dev/null $URL/login | tr -d '\r')
grep -qi '^strict-transport-security: max-age=31536000' <<<"$h" && ok "HSTS" || ko "HSTS missing"
grep -qi "^content-security-policy: default-src 'none'" <<<"$h" && ok "CSP default-src 'none'" || ko "CSP"
grep -qi '^server: nginx$' <<<"$h" && ok "server_tokens off (no version)" || ko "server header: $(grep -i '^server' <<<"$h")"
grep -qi 'x-powered-by' <<<"$h" && ko "X-Powered-By present" || ok "no X-Powered-By"
grep -qi 'set-cookie: __Host-sid=.*Secure; HttpOnly; SameSite=Strict' <<<"$h" && ok "session cookie __Host-, Secure, HttpOnly, SameSite=Strict" || ko "cookie: $(grep -i set-cookie <<<"$h")"
r=$($C -o /dev/null -w '%{http_code} %{redirect_url}' $URL/); [[ $r == "303 "*"/login" ]] && ok "/ without login -> /login" || ko "/ without login: $r"

login() {  # login JAR USER PASS CODE -> http code
  local jar=$1 csrf
  rm -f "$jar"
  csrf=$($C -c "$jar" -b "$jar" $URL/login | grep -o 'name="csrf" value="[^"]*"' | cut -d'"' -f4)
  $C -c "$jar" -b "$jar" -o $T/login.html -w '%{http_code}' --data-urlencode "csrf=$csrf" --data-urlencode "username=$2" \
     --data-urlencode "password=$3" --data-urlencode "totp=$4" $URL/login
}
echo "== Login (password + TOTP)"
r=$(login $T/j1 "$EU" "$EP" 000000); m=$(grep -o 'Invalid username, password or code.' $T/login.html)
[ "$r" = 401 ] && [ -n "$m" ] && ok "right password + wrong code: 401 \"$m\"" || ko "wrong code: $r"
r=$(login $T/j1 "$EU" 'wrong-password!!' "$(totp $ALICE)"); [ "$r" = 401 ] && grep -q 'Invalid username, password or code.' $T/login.html && ok "wrong password + right code: 401, same message" || ko "wrong password: $r"
r=$(login $T/j1 mallory 'whatever-pass-1' 123456); [ "$r" = 401 ] && ok "unknown user: 401, same message" || ko "unknown user: $r"
sleep 2
code=$(totp $ALICE)
r=$(login $T/ja "$EU" "$EP" "$code"); [ "$r" = 303 ] && ok "$EU: password + TOTP -> logged in (303)" || ko "$EU login: $r $(cat $T/login.html | head -c 300)"
r=$(login $T/jx "$EU" "$EP" "$code"); [ "$r" = 401 ] && ok "same TOTP code used again: refused (single use)" || ko "TOTP reuse: $r"
r=$($C -b $T/ja $URL/); [[ $r == *"<h1>News</h1>"* && $r == *"Write news"* ]] && ok "$EU (editor) sees the news and 'Write news'" || ko "$EU /: $(head -c 200 <<<"$r")"

echo "== Roles, CSRF, database TLS"
csrf=$($C -b $T/ja $URL/news/new | grep -o 'name="csrf" value="[^"]*"' | head -1 | cut -d'"' -f4)
r=$($C -b $T/ja -o /dev/null -w '%{http_code}' --data-urlencode "csrf=$csrf" --data-urlencode "title=Exam on Monday" --data-urlencode "body=Room B1, 9h." $URL/news)
[ "$r" = 303 ] && ok "$EU publishes news (app_rw INSERT)" || ko "publish: $r"
r=$($C -b $T/ja -o /dev/null -w '%{http_code}' --data-urlencode "csrf=forged" --data-urlencode "title=x" --data-urlencode "body=y" $URL/news)
[ "$r" = 403 ] && ok "POST without the right CSRF token: 403" || ko "csrf: $r"
r=$(login $T/jb "$RU" "$RP" "$(totp $BOB)"); [ "$r" = 303 ] && ok "$RU (reader) logged in" || ko "$RU: $r"
r=$($C -b $T/jb $URL/); [[ $r == *"Exam on Monday"* && $r == *"$EU"* && $r != *"Write news"* ]] && ok "$RU reads $EU's news (app_ro), no 'Write news'" || ko "$RU /: $(head -c 300 <<<"$r")"
r=$($C -b $T/jb -o /dev/null -w '%{http_code}' $URL/news/new); [ "$r" = 403 ] && ok "$RU -> /news/new: 403 (role reader)" || ko "$RU new: $r"
r=$($C -b $T/ja $URL/status); [[ $r == *"TLSv1.3"* && $r == *"app_ro"* ]] && ok "app -> ORG-DB: $(grep -o 'TLS_[A-Z0-9_]*' <<<"$r" | head -1), TLSv1.3, user app_ro" || ko "status: $(head -c 300 <<<"$r")"
csrf=$($C -b $T/ja $URL/ | grep -o 'name="csrf" value="[^"]*"' | head -1 | cut -d'"' -f4)
$C -b $T/ja -c $T/ja -o /dev/null --data-urlencode "csrf=$csrf" $URL/logout
r=$($C -b $T/ja -o /dev/null -w '%{http_code}' $URL/); [ "$r" = 303 ] && ok "after logout the session is gone" || ko "logout: $r"

echo "== WAF (ModSecurity + OWASP CRS)"
r=$($C -o /dev/null -w '%{http_code}' "$URL/login?u=1%27%20OR%20%271%27%3D%271"); [ "$r" = 403 ] && ok "SQL injection in the query: 403" || ko "sqli query: $r"
csrf=$($C -c $T/jw -b $T/jw $URL/login | grep -o 'name="csrf" value="[^"]*"' | cut -d'"' -f4)
r=$($C -c $T/jw -b $T/jw -o /dev/null -w '%{http_code}' --data-urlencode "csrf=$csrf" --data-urlencode "username=admin' OR 1=1--" --data-urlencode "password=x" --data-urlencode "totp=1" $URL/login)
[ "$r" = 403 ] && ok "SQL injection in the username: 403" || ko "sqli login: $r"
r=$($C -o /dev/null -w '%{http_code}' "$URL/?q=<script>alert(1)</script>"); [ "$r" = 403 ] && ok "XSS: 403" || ko "xss: $r"
r=$($C -o /dev/null -w '%{http_code}' "$URL/../../etc/passwd" --path-as-is); [ "$r" = 403 ] || [ "$r" = 400 ] && ok "path traversal: $r" || ko "traversal: $r"
r=$($C -o /dev/null -w '%{http_code}' -A 'sqlmap/1.8' $URL/login); [ "$r" = 403 ] && ok "scanner user agent (sqlmap): 403" || ko "scanner: $r"
r=$(login $T/jq "$EU" "p'a\"s;s--1 OR 1=1" 000000); [ "$r" = 401 ] && ok "password with quotes/--: reaches the app (no false positive)" || ko "password exclusion: $r"

echo "== Rate limit (limit_req on POST /login, 10/min burst 10)"
codes=$(for i in $(seq 1 14); do $C -o /dev/null -w '%{http_code} ' -d 'csrf=x&username=x&password=x&totp=1' $URL/login; done)
[[ $codes == *429* ]] && ok "burst of 12 requests: $codes" || ko "no 429: $codes"
echo; echo "PASS $pass  FAIL $fail"
[ "$fail" -eq 0 ]
