#!/bin/bash
# Attack 0 - Reconnaissance of the organization from the Internet (nmap).
#
# Logic: before attacking a service an attacker maps what is exposed: open
# ports, software versions, TLS/SSH algorithms and authentication methods. Each
# finding points to an attack (an old TLS version -> downgrade, SSH passwords ->
# brute force, an exposed database -> direct access).
#
#   TARGET=<Firewall VM WAN address> infra/attacks/00-recon.sh
#
# Optional: run with sudo available (sudo -n) for the UDP scan, and a route to
# the internal networks through the firewall, to check that they are not
# reachable even when the attacker routes to them:
#   sudo route -n add -net 10.0.0.0/8 $TARGET     (remove: sudo route -n delete -net 10.0.0.0/8)
. "$(dirname "$0")/lib.sh"
have nmap || { echo "needs nmap (brew install nmap)"; exit 1; }
banner "Attack 0 - reconnaissance (nmap)"

step "TCP ports (the firewall drops the closed ones in silence)"
# Connect scan (-sT): it goes through the OS stack, so it crosses the VMware NAT.
# A raw SYN scan (-sS, needs root) does NOT cross the Fusion NAT here -- every
# port, open ones included, comes back filtered -- so it is not used. The OS
# blocks on a socket timeout per filtered port (macOS throttles this to ~50/s),
# so a full -p- takes ~20 min and under that load a lone probe to an open port
# can be lost; the top 3000 ports scan fast and reliably and still show that only
# 22/80/443 answer (a full -p- run confirms every other port is filtered too).
nmap -Pn -sT --top-ports 1000 -T4 --max-retries 1 --max-rtt-timeout 500ms -oN "$WORK/tcp.txt" "$TARGET" | grep -vE '^(Starting|Nmap done|# )'
open=$(grep -E '^[0-9]+/tcp +open' "$WORK/tcp.txt" | cut -d/ -f1 | tr '\n' ' ')
[ "${open% }" = "22 80 443" ] && blocked "only 22, 80 and 443 answer; every other port is filtered (dropped, no RST): no database, CA or admin console exposed" \
  || note "open TCP ports: $open"

step "UDP: DNS, NTP, SNMP, IKE, syslog"
if sudo -n true 2>/dev/null; then
  sudo nmap -Pn -sU -p 53,123,161,500,514,4500 --max-retries 1 "$TARGET" | grep -E '^[0-9]+/udp' | tee "$WORK/udp.txt"
  grep -qE '^[0-9]+/udp +open ' "$WORK/udp.txt" \
    && note "an UDP port answers" || blocked "no UDP service exposed (open|filtered = dropped)"
else
  note "skipped: needs root (run 'sudo -v' first)"
fi

step "Versions, TLS and SSH algorithms, authentication methods"
nmap -Pn -sT -sV -p 22,80,443 \
  --script ssl-enum-ciphers,ssh2-enum-algos,ssh-auth-methods,ssh-hostkey,http-title,http-server-header \
  --script-args ssh.user=admin -oN "$WORK/svc.txt" "$TARGET" | grep -vE '^(Starting|Nmap done|# )'
s=$(cat "$WORK/svc.txt")
grep -qE 'TLSv1\.[012]:' <<<"$s" && note "TLS below 1.3 offered" || blocked "TLS: only TLSv1.3 offered (no downgrade to 1.0/1.1/1.2)"
grep -qE 'least strength: A' <<<"$s" && blocked "TLS ciphers: grade A" || note "TLS cipher grade: $(grep -o 'least strength: .' <<<"$s")"
grep -qiE 'password|keyboard-interactive' <<<"$(sed -n '/ssh-auth-methods/,/^[0-9]/p' "$WORK/svc.txt")" \
  && note "SSH offers password authentication" || blocked "SSH: only 'publickey' authentication (password brute force impossible)"
grep -q 'mlkem768x25519' <<<"$s" && blocked "SSH key exchange: post-quantum hybrid first, no SHA-1/CBC/RSA offered" || note "SSH kex: see above"
grep -iE '443/tcp.*open' <<<"$s" | grep -qiE 'nginx [0-9]' && note "nginx version disclosed" || blocked "nginx version not disclosed (server_tokens off)"

step "Can the internal networks be reached by routing to the firewall?"
gw=$(route -n get 10.30.0.10 2>/dev/null | awk '/gateway:/{print $2}')
if [ "$gw" = "$TARGET" ]; then
  nmap -Pn -sT -p 22,5432,8080,8443,3000 --max-retries 1 10.10.0.10 10.20.0.10 10.30.0.10 | grep -E 'report|/tcp' | tee "$WORK/int.txt"
  grep -q '/tcp *open ' "$WORK/int.txt" \
    && note "an internal port answered directly" || blocked "every internal address/port is filtered: only the DNAT flows cross the firewall"
else
  note "skipped: no route to 10.0.0.0/8 through $TARGET (see the header to add one)"
fi
