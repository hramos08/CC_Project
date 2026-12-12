#!/bin/bash
# Blue-team side of the attacks: run on the Firewall VM console (as root) after
# each attack. Shows what the defenders saw (Fail2ban jails, the nftables ban
# set, the log lines of the attacker received from the VMs over RELP/TLS, the
# firewall's own drop/rate-limit log) and optionally lifts the ban, so that the
# next attack can run.
#
#   sudo infra/attacks/fw-evidence.sh <attacker IP> [--unban] | tee -a evidence.txt
#
# The ban drops every port in the forward chain, so the attacker machine (also
# the administrator's Mac in the lab) cannot reach the bastion until --unban.
set -u
IP=${1:?usage: $0 <attacker IP> [--unban]}
[ "$(id -u)" = 0 ] || { echo "run as root (sudo)"; exit 1; }
echo "=================================================================="
echo "== Firewall VM view of $IP  ($(date '+%Y-%m-%d %H:%M:%S %Z'))"
echo "=================================================================="
echo; echo "--- Fail2ban jails"
for j in cc-app-login cc-nginx-login-limit cc-nginx-modsecurity cc-sshd; do
  fail2ban-client status "$j" 2>/dev/null | sed -n 's/.*Currently failed:\s*/failed now: /p; s/.*Total failed:\s*/failed total: /p; s/.*Currently banned:\s*/banned now: /p; s/.*Total banned:\s*/banned total: /p; s/.*Banned IP list:\s*/banned: /p' \
    | paste -sd ' ' - | sed "s/^/$j: /"
done
echo; echo "--- Fail2ban log (this address)"
grep -h -- "$IP" /var/log/fail2ban.log 2>/dev/null | grep -E 'Found|Ban|Unban|Increase' | tail -15
echo; echo "--- nftables ban table (inet f2b-table)"
nft list table inet f2b-table 2>/dev/null | grep -E 'set|elements|drop|hook' | head -20
echo; echo "--- What the services reported about $IP (received over RELP/TLS)"
for f in /var/log/cc/10.20.0.10/app.log /var/log/cc/10.20.0.10/nginx.log /var/log/cc/10.30.0.10/sshd-session.log; do
  [ -f "$f" ] || continue
  c=$(grep -c -- "$IP" "$f")
  echo "[$f] $c lines; last 6:"
  grep -- "$IP" "$f" | tail -6 | cut -c1-220 | sed 's/^/  /'
done
echo; echo "--- Firewall log (drops and SSH rate limit, last 10 min)"
journalctl -k --since -10min --no-pager 2>/dev/null | grep -E "CC-FW (SSH RATE|DROP)" | grep -- "SRC=$IP" | tail -8 | cut -c1-200
echo "SSH RATE lines: $(journalctl -k --since -10min --no-pager 2>/dev/null | grep -c "CC-FW SSH RATE.*SRC=$IP")"

if [ "${2:-}" = --unban ]; then
  echo; echo "--- Unban"
  fail2ban-client unban "$IP"
fi
