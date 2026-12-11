#!/bin/bash
# Tests of the SSH server of the Internal VM from the administrator's computer
# (the "Internet"): certificate login, host certificate, refusals, forwarding
# limits, session limit (evidence for the report).
#
#   SSH_HOST=<firewall-wan-ip> KEY=~/.ssh/cc_admin HOST_CA=ssh_host_ca.pub ./test-ssh.sh
#
#   KEY       private key of the administrator; its certificate is KEY-cert.pub
#             (fetched through the bootstrap entry if missing)
#   HOST_CA   host CA public key (fingerprint checked against the CA VM console):
#             the server must present a host certificate signed by it
#   SSH_PORT  default 22 (VirtualBox NAT: 2222)
#   EXPIRED / REVOKED   optional: a certificate (of KEY) that is expired / revoked,
#             e.g. make ssh-sign-user ... VALIDITY=20250101:20250102 on the CA VM
#
# Needs: OpenSSH client 9.9+ (for mlkem768x25519-sha256), ssh-keygen. Takes ~2 min
# (pauses after each refused login, see pause()).
set -u
H=${SSH_HOST:?set SSH_HOST to the Firewall VM WAN address (or 10.30.0.10 inside the lab)}
P=${SSH_PORT:-22}
KEY=${KEY:-$HOME/.ssh/cc_admin}
CERT=$KEY-cert.pub
ALIAS=ssh.cc.local
T=$(mktemp -d); trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$T"' EXIT
pass=0; fail=0
# sshd refuses a source address for a while after failed authentications
# (PerSourcePenalties: 5 s each, enforced from 15 s): every expected refusal is
# followed by a pause, so the next test is not refused because of the previous one.
pause() { sleep 6; }
ok() { echo "  PASS  $*"; pass=$((pass + 1)); }
ko() { echo "  FAIL  $*"; fail=$((fail + 1)); }

if [ -n "${HOST_CA:-}" ]; then
  echo "@cert-authority $ALIAS $(cat "$HOST_CA")" > "$T/known_hosts"; strict=yes
else
  : > "$T/known_hosts"; strict=accept-new
fi
base=(-p "$P" -o HostKeyAlias=$ALIAS -o UserKnownHostsFile="$T/known_hosts" -o StrictHostKeyChecking=$strict
      -o BatchMode=yes -o ConnectTimeout=10 -o IdentitiesOnly=yes -o ControlMaster=no -o ControlPath=none)
# Certificate login: the key + its certificate. Plain login: a copy of the key without a certificate.
cp "$KEY" "$T/plain"; chmod 600 "$T/plain"
plain() { ssh "${base[@]}" -i "$T/plain" "$@"; }

# A previous run may have left this address penalised: wait until sshd answers.
for _ in $(seq 1 40); do
  ssh-keyscan -T 5 -p "$P" "$H" 2>/dev/null | grep -q ssh-ed25519 && break
  echo "  (sshd does not answer this address yet: penalty of earlier failures, waiting)"; sleep 15
done

echo "== Bootstrap (plain key: may only print its certificate)"
out=$(plain admin@"$H" id 2>&1)
if [[ $out == ssh-ed25519-cert-v01@openssh.com* ]]; then
  ok "plain admin key: no shell ('id' answered with the certificate)"
  [ -s "$CERT" ] || { printf '%s\n' "$out" > "$CERT"; echo "        (certificate saved as $CERT)"; }
elif [[ $out == *"Permission denied"* ]]; then
  ok "plain admin key refused (bootstrap off)"
else
  ko "plain admin key: $(head -c 200 <<<"$out")"
fi
r=$(plain -o ExitOnForwardFailure=yes -W 10.10.0.10:8443 admin@"$H" </dev/null 2>&1)
[[ $r == *"prohibited"* || $r == *"denied"* || $r == ssh-ed25519-cert* || -z $r ]] && ok "plain admin key: no forwarding" || ko "plain key forwarding: $r"
[ -s "$CERT" ] || { ko "no certificate $CERT"; echo; echo "PASS $pass  FAIL $fail"; exit 1; }
ssh-keygen -L -f "$CERT" | grep -E 'Key ID|Serial|Valid|Signing CA' | sed 's/^ */        /'

certopt=(-i "$KEY" -o CertificateFile="$CERT")
cert() { ssh "${base[@]}" "${certopt[@]}" "$@"; }

echo "== Certificate login, server identity, cryptography"
r=$(cert -v admin@"$H" 'id -un' 2>"$T/v")
[ "$r" = admin ] && ok "certificate of the CC SSH user CA: logged in as admin" || ko "certificate login: $r $(grep -iE 'denied|error' "$T/v" | head -2)"
if [ "$strict" = yes ]; then
  grep -q 'Server host certificate' "$T/v" && ok "server presented a host certificate signed by the pinned host CA (no TOFU)" \
    || ko "host certificate: $(grep -i 'host' "$T/v" | head -2)"
fi
kex=$(sed -n 's/.*kex: algorithm: \([^ ]*\).*/\1/p' "$T/v" | head -1 | tr -d '\r'); ciph=$(sed -n 's/.*kex: server->client cipher: \([^ ]*\).*/\1/p' "$T/v" | head -1)
[[ $kex == mlkem768x25519-sha256* || $kex == sntrup761x25519-sha512* ]] && ok "key exchange $kex (hybrid post-quantum)" || ko "key exchange: $kex"
[[ $ciph == chacha20-poly1305@openssh.com || $ciph == aes256-gcm@openssh.com ]] && ok "cipher $ciph" || ko "cipher: $ciph"
r=$(ssh "${base[@]}" -i "$KEY" -o CertificateFile="$CERT" -o KexAlgorithms=curve25519-sha256 -o Ciphers=aes128-ctr admin@"$H" true 2>&1)
[[ $r == *"no matching cipher"* ]] && ok "weak cipher aes128-ctr refused" || ko "aes128-ctr: $r"; pause

echo "== Refused"
r=$(ssh "${base[@]}" -o PubkeyAuthentication=no -o PreferredAuthentications=password,keyboard-interactive admin@"$H" true 2>&1)
[[ $r == *"Permission denied (publickey)"* ]] && ok "password / keyboard-interactive not offered: $r" || ko "password: $r"; pause
ssh-keygen -q -t ed25519 -N '' -f "$T/other" -C other
r=$(ssh "${base[@]}" -i "$T/other" admin@"$H" true 2>&1)
[[ $r == *"Permission denied"* ]] && ok "unknown key refused" || ko "unknown key: $r"; pause
ssh-keygen -q -t ed25519 -N '' -f "$T/fakeca" -C fake-ca
ssh-keygen -q -s "$T/fakeca" -I forged -n admin -V -5m:+1h "$T/other.pub"
r=$(ssh "${base[@]}" -i "$T/other" -o CertificateFile="$T/other-cert.pub" admin@"$H" true 2>&1)
[[ $r == *"Permission denied"* ]] && ok "certificate with principal admin from another CA refused" || ko "forged CA: $r"; pause
r=$(cert root@"$H" true 2>&1)
[[ $r == *"Permission denied"* ]] && ok "root login refused (PermitRootLogin no, AllowUsers admin)" || ko "root: $r"; pause
for v in EXPIRED REVOKED; do
  f=${!v:-}; [ -n "$f" ] || continue
  # Offer only the certificate (otherwise the client falls back to the plain key,
  # which gets no shell either: the bootstrap entry only prints the certificate).
  r=$(ssh "${base[@]}" -i "$KEY" -o CertificateFile="$f" -o PubkeyAcceptedAlgorithms=ssh-ed25519-cert-v01@openssh.com admin@"$H" true 2>&1)
  [[ $r == *"Permission denied"* ]] && ok "$v certificate refused" || ko "$v certificate: $r"; pause
done

echo "== Forwarding (PermitOpen)"
fwd() { cert -o ExitOnForwardFailure=yes -W "$1" admin@"$H" </dev/null 2>&1 | head -c 300; }
for t in 10.10.0.10:8443 10.10.0.10:22; do
  r=$(fwd "$t"); [[ $r != *"prohibited"* && $r != *"failed"* ]] && ok "-L/-W to $t allowed" || ko "$t: $r"
done
for t in 10.30.0.10:5432 10.10.0.10:8080 127.0.0.1:22 1.1.1.1:443; do
  r=$(fwd "$t"); [[ $r == *"prohibited"* ]] && ok "-W to $t refused (administratively prohibited)" || ko "$t: $r"
done
r=$(timeout 8 ssh "${base[@]}" -i "$KEY" -o CertificateFile="$CERT" -o ExitOnForwardFailure=yes -N -R 9999:127.0.0.1:22 admin@"$H" 2>&1)
[[ $r == *"remote port forwarding failed"* || $r == *"prohibited"* ]] && ok "remote forwarding (-R) refused" || ko "-R: $r"
r=$(cert -A admin@"$H" 'echo ${SSH_AUTH_SOCK:-none}' 2>/dev/null)
[ "$r" = none ] && ok "agent forwarding refused" || ko "agent forwarding: $r"

echo "== Simultaneous sessions (limit 5, all users)"
sleep 2
pids=()
for i in 1 2 3 4 5; do
  ssh "${base[@]}" "${certopt[@]}" -N admin@"$H" 2>/dev/null & pids+=($!)   # $! is ssh itself
  sleep 1
done
sleep 2
alive=0; for p in "${pids[@]}"; do kill -0 "$p" 2>/dev/null && alive=$((alive + 1)); done
[ "$alive" = 5 ] && ok "5 simultaneous connections open (ssh -N)" || ko "only $alive of 5 connections stayed open"
# Exact match: the refusal message itself contains "in" ("admin@...", "Connection closed by ... login").
r=$(cert admin@"$H" 'echo in' 2>&1); [ "$r" != in ] && ok "6th login refused: $(tail -1 <<<"$r")" || ko "6th login allowed"; pause
r=$(cert -W 10.10.0.10:8443 admin@"$H" </dev/null 2>&1 | head -c 200); [[ $r == *denied* || $r == *closed* || -z $r ]] && ok "6th connection cannot forward either" || ko "6th -W: $r"; pause
kill "${pids[@]}" 2>/dev/null; wait "${pids[@]}" 2>/dev/null; sleep 2
r=$(cert admin@"$H" 'echo in' 2>&1); [ "$r" = in ] && ok "after closing them: login works again" || ko "after close: $r"
# ssh takes the first value of an option: the multiplexing commands need their own list.
mux=(-p "$P" -o HostKeyAlias=$ALIAS -o UserKnownHostsFile="$T/known_hosts" -o StrictHostKeyChecking=$strict
     -o BatchMode=yes -o IdentitiesOnly=yes "${certopt[@]}" -o ControlPath="$T/mux")
ssh "${mux[@]}" -o ControlMaster=yes -o ControlPersist=30 -f -N admin@"$H" 2>/dev/null
ssh "${mux[@]}" admin@"$H" 'sleep 6' 2>/dev/null & s1=$!; sleep 2
r=$(ssh "${mux[@]}" admin@"$H" 'echo s2' 2>&1); wait "$s1" 2>/dev/null
ssh "${mux[@]}" -O exit admin@"$H" 2>/dev/null
# The client then falls back to a new connection, which is counted like any other.
[[ $r == *"open failed"* || $r == *"Session open refused"* ]] && ok "MaxSessions 1: a second session in the same connection refused (\"$(grep -o 'Session open refused[^.]*' <<<"$r" | head -1)\")" || ko "multiplexing: $r"

echo
echo "PASS $pass  FAIL $fail"
[ "$fail" -eq 0 ]
