#!/bin/bash
# Runs the four attacks in order and saves the output as evidence in
# Docs/evidence/<date>/attack-*.txt. After each attack it stops so the Firewall
# VM side can be collected (and the ban lifted) on the console:
#   sudo infra/attacks/fw-evidence.sh <attacker IP> --unban | tee -a fw-attack-N.txt
#
#   TARGET=<fw WAN> CA=cc-root-ca.pem HOST_CA=ssh_host_ca.pub [KNOWN=alice:<pw>] \
#     infra/attacks/run-all.sh [0 1 2 3 4]
set -u
: "${TARGET:?set TARGET}" "${CA:?set CA}" "${HOST_CA:?set HOST_CA}"
cd "$(dirname "$0")"
OUT=../../Docs/evidence/$(date +%F); mkdir -p "$OUT"
for n in ${@:-0 1 2 3 4}; do
  s=$(ls ${n}0-*.sh 2>/dev/null | head -1); [ "$n" = 0 ] && s=00-recon.sh
  [ -n "$s" ] || { echo "no attack $n"; continue; }
  f=$OUT/attack-${s%.sh}.txt
  echo ">>> $s -> $f"
  ./"$s" 2>&1 | tee "$f"
  echo
  echo ">>> Done. On the Firewall VM console: sudo infra/attacks/fw-evidence.sh <attacker IP> --unban"
  echo ">>> and save its output as $OUT/fw-${s%.sh}.txt. Press Enter to continue."
  read -r _ </dev/tty
done
