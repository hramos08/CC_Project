# Common functions of the red-team scripts (sourced, not run).
#
# The attacker is a machine on the "Internet" (the Mac, on the WAN side of the
# Firewall VM). TARGET is the WAN address of the Firewall VM: everything the
# organization exposes (443/80 -> DMZ nginx, 22 -> Internal VM sshd) is there.
#
# Fail2ban bans the attacker in the forward hook of the Firewall VM (all ports,
# 30 min, doubling on each repeat). Once banned, this machine cannot reach the
# lab at all, not even through the SSH bastion, so the ban is lifted on the
# Firewall VM console: attacks/fw-evidence.sh <attacker IP> --unban
set -u
TARGET=${TARGET:?set TARGET to the Firewall VM WAN address (e.g. 172.16.164.143)}
WWW=www.cc.local
HTTPS_PORT=${HTTPS_PORT:-443}; HTTP_PORT=${HTTP_PORT:-80}; SSH_PORT=${SSH_PORT:-22}
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
WORK=$(mktemp -d)
cleanup() { kill $(jobs -p) 2>/dev/null; wait 2>/dev/null
            [ -f "$WORK/rogue.pid" ] && kill "$(cat "$WORK/rogue.pid")" 2>/dev/null; rm -rf "$WORK"; }
trap cleanup EXIT
START=$SECONDS

ts()    { printf '[%s +%03ds]' "$(date +%H:%M:%S)" $((SECONDS - START)); }
say()   { echo "$(ts) $*"; }
title() { echo; echo "=================================================================="; echo "== $*"; echo "=================================================================="; }
step()  { echo; echo "--- $*"; }
# Verdict of one attack step, from the attacker's point of view.
blocked() { echo "$(ts) RESULT  BLOCKED    $*"; }
success() { echo "$(ts) RESULT  SUCCEEDED  $*"; }
note()    { echo "$(ts) NOTE    $*"; }

have() { command -v "$1" >/dev/null 2>&1; }

# tcp_open PORT [SECONDS]: is TARGET:PORT reachable from here?
tcp_open() { timeout "${2:-3}" bash -c "exec 3<>/dev/tcp/$TARGET/$1" >/dev/null 2>&1; }

# HTTPS request to the real site (SNI and Host www.cc.local, address TARGET).
# No --cacert: the attacker does not need to trust the server to attack it.
web() { curl -sk --max-time 8 --connect-to "$WWW:443:$TARGET:$HTTPS_PORT" "$@"; }

# Wait until the lab answers again on 443 and 22 (after a Fail2ban ban).
wait_unbanned() {
  local why=${1:-}
  if tcp_open "$HTTPS_PORT" && tcp_open "$SSH_PORT"; then return 0; fi
  say "the lab does not answer on $HTTPS_PORT/$SSH_PORT: this address is banned${why:+ ($why)}."
  say "On the Firewall VM console run:  sudo infra/attacks/fw-evidence.sh $(attacker_ip) --unban"
  say "Waiting (polling every 10 s, up to ${UNBAN_WAIT:-2400} s) ..."
  local t=0
  while [ "$t" -lt "${UNBAN_WAIT:-2400}" ]; do
    sleep 10; t=$((t + 10))
    tcp_open "$HTTPS_PORT" && tcp_open "$SSH_PORT" && { say "reachable again after ${t}s"; return 0; }
  done
  say "still banned after ${t}s: giving up"; return 1
}

# Source address the lab sees (the WAN address of this machine towards TARGET).
attacker_ip() {
  local ifc
  ifc=$(route -n get "$TARGET" 2>/dev/null | awk '/interface:/{print $2}')
  [ -n "$ifc" ] && ipconfig getifaddr "$ifc" 2>/dev/null || echo '<attacker IP>'
}

banner() {
  title "$1"
  echo "date      $(date '+%Y-%m-%d %H:%M:%S %Z')"
  echo "attacker  $(attacker_ip) ($(uname -sm))"
  echo "target    $TARGET  (443/80 -> DMZ nginx, 22 -> Internal VM sshd)"
}
