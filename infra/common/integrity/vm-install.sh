#!/bin/sh
# Installs the configuration of a native service on a VM (CA VM, Internal VM)
# and protects it with the same HMAC-SHA3-256 mechanism used in the containers.
#
#   vm-install.sh <service> <service dir> [systemd unit]
#
#   e.g. vm-install.sh db  internal-vm/services/db  postgresql@17-main.service
#
# 1. Copies /opt/integrity (scripts) and the systemd units cc-integrity@.{service,timer}.
# 2. Creates the HMAC key /etc/cc/integrity/<service>.key (256 bits, root 0600) if
#    it does not exist. The key never leaves the VM.
# 3. Installs every file of <service dir>/integrity.list at its destination,
#    owned by root (the service user can read its configuration but not change it).
# 4. Writes /etc/cc/integrity/<service>.MANIFEST.
# 5. Verification: before the unit starts (ExecStartPre, the unit refuses to start
#    on a mismatch) and every 60 s (cc-integrity@<service>.timer). Failures are
#    logged as "INTEGRITY FAIL <file>" in the journal.
#
# Run as root after every intended configuration change, then restart the unit.
set -eu

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
[ $# -ge 2 ] || { echo "usage: $0 <service> <service dir> [systemd unit]" >&2; exit 2; }
svc=$1 dir=$2 unit=${3:-}
HERE=$(cd "$(dirname "$0")" && pwd)
ETC=/etc/cc/integrity
KEY=$ETC/$svc.key
MANIFEST=$ETC/$svc.MANIFEST

install -d -m 0755 /opt/integrity
install -m 0755 "$HERE/integrity.sh" "$HERE/hmac-sha3-256.sh" /opt/integrity/
install -m 0644 "$HERE/systemd/cc-integrity@.service" "$HERE/systemd/cc-integrity@.timer" /etc/systemd/system/

install -d -m 0700 "$ETC"
if [ ! -s "$KEY" ]; then
  ( umask 077; openssl rand -hex 32 > "$KEY" )
  echo "created  $KEY"
fi

# Install the files: "<file relative to dir> <destination> [mode]"
grep -v '^#' "$dir/integrity.list" | grep -v '^[[:space:]]*$' | while read -r src dst mode; do
  install -d -m 0755 "$(dirname "$dst")"
  install -o root -g root -m "${mode:-0644}" "$dir/$src" "$dst"
  echo "install  $dst"
done

sh /opt/integrity/integrity.sh generate "$KEY" "$dir/integrity.list" "$dir" "$MANIFEST"
chmod 600 "$MANIFEST"

if [ -n "$unit" ]; then
  d=/etc/systemd/system/$unit.d
  install -d -m 0755 "$d"
  cat > "$d/cc-integrity.conf" <<EOF
# Configuration integrity: the unit refuses to start if the check fails.
# '+' runs the check as root (the key is root-only), whatever User= the unit has.
[Service]
ExecStartPre=+/opt/integrity/integrity.sh verify $MANIFEST $KEY
EOF
fi

systemctl daemon-reload
systemctl enable --now "cc-integrity@$svc.timer" >/dev/null
sh /opt/integrity/integrity.sh verify "$MANIFEST" "$KEY"
