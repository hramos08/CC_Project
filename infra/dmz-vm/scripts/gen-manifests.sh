#!/bin/sh
# (Re)generates the integrity manifest of each service from its integrity.list,
# using that service's HMAC key from ../secrets.
#
# Run it after every intended configuration change, then restart the service.
#   scripts/gen-manifests.sh            # all services
#   scripts/gen-manifests.sh nginx      # only some
set -eu

cd "$(dirname "$0")/.."
INTEGRITY=../common/integrity/integrity.sh

services=${*:-"app nginx"}

for svc in $services; do
  dir="services/$svc"
  key="secrets/integrity_key_$svc"
  mkdir -p "$dir/integrity"
  [ -f "$dir/integrity.list" ] || { echo "skip     $svc (no integrity.list)"; continue; }
  [ -r "$key" ] || { echo "missing $key: run scripts/gen-secrets.sh first" >&2; exit 1; }
  # Files that do not exist yet (TLS files before scripts/tls.sh) are left out,
  # with a notice: the manifest covers what is installed. The service itself
  # refuses to work without them (nginx does not start, the app does not connect).
  list=$(mktemp)
  grep -v '^#' "$dir/integrity.list" | grep -v '^[[:space:]]*$' | while read -r src dst; do
    if [ -e "$dir/$src" ]; then echo "$src $dst"; else echo "skip     $dir/$src (not installed yet)" >&2; fi
  done > "$list"
  sh "$INTEGRITY" generate "$key" "$list" "$dir" "$dir/integrity/MANIFEST"
  rm -f "$list"
done
