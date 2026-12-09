#!/bin/sh
# (Re)generates the integrity manifest of each service from its integrity.list,
# using that service's HMAC key from ../secrets.
#
# Run it after every intended configuration change, then restart the service.
#   scripts/gen-manifests.sh            # all services
#   scripts/gen-manifests.sh nginx db   # only some
set -eu

cd "$(dirname "$0")/.."
INTEGRITY=../common/integrity/integrity.sh

services=${*:-"root-ca ejbca ejbca-db db app nginx ssh"}

for svc in $services; do
  dir="services/$svc"
  key="secrets/integrity_key_$svc"
  mkdir -p "$dir/integrity"
  [ -f "$dir/integrity.list" ] || { echo "skip     $svc (no integrity.list)"; continue; }
  [ -r "$key" ] || { echo "missing $key: run scripts/gen-secrets.sh first" >&2; exit 1; }
  sh "$INTEGRITY" generate "$key" "$dir/integrity.list" "$dir" "$dir/integrity/MANIFEST"
done
