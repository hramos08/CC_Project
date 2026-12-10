#!/bin/sh
# Configuration integrity check based on HMAC-SHA3-256.
#
#   integrity.sh verify   [MANIFEST] [KEYFILE]
#   integrity.sh generate KEYFILE LIST BASEDIR OUT_MANIFEST
#
# Manifest format (one line per protected file, plus a trailer that authenticates
# the manifest itself, so that removing or reordering lines is also detected):
#
#   # cc-integrity v1
#   <hmac>  <absolute path inside the container / VM>
#   ...
#   #END <hmac of all the previous lines>
#
# LIST (input of `generate`) has one entry per line: "<path relative to BASEDIR> <path in the container / VM> [mode]"
# (the mode is used only by vm-install.sh).
# Blank lines and lines starting with '#' are ignored.
#
# Defaults for `verify` (used by the entrypoint and the HEALTHCHECK):
#   INTEGRITY_MANIFEST=/opt/integrity/manifest/MANIFEST
#   INTEGRITY_KEY=/run/secrets/integrity_key
# On the VMs the manifest and key are /etc/cc/integrity/<service>.{MANIFEST,key}
# (see vm-install.sh) and are always passed explicitly.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
HMAC="$HERE/hmac-sha3-256.sh"

# Messages go to stderr (the journal, on a VM). In a container, when we are not
# PID 1 (HEALTHCHECK, docker exec), they also go to the stderr of PID 1 so that
# they show up in `docker logs`.
log() {
  echo "$*" >&2
  if [ -f /.dockerenv ] && [ "$$" != 1 ] && [ -w /proc/1/fd/2 ]; then
    echo "$*" > /proc/1/fd/2 2>/dev/null || true
  fi
}

verify() {
  manifest=${1:-${INTEGRITY_MANIFEST:-/opt/integrity/manifest/MANIFEST}}
  key=${2:-${INTEGRITY_KEY:-/run/secrets/integrity_key}}

  if [ ! -r "$manifest" ]; then log "INTEGRITY FAIL manifest missing: $manifest"; return 1; fi
  if [ ! -r "$key" ];      then log "INTEGRITY FAIL key missing: $key";           return 1; fi

  trailer=$(grep '^#END ' "$manifest" | tail -n 1 | cut -d' ' -f2)
  body_mac=$(sed '/^#END /,$d' "$manifest" | sh "$HMAC" "$key")
  if [ -z "$trailer" ] || [ "$trailer" != "$body_mac" ]; then
    log "INTEGRITY FAIL $manifest (manifest was modified)"
    return 1
  fi

  fails=0; count=0
  entries=$(sed '/^#END /,$d' "$manifest" | grep -v '^#' || true)
  while read -r expected path; do
    [ -n "$expected" ] || continue
    count=$((count + 1))
    if [ ! -r "$path" ]; then
      log "INTEGRITY FAIL $path (missing)"; fails=$((fails + 1)); continue
    fi
    actual=$(sh "$HMAC" "$key" "$path")
    if [ "$actual" != "$expected" ]; then
      log "INTEGRITY FAIL $path"; fails=$((fails + 1))
    fi
  done <<EOF
$entries
EOF

  if [ "$fails" -ne 0 ]; then
    log "INTEGRITY FAIL $fails of $count file(s)"
    return 1
  fi
  echo "INTEGRITY OK $count file(s)"
}

generate() {
  [ $# -eq 4 ] || { echo "usage: $0 generate KEYFILE LIST BASEDIR OUT_MANIFEST" >&2; exit 2; }
  key=$1 list=$2 base=$3 out=$4
  tmp="$out.tmp.$$"
  echo "# cc-integrity v1" > "$tmp"
  grep -v '^#' "$list" | grep -v '^[[:space:]]*$' | while read -r src dst _mode; do
    [ -n "$dst" ] || { echo "bad line in $list: $src" >&2; exit 1; }
    [ -r "$base/$src" ] || { echo "missing file: $base/$src" >&2; exit 1; }
    printf '%s  %s\n' "$(sh "$HMAC" "$key" "$base/$src")" "$dst" >> "$tmp"
  done
  printf '#END %s\n' "$(sh "$HMAC" "$key" < "$tmp")" >> "$tmp"
  mv "$tmp" "$out"
  echo "wrote $out ($(grep -vc '^#' "$out") file(s))"
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in
  verify)   verify "$@" ;;
  generate) generate "$@" ;;
  *) echo "usage: $0 {verify [MANIFEST] [KEYFILE] | generate KEYFILE LIST BASEDIR OUT}" >&2; exit 2 ;;
esac
