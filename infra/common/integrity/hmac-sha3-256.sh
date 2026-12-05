#!/bin/sh
# HMAC-SHA3-256 (RFC 2104 construction, block size 136 bytes as defined for SHA3-256).
#
# Usage: hmac-sha3-256.sh KEYFILE [FILE]   (reads stdin when FILE is omitted)
# Output: the HMAC as lowercase hex.
#
# Why not `openssl dgst -sha3-256 -hmac "$KEY"`? That puts the key on the command
# line, where any process that can read /proc/<pid>/cmdline sees it. Here the key
# only exists inside this shell (printf is a builtin) and in pipes, and openssl is
# used only as a plain SHA3-256 hash function.
set -eu

BLOCK=136

die() { echo "hmac-sha3-256: $*" >&2; exit 2; }

[ $# -ge 1 ] || die "usage: $0 KEYFILE [FILE]"
keyfile=$1
[ -r "$keyfile" ] || die "cannot read key file"

key=$(tr -d ' \t\r\n' < "$keyfile")
case $key in
  ''|*[!0-9a-fA-F]*) die "key must be hex" ;;
esac
[ $(( ${#key} % 2 )) -eq 0 ] || die "key must have an even number of hex digits"
[ $(( ${#key} / 2 )) -le $BLOCK ] || die "key longer than the block size is not supported"

# Write the bytes of a hex string to stdout.
hex2bin() {
  h=$1
  while [ -n "$h" ]; do
    b=${h%"${h#??}"}
    h=${h#??}
    printf '%b' "\\0$(printf '%o' $(( 0x$b )))"
  done
}

# Write the key padded to BLOCK bytes and XOR-ed with $1 (0x36 = ipad, 0x5c = opad).
keypad() {
  k=$key; n=0
  while [ -n "$k" ]; do
    b=${k%"${k#??}"}
    k=${k#??}
    printf '%b' "\\0$(printf '%o' $(( 0x$b ^ $1 )))"
    n=$((n + 1))
  done
  pad=$(printf '%o' $(( $1 )))
  while [ $n -lt $BLOCK ]; do
    printf '%b' "\\0$pad"
    n=$((n + 1))
  done
}

sha3_hex() { openssl dgst -sha3-256 | awk '{print $NF}'; }

if [ $# -ge 2 ]; then
  [ -r "$2" ] || die "cannot read $2"
  inner=$( { keypad 0x36; cat "$2"; } | sha3_hex )
else
  inner=$( { keypad 0x36; cat; } | sha3_hex )
fi
{ keypad 0x5c; hex2bin "$inner"; } | sha3_hex
