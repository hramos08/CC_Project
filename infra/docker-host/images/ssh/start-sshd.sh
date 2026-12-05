#!/bin/sh
# The host key is a Docker secret (bind mount, 0644). sshd refuses private keys
# readable by others, so it is copied to a root-only tmpfs before sshd starts.
set -eu
install -d -m 0700 /run/sshd-keys /run/sshd
install -m 0600 /run/secrets/ssh_host_ed25519_key /run/sshd-keys/ssh_host_ed25519_key
exec /usr/sbin/sshd -D -e -f /etc/ssh/cc/sshd_config
