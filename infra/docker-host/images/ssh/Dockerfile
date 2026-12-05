# OpenSSH server (Debian trixie ships OpenSSH 10, with mlkem768x25519-sha256).
# Certificate authentication with the SSH CA, pam_limits and PermitOpen are
# configured in step 4; the base stage runs sshd with public-key-only auth.
FROM debian:trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server openssl \
 && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
 && useradd --create-home --shell /bin/bash admin \
 && passwd -l admin

COPY --from=common --chmod=0555 integrity/ /opt/integrity/
COPY --chmod=0555 start-sshd.sh /usr/local/sbin/start-sshd.sh

EXPOSE 22
ENTRYPOINT ["/opt/integrity/entrypoint.sh", "/usr/local/sbin/start-sshd.sh"]

HEALTHCHECK --interval=60s --timeout=20s --start-period=10s --retries=1 \
  CMD /bin/sh /opt/integrity/integrity.sh verify >/dev/null && /usr/sbin/sshd -t -f /etc/ssh/cc/sshd_config || exit 1
