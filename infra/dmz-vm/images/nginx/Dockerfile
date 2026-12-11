# Nginx reverse proxy with ModSecurity v3 + OWASP CRS 4 (Debian trixie, OpenSSL 3.5
# for X25519MLKEM768, runs as the unprivileged user nginx). TLS 1.3, OCSP stapling
# and the WAF set-up are in services/nginx/config (mounted read-only, integrity).
FROM owasp/modsecurity-crs:nginx

COPY --from=common --chmod=0555 integrity/ /opt/integrity/

# Our own nginx.conf and ModSecurity set-up are mounted read-only, so the
# template-rendering entrypoint of the image is not used (it would write to
# /etc/nginx and /etc/modsecurity.d at start-up).
ENTRYPOINT ["/opt/integrity/entrypoint.sh", "nginx"]
CMD ["-c", "/etc/nginx/cc/nginx.conf", "-g", "daemon off;"]

HEALTHCHECK --interval=60s --timeout=20s --start-period=10s --retries=1 \
  CMD /bin/sh /opt/integrity/integrity.sh verify >/dev/null && curl -fsS -o /dev/null http://127.0.0.1:8080/healthz || exit 1
