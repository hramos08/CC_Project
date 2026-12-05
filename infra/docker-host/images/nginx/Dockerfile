# Nginx reverse proxy with ModSecurity v3 + OWASP CRS (Debian trixie, OpenSSL 3.5,
# runs as the unprivileged user nginx). TLS 1.3, OCSP stapling and the WAF rules
# are configured in step 3; the base stage only proxies HTTP to the app.
FROM owasp/modsecurity-crs:nginx

COPY --from=common --chmod=0555 integrity/ /opt/integrity/

# Our own nginx.conf is mounted read-only, so the template-rendering entrypoint
# of the image is not used (it would write to /etc/nginx at start-up).
ENTRYPOINT ["/opt/integrity/entrypoint.sh", "nginx"]
CMD ["-c", "/etc/nginx/cc/nginx.conf", "-g", "daemon off;"]

HEALTHCHECK --interval=60s --timeout=20s --start-period=10s --retries=1 \
  CMD /bin/sh /opt/integrity/integrity.sh verify >/dev/null && curl -fsS -o /dev/null http://127.0.0.1:8080/healthz || exit 1
