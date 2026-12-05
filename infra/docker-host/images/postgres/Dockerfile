# PostgreSQL used by ORG-DB (db) and by the CA database (ejbca-db).
# The configuration is not baked into the image: each service mounts its own
# postgresql.conf / pg_hba.conf read-only, covered by its integrity manifest.
FROM postgres:17.12-trixie

COPY --from=common --chmod=0555 integrity/ /opt/integrity/

# The original entrypoint is wrapped: configuration integrity is verified first.
ENTRYPOINT ["/opt/integrity/entrypoint.sh", "docker-entrypoint.sh"]
CMD ["postgres", "-c", "config_file=/etc/postgresql/postgresql.conf"]

# Periodic check: configuration integrity + database accepting connections.
HEALTHCHECK --interval=60s --timeout=20s --start-period=30s --retries=1 \
  CMD /bin/sh /opt/integrity/integrity.sh verify >/dev/null && pg_isready -q -h /var/run/postgresql || exit 1
