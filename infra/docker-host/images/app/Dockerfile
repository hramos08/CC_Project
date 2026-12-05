# Node.js application (internal, behind Nginx). Base stub: the real Express app,
# Argon2id + TOTP login and the TLS connection to ORG-DB are added in step 3.
FROM node:24-trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*

COPY --from=common --chmod=0555 integrity/ /opt/integrity/

WORKDIR /srv/app
COPY --chown=root:root src/ ./

USER node
ENV NODE_ENV=production
EXPOSE 3000

ENTRYPOINT ["/opt/integrity/entrypoint.sh", "node"]
CMD ["server.js"]

HEALTHCHECK --interval=60s --timeout=20s --start-period=10s --retries=1 \
  CMD /bin/sh /opt/integrity/integrity.sh verify >/dev/null && node -e "fetch('http://127.0.0.1:3000/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))" || exit 1
