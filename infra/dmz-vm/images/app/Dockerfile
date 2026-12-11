# Node.js application (internal, behind nginx): Express, Argon2id + TOTP login,
# ORG-DB over TLS 1.3 (verify-full + CRL). Dependencies pinned by package-lock.json.
FROM node:24-trixie-slim AS deps
WORKDIR /srv/app
COPY package.json package-lock.json ./
# Exactly the locked versions, no dev dependencies, no install scripts of other
# packages (argon2 ships prebuilt binaries for linux x64/arm64).
RUN npm ci --omit=dev --ignore-scripts && npm cache clean --force

FROM node:24-trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*

COPY --from=common --chmod=0555 integrity/ /opt/integrity/

WORKDIR /srv/app
COPY --from=deps --chown=root:root /srv/app/node_modules ./node_modules
COPY --chown=root:root package.json ./
COPY --chown=root:root src/ ./

USER node
ENV NODE_ENV=production
EXPOSE 3000

ENTRYPOINT ["/opt/integrity/entrypoint.sh", "node"]
CMD ["server.js"]

HEALTHCHECK --interval=60s --timeout=20s --start-period=10s --retries=1 \
  CMD /bin/sh /opt/integrity/integrity.sh verify >/dev/null && node -e "fetch('http://127.0.0.1:3000/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))" || exit 1
