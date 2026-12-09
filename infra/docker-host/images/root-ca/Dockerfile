# Offline CC Root CA: SoftHSM2 (PKCS#11) + OpenSSL 3.5 with pkcs11-provider.
# Not a long-running service: it is started only for a "ceremony"
# (docker compose run --rm root-ca <command>) and has no network at all.
FROM debian:trixie-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends softhsm2 opensc openssl pkcs11-provider \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10010 --user-group --home-dir /var/lib/root-ca --shell /usr/sbin/nologin rootca \
 && rm -rf /var/lib/softhsm && install -d -o rootca -g rootca -m 0700 /var/lib/softhsm \
 && install -d -o rootca -g rootca -m 0700 /var/lib/softhsm/tokens /var/lib/root-ca

COPY --from=common --chmod=0555 integrity/ /opt/integrity/
COPY --chmod=0555 root-ca.sh /usr/local/bin/root-ca

USER rootca
ENV SOFTHSM2_CONF=/etc/root-ca/softhsm2.conf \
    OPENSSL_CONF=/etc/root-ca/openssl.cnf

ENTRYPOINT ["/opt/integrity/entrypoint.sh", "/usr/local/bin/root-ca"]
CMD ["status"]
