# EJBCA Community 9.6.3 on the CA VM: the whole PKI. CC Root CA (kept offline in
# EJBCA) and CC Issuing CA (online: CRL, OCSP, issuance), each with its own EJBCA
# soft crypto token (PKCS#12 in the database, encrypted with its PIN).
#
# Stage 1 compiles ProfileGen, a small tool that uses EJBCA's own classes to
# create the certificate profiles (Sub CA, TLS) and the end entity profile as
# XML (the CLI can edit profiles but cannot create them); they are then loaded
# with `ca importprofiles`.
FROM keyfactor/ejbca-ce:9.6.3 AS ejbca

FROM eclipse-temurin:21-jdk AS tools
COPY --from=ejbca /opt/keyfactor/ejbca/dist/ejbca-ejb-cli/lib/ /ejbca-lib/
COPY tools/ProfileGen.java /src/
RUN javac --release 21 -cp '/ejbca-lib/*' -d /out /src/ProfileGen.java

FROM ejbca
USER root
# openssl is needed by the integrity check (it is not in the base image).
RUN microdnf -y install openssl && microdnf clean all
COPY --from=common --chmod=0555 integrity/ /opt/integrity/
COPY --from=tools /out/ /opt/cc/tools/
COPY --chmod=0555 start-ejbca.sh /opt/cc/start-ejbca.sh

USER 10001

ENTRYPOINT ["/opt/integrity/entrypoint.sh", "/opt/cc/start-ejbca.sh"]

# EJBCA takes 1-2 minutes to deploy on the first start.
HEALTHCHECK --interval=60s --timeout=20s --start-period=180s --retries=1 \
  CMD /bin/sh /opt/integrity/integrity.sh verify >/dev/null && curl -fs -o /dev/null http://127.0.0.1:8080/ejbca/publicweb/healthcheck/ejbcahealth || exit 1
