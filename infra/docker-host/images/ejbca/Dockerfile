# EJBCA Community 9.6.3: hosts the online CC Issuing CA (CRL, OCSP, issuance).
# EJBCA CE 9.x no longer ships the PKCS#11 crypto token, so the Issuing CA key is
# kept in EJBCA's soft token (PKCS#12, encrypted with a PIN from a Docker secret).
# The CC Root CA key is in SoftHSM2 in the offline root-ca container (images/root-ca).
#
# Stage 1 compiles ProfileGen, a small tool that uses EJBCA's own classes to
# create the certificate/end entity profiles as XML (the CLI can edit profiles
# but cannot create them); they are then loaded with `ca importprofiles`.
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
