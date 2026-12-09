#!/bin/bash
# Builds the CC PKI. Safe to run again: completed steps are skipped.
#
#   1. Offline root ceremony (root-ca container): SoftHSM2 token + CC Root CA
#   2. EJBCA: CC Root CA imported as an external CA, with its CRL
#   3. EJBCA: CC Issuing CA key + CSR, signed in a second root ceremony
#   4. CDP / OCSP / CRL settings of the Issuing CA, certificate profiles
#   5. Admin plane: new PIN for the ManagementCA token, SuperAdmin certificate
#   6. EJBCA-DB: bootstrap certificate replaced by one from the Issuing CA
#   7. CA database integrity baseline
. "$(dirname "$0")/lib.sh"

wait_ejbca

# --- 1. Offline root -------------------------------------------------------
if [ ! -s "$TRUST/cc-root-ca.pem" ]; then
  info "root ceremony: init"
  [ -s "$CEREMONY/cc-root-ca.pem" ] || dc run --rm root-ca init
  cp "$CEREMONY/cc-root-ca.pem" "$TRUST/cc-root-ca.pem"
  openssl crl -in "$CEREMONY/cc-root-ca.crl" -out "$TRUST/cc-root-ca.crl"
fi

# --- 2. Root CA in EJBCA (external CA: EJBCA has only its certificate) -----
if ! ca_exists "$ROOT_CA_NAME"; then
  info "EJBCA: import $ROOT_CA_NAME as an external CA"
  put_file "$TRUST/cc-root-ca.pem" root.pem
  ejbca ca importcacert --caname "$ROOT_CA_NAME" -f "$WORK/root.pem"
  put_file "$TRUST/cc-root-ca.crl" root.crl
  ejbca ca importcrl --caname "$ROOT_CA_NAME" -f "$WORK/root.crl" -o ADAPTIVE
fi

# --- 3. Issuing CA ---------------------------------------------------------
if ! ca_exists "$ISSUING_CA_NAME"; then
  info "EJBCA: create $ISSUING_CA_NAME (key in a soft crypto token) and its CSR"
  put_file "$TRUST/cc-root-ca.pem" root.pem
  ejbca_sh "$ISSUING_CA_NAME" "$ISSUING_CA_DN" "$ISSUING_CA_KEYSPEC" "$ISSUING_CA_SIGALG" "$ISSUING_CA_DAYS" "$WORK" <<'EOS'
set -euo pipefail
name=$1 dn=$2 keyspec=$3 sigalg=$4 days=$5 work=$6
cd "$work"
/opt/keyfactor/bin/ejbca.sh ca init --caname "$name" --dn "$dn" \
  --tokenType soft --tokenPass "$(cat /run/secrets/ejbca_issuing_ca_pin)" \
  --keyspec "$keyspec" -s "$sigalg" -v "$days" --policy null \
  --signedby External -externalcachain "$work/root.pem" 2>&1 | sed -n 's/^.*(main) //p'
EOS
fi

if [ ! -s "$TRUST/cc-issuing-ca.pem" ]; then
  csr="$WORK/${ISSUING_CA_NAME}_csr.der"     # written by `ca init --signedby External`
  info "root ceremony: sign the Issuing CA request ($csr)"
  dc exec -T ejbca cat "$csr" > "$CEREMONY/cc-issuing-ca.csr.raw"
  # EJBCA writes the request in DER or PEM depending on the version: normalise to PEM.
  openssl req -in "$CEREMONY/cc-issuing-ca.csr.raw" -inform DER -out "$CEREMONY/cc-issuing-ca.csr" 2>/dev/null \
    || openssl req -in "$CEREMONY/cc-issuing-ca.csr.raw" -out "$CEREMONY/cc-issuing-ca.csr"
  rm -f "$CEREMONY/cc-issuing-ca.csr.raw"
  dc run --rm root-ca sign-issuing cc-issuing-ca.csr
  cp "$CEREMONY/cc-issuing-ca.pem" "$TRUST/cc-issuing-ca.pem"
  cat "$TRUST/cc-issuing-ca.pem" "$TRUST/cc-root-ca.pem" > "$TRUST/cc-chain.pem"

  info "EJBCA: install the Issuing CA certificate"
  put_file "$TRUST/cc-issuing-ca.pem" issuing.pem
  ejbca ca importcacert --caname "$ISSUING_CA_NAME" -f "$WORK/issuing.pem"
fi

# --- 4. Issuing CA settings and profiles -----------------------------------
info "EJBCA: CDP, OCSP and CRL settings of $ISSUING_CA_NAME"
editca() { ejbca ca editca --caname "$ISSUING_CA_NAME" --field "$1" --value "$2" >/dev/null; }
editca defaultCRLDistPoint       "$ISSUING_CRL_URL"
editca defaultOCSPServiceLocator "$OCSP_URL"
editca CRLPeriod                 "$ISSUING_CRL_PERIOD_MS"
editca generateCrlUponRevocation true
editca doEnforceUniqueDistinguishedName false

if ! ejbca ca editcertificateprofile --cpname "$CERT_PROFILE_SERVER" -getValue useCRLDistributionPoint >/dev/null 2>&1; then
  info "EJBCA: certificate profiles $CERT_PROFILE_SERVER, $CERT_PROFILE_CLIENT and end entity profile $EE_PROFILE"
  id=$(ca_id "$ISSUING_CA_NAME")
  dc exec -T ejbca bash -c "rm -rf $WORK/profiles && java -cp '/opt/cc/tools:/opt/keyfactor/ejbca/dist/ejbca-ejb-cli/lib/*' ProfileGen $WORK/profiles $id"
  ejbca ca importprofiles -d "$WORK/profiles"
fi

ejbca ca createcrl --caname "$ISSUING_CA_NAME" >/dev/null
refresh_trust

# --- 5. Admin plane --------------------------------------------------------
# The container creates the ManagementCA with the well-known token PIN "foo123".
if [ ! -f "$STATE/managementca-pin-changed" ]; then
  info "EJBCA: new PIN for the ManagementCA crypto token"
  ejbca_sh <<'EOS'
set -euo pipefail
/opt/keyfactor/bin/ejbca.sh cryptotoken setpin --token ManagementCA --oldpin foo123 \
  --newpin "$(head -c 30 /dev/urandom | base64 | tr -d '/+=')" --update 2>&1 | sed -n 's/^.*(main) //p'
EOS
  touch "$STATE/managementca-pin-changed"
fi

if [ ! -s secrets/superadmin.p12 ]; then
  info "EJBCA: SuperAdmin client certificate (admin UI, via the SSH tunnel only)"
  ( umask 077; openssl rand -base64 24 | tr -d '/+=\n' > secrets/superadmin_p12_password )
  pw=$(cat secrets/superadmin_p12_password)
  # The password is passed on stdin, never on a command line.
  printf '%s' "$pw" | dc exec -T ejbca bash -c '
    set -euo pipefail
    pw=$(cat); E=/opt/keyfactor/bin/ejbca.sh; d='"$WORK"'/p12
    rm -rf "$d"; mkdir -p "$d"
    $E ra setendentitystatus --username superadmin -S 10 >/dev/null
    $E ra setclearpwd --username superadmin --password "$pw" >/dev/null
    $E batch --username superadmin --keyalg ECDSA --keyspec secp384r1 -dir "$d" 2>&1 | sed -n "s/^.*(main) //p"'
  dc exec -T ejbca cat "$WORK/p12/superadmin.p12" > secrets/superadmin.p12
  chmod 600 secrets/superadmin.p12 secrets/superadmin_p12_password
  dc exec -T ejbca rm -rf "$WORK/p12"
fi

# --- 6. EJBCA-DB certificate from the Issuing CA ---------------------------
if ! openssl x509 -in "$TLS/ejbca-db/cert.pem" -noout -issuer | grep -q "$ISSUING_CA_NAME"; then
  info "EJBCA-DB: replace the bootstrap certificate"
  "$PKI_DIR/issue-cert.sh" ejbca-db server ejbca-db dns:ejbca-db
  cp "$TRUST/cc-root-ca.pem" "$TRUST/ejbca-db-root.pem"   # EJBCA now trusts the CC Root CA
  dc restart ejbca-db
  dc restart ejbca
  wait_ejbca
fi

# --- 7. CA database baseline -----------------------------------------------
chmod 644 "$TRUST"/*        # public files, read by the (non-root) services
ca_db_seal
info "PKI ready"
ejbca ca listcas | grep "CA Name"
ls -1 "$TRUST"
