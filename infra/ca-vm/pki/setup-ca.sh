#!/bin/bash
# Builds the CC PKI, entirely inside EJBCA. Safe to run again: completed steps are skipped.
#
#   1. CC Root CA: self-signed, own crypto token (ECDSA P-384), root CRL + CDP
#   2. Profile CC-SubCA (pathlen 0, CDP of the root CRL)
#   3. CC Issuing CA: own crypto token, signed by the root inside EJBCA
#   4. Root CA OFFLINE (activated again only for a ceremony, see root-crl.sh)
#   5. CDP / OCSP / CRL settings of the Issuing CA, TLS profiles
#   6. Admin plane: new PIN for the ManagementCA token, SuperAdmin certificate
#   7. CA database integrity baseline
. "$(dirname "$0")/lib.sh"

wait_ejbca

# Values read from secrets inside the container, never on a host command line.
init_ca() {  # init_ca <name> <dn> <days> <pin file inside the container | - for stdin> [signedby id] [cert profile]
  ejbca_sh "$@" "$CA_KEYTYPE" "$CA_KEYSPEC" "$CA_SIGALG" <<'EOS'
set -euo pipefail
name=$1 dn=$2 days=$3 pinfile=$4 signedby=$5 profile=$6 keytype=$7 keyspec=$8 sigalg=$9
args=(--caname "$name" --dn "$dn" --tokenType soft --tokenPass "$(cat "$pinfile")"
      --keytype "$keytype" --keyspec "$keyspec" -s "$sigalg" -v "$days" --policy null)
[ "$signedby" != - ] && args+=(--signedby "$signedby")
[ "$profile"  != - ] && args+=(-certprofile "$profile")
/opt/keyfactor/bin/ejbca.sh ca init "${args[@]}" 2>&1 | sed -n 's/^.*(main) //p'
EOS
}

# --- 1. Root CA ------------------------------------------------------------
if ! ca_exists "$ROOT_CA_NAME"; then
  info "EJBCA: create $ROOT_CA_NAME (self-signed, $CA_KEYSPEC, $ROOT_CA_DAYS days)"
  # The root PIN is not a Docker secret: copy it to a 0600 file on the container's
  # tmp for the duration of the command only.
  dc exec -T ejbca bash -c "umask 077; mkdir -p $WORK; cat > $WORK/root.pin" < secrets/ejbca_root_ca_pin
  init_ca "$ROOT_CA_NAME" "$ROOT_CA_DN" "$ROOT_CA_DAYS" "$WORK/root.pin" - - || true
  dc exec -T ejbca rm -f "$WORK/root.pin"
  ca_exists "$ROOT_CA_NAME" || die "$ROOT_CA_NAME was not created"
  ejbca ca editca --caname "$ROOT_CA_NAME" --field defaultCRLDistPoint --value "$ROOT_CRL_URL" >/dev/null
  ejbca ca editca --caname "$ROOT_CA_NAME" --field CRLPeriod --value "$ROOT_CRL_PERIOD_MS" >/dev/null
  ejbca ca createcrl --caname "$ROOT_CA_NAME" >/dev/null
fi
[ -s "$TRUST/cc-root-ca.pem" ] || ca_cert "$ROOT_CA_DN" "$TRUST/cc-root-ca.pem"

# --- 2. Profile of the Issuing CA certificate ------------------------------
if ! ejbca ca editcertificateprofile --cpname "$SUBCA_PROFILE" -getValue usePathLengthConstraint >/dev/null 2>&1; then
  info "EJBCA: certificate profile $SUBCA_PROFILE"
  rid=$(ca_id "$ROOT_CA_NAME")
  dc exec -T ejbca bash -c "rm -rf $WORK/subca && java -cp '/opt/cc/tools:/opt/keyfactor/ejbca/dist/ejbca-ejb-cli/lib/*' ProfileGen subca $WORK/subca $rid"
  ejbca ca importprofiles -d "$WORK/subca"
fi

# --- 3. Issuing CA, signed by the root (root ceremony) ---------------------
if ! ca_exists "$ISSUING_CA_NAME"; then
  root_online
  info "EJBCA: create $ISSUING_CA_NAME, signed by $ROOT_CA_NAME (profile $SUBCA_PROFILE)"
  init_ca "$ISSUING_CA_NAME" "$ISSUING_CA_DN" "$ISSUING_CA_DAYS" /run/secrets/ejbca_issuing_ca_pin \
          "$(ca_id "$ROOT_CA_NAME")" "$SUBCA_PROFILE" || true
  ejbca ca createcrl --caname "$ROOT_CA_NAME" >/dev/null
  # --- 4. Root offline again -------------------------------------------------
  root_offline
  ca_exists "$ISSUING_CA_NAME" || die "$ISSUING_CA_NAME was not created"
fi
root_offline     # also when a previous run stopped half-way (no-op if already offline)

if [ ! -s "$TRUST/cc-issuing-ca.pem" ]; then
  ca_cert "$ISSUING_CA_DN" "$TRUST/cc-issuing-ca.pem"
  openssl verify -CAfile "$TRUST/cc-root-ca.pem" "$TRUST/cc-issuing-ca.pem" >/dev/null \
    || die "Issuing CA certificate does not verify against the root"
  cat "$TRUST/cc-issuing-ca.pem" "$TRUST/cc-root-ca.pem" > "$TRUST/cc-chain.pem"
fi

# --- 5. Issuing CA settings and profiles -----------------------------------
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

# --- 6. Admin plane --------------------------------------------------------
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

# --- 7. CA database baseline -----------------------------------------------
chmod 644 "$TRUST"/*        # public files
ca_db_seal
info "PKI ready"
ejbca ca listcas | grep "CA Name"
ls -1 "$TRUST"
