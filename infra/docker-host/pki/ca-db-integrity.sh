#!/bin/bash
# Integrity of the CA database (EJBCA-DB).
#
#   ca-db-integrity.sh seal     record the current state as the approved baseline
#   ca-db-integrity.sh verify   compare the live database with the baseline
#   ca-db-integrity.sh backup   pg_dump of the EJBCA database + HMAC of the dump
#
# The "state" is the list of certificates (fingerprint, serial, issuer, status,
# revocation date/reason, expiry) and CRLs (issuer, number, fingerprint). Its
# HMAC-SHA3-256 is computed inside the ejbca-db container with that service's
# integrity key, so the key never leaves the container. Every legitimate change
# made by the PKI scripts (issue, revoke, CRL) re-seals the baseline; any other
# change, e.g. an UPDATE that silently "un-revokes" a certificate, is detected.
. "$(dirname "$0")/lib.sh"

BASELINE="$STATE/ca-db.hmac"

state_hmac() {
  dc exec -T ejbca-db sh -c '
    psql -X -q -At -d ejbca -v ON_ERROR_STOP=1 <<SQL | sh /opt/integrity/hmac-sha3-256.sh /run/secrets/integrity_key
SELECT fingerprint, issuerdn, serialnumber, status, revocationdate, revocationreason, expiredate
  FROM certificatedata ORDER BY fingerprint;
SELECT issuerdn, crlnumber, deltacrlindicator, fingerprint
  FROM crldata ORDER BY issuerdn, crlnumber, deltacrlindicator;
SQL'
}

case "${1:-verify}" in
  seal)
    state_hmac > "$BASELINE"
    echo "CA database baseline sealed: $(cat "$BASELINE")"
    ;;
  verify)
    [ -f "$BASELINE" ] || die "no baseline yet (run: $0 seal)"
    now=$(state_hmac)
    if [ "$now" = "$(cat "$BASELINE")" ]; then
      echo "INTEGRITY OK CA database matches the sealed baseline"
    else
      echo "INTEGRITY FAIL CA database was modified outside the PKI procedures"
      exit 1
    fi
    ;;
  backup)
    mkdir -p pki/backups
    f="pki/backups/ejbca-$(date -u +%Y%m%dT%H%M%SZ).dump"
    dc exec -T ejbca-db pg_dump -Fc -d ejbca > "$f"
    dc exec -T ejbca-db sh /opt/integrity/hmac-sha3-256.sh /run/secrets/integrity_key < "$f" > "$f.hmac"
    echo "backup $f (HMAC-SHA3-256 $(cat "$f.hmac"))"
    ;;
  verify-backup)
    f=${2:?usage: $0 verify-backup <file.dump>}
    [ "$(dc exec -T ejbca-db sh /opt/integrity/hmac-sha3-256.sh /run/secrets/integrity_key < "$f")" = "$(cat "$f.hmac")" ] \
      && echo "INTEGRITY OK $f" || { echo "INTEGRITY FAIL $f"; exit 1; }
    ;;
  *) die "usage: $0 {seal|verify|backup|verify-backup <file>}" ;;
esac
