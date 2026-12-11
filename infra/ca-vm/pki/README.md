# PKI (CA VM)

Two-tier PKI, **entirely inside EJBCA CE 9.6.3** on the CA VM (10.10.0.10). The
root is kept offline in EJBCA and is activated only for a ceremony; the issuing
CA is online and also provides CRL and OCSP. There is no SoftHSM2 and no
separate OpenSSL root: both keys are EJBCA crypto tokens.

```
CC Root CA  (ECDSA P-384, SHA-384, 20 y)        EJBCA, crypto token "CC Root CA"
│                                                status OFFLINE (ca deactivateca)
└── CC Issuing CA (ECDSA P-384, 5 y, pathlen 0)  EJBCA, crypto token "CC Issuing CA"
    ├── nginx      (TLS server, DMZ)               CRL every 24 h and on each revocation
    ├── db         (TLS server, Internal VM)       OCSP responder (8080, only Nginx)
    ├── log-server (TLS server, Firewall VM: log.cc.local, rsyslog)
    └── log-dmz, log-internal, log-ca  (TLS client, rsyslog of each VM)

ManagementCA (EJBCA internal)  → only the administrator certificate (SuperAdmin)
```

EJBCA runs as a container on the VM with `network_mode: host`, and its database
(EJBCA-DB) is native PostgreSQL 17 on the same VM, listening only on 127.0.0.1.
EJBCA and its database therefore share one address and the database is not
reachable from any network.

## Commands (on the CA VM, as root)

```bash
sudo make pki-setup                  # build everything (safe to run again)
sudo make pki-issue NAME=pki-test CN=pki-test.cc.local SAN="dns:pki-test.cc.local"   # local key (tests)
sudo make pki-issue NAME=db CSR=/tmp/db.csr CN=db.cc.local SAN="dns:db.cc.local ip:10.30.0.10"
sudo make pki-revoke NAME=nginx REASON=1  # 1 = keyCompromise, 5 = cessationOfOperation
sudo make pki-root-crl               # yearly root CRL (root ceremony)
sudo pki/root-crl.sh revoke-issuing  # revoke the Issuing CA (root ceremony)
sudo make pki-integrity              # CA database vs. sealed baseline
sudo make pki-backup                 # pg_dump + HMAC
sudo make pki-test                   # tests of the PKI policies
sudo make pki-reset                  # delete the whole PKI (development)
```

Certificates for the other hosts: the service generates its key and CSR on its
own host (key never leaves it), the CSR is copied to the CA VM through the SSH
bastion (`scp -J admin@<firewall> ...`), and `pki/issued/<name>/cert.pem` +
`ca.pem` are copied back.

Files:

| Path | Content | Git |
|---|---|---|
| `pki/trust/` | CA certificates, chain, CRLs (public) | ignored (per deployment) |
| `pki/issued/<name>/` | certificates issued from a remote CSR (public) | ignored |
| `pki/state/` | CA database integrity baseline | ignored |
| `secrets/tls/<name>/` | key + certificate of local test certificates | ignored |
| `secrets/ejbca_root_ca_pin` | Root CA token PIN, root 0600, never mounted in the container | ignored |
| `secrets/superadmin.p12` | administrator certificate for the EJBCA admin UI | ignored |

## How each PKI policy is implemented

| Policy (Table 1) | Implementation |
|---|---|
| Secure access to the CA keys | Each CA key is in its own EJBCA crypto token (PKCS#12 stored in EJBCA-DB, encrypted with the token PIN). Issuing CA PIN: Docker secret. Root CA PIN: root-only file on the VM (0600), never mounted in the container, passed on stdin only during a ceremony. The Root CA is OFFLINE in EJBCA (`ca deactivateca`): EJBCA refuses to sign with it until `ca activateca` with its PIN. `PASSWORD_ENCRYPTION_KEY` is changed from the public default. The `secrets/` directory is 0700 root. EJBCA-DB listens only on 127.0.0.1, and the host firewall of the VM accepts only 8080 from Nginx and 8443/22 from the SSH server. |
| Integrity of the CA configuration and database | 1. Configuration: HMAC-SHA3-256 manifests: `pki.conf` (ejbca container, checked at start and by the HEALTHCHECK), `postgresql.conf`, `pg_hba.conf` and `nftables.conf` (native, checked before the unit starts and every 60 s by `cc-integrity@<svc>.timer`). The native files are owned by root: PostgreSQL can read but not change its own configuration. 2. EJBCA database: HMAC of the certificate and CRL state (`ca-db-integrity.sh`), with a root-only key that the container cannot read; re-sealed only by the PKI scripts. A direct `UPDATE` (for example un-revoking a certificate) is detected. 3. `pg_dump` backups with an HMAC. 4. EJBCA audit log in the database (`LOG_AUDIT_TO_DB`). |
| Full lifecycle | Issuance from a CSR: the key is generated on the service side and never reaches the CA (`issue-cert.sh`). Verification: `openssl verify` of the chain, OCSP and CRL. Revocation with a reason code (`revoke-cert.sh`). |
| CRL and OCSP | Every certificate has a CDP and an AIA (OCSP) extension. The Issuing CA publishes a CRL every 24 h and immediately on revocation. The root CRL (1 year) is signed in a root ceremony and published by EJBCA at the CDP of the Issuing CA certificate (profile `CC-SubCA`). The OCSP responder of EJBCA answers `good` / `revoked`. |

Profiles (created by `images/ejbca/tools/ProfileGen.java`, which uses EJBCA's own classes):

- `CC-SubCA`: certificate of the Issuing CA. ECDSA P-384, pathlen 0, keyCertSign +
  cRLSign + digitalSignature (critical), CDP of the root CRL.
- `CC-TLS-Server` / `CC-TLS-Client`: ECDSA P-384 only (RSA CSRs are refused), 1 year,
  KeyUsage `digitalSignature` (critical), EKU serverAuth or clientAuth, SAN, CDP, AIA.
- `CC-Services` (end entity profile): CN, O, C, up to 4 DNS names and 1 IP address.
  Only the CC Issuing CA is allowed.

Administration: the admin UI listens on 8443 of the CA VM and requires the
SuperAdmin client certificate (ManagementCA); without it the page shows
"Authorization Denied". It is reached only through the SSH tunnel from the
Internal VM (`PermitOpen 10.10.0.10:8443`: `ssh -N -L 8443:10.10.0.10:8443 cc-internal`). The ManagementCA token PIN is
changed from the container's default `foo123`.

## SSH CA (OpenSSH certificates)

OpenSSH does not use X.509, so the SSH certificates come from a separate CA, as
planned in Assignment #1, kept on this VM with the same protections:

| Item | Value |
|---|---|
| Keys | two Ed25519 CAs: **user CA** (logins) and **host CA** (server identity), so a leaked host CA cannot sign logins; `secrets/ssh-ca/` root 0700, keys 0600 |
| Public files | `pki/trust/ssh_user_ca.pub`, `ssh_host_ca.pub`, `ssh_revoked.krl` |
| User certificate | `make ssh-sign-user KEY=<file.pub> ID=<name> [PRINCIPALS=admin] [VALIDITY=-5m:+30d]`: Ed25519 keys only, extensions `permit-pty` + `permit-port-forwarding` only, increasing serial |
| Host certificate | `make ssh-sign-host KEY=<file.pub> ID=<name> NAMES=ssh.cc.local,10.30.0.10` (1 year) |
| Revocation | `make ssh-revoke SERIAL=<n>`: new KRL (one section per CA); the Internal VM installs it with `./ssh-ca.sh krl` |
| Records | `pki/state/ssh-ca.index` (serial, type, ID, principals, validity, key, status), `ssh-ca.serial` |
| Integrity | keys, index, serial and KRL sealed with HMAC-SHA3-256 (`/etc/cc/integrity/ssh-ca.*`, checked every 60 s); `ssh-ca.sh` refuses to sign if they were changed by hand (e.g. a revoked serial set back to valid) |

The fingerprints printed by `make ssh-ca` are the trust anchors: the user CA one
is typed on the Internal VM console (`./ssh-ca.sh pin`), the host CA one is
compared on the administrator's computer before trusting it.

Limitation: a KRL is not signed (OpenSSH has no signed KRLs), so it is copied
over SSH by the administrator and protected by the integrity manifest once installed.

## Changes from the Assignment #1 plan (to justify in the report)

1. **CA zone on its own VM** (professor's recommendation) instead of Docker
   containers on a shared Docker host. The CA no longer shares a kernel with the
   public services in the DMZ.
2. **No SoftHSM2; Root CA and Issuing CA both in EJBCA.** EJBCA Community 9.x no
   longer includes the PKCS#11 crypto token (`cryptotokens-impl` has only
   Soft/Null tokens), so SoftHSM2 could only be used outside EJBCA, with a second
   CA tool. Keeping both CAs in EJBCA gives one tool, one database, one audit log and
   one set of procedures. The "offline root" is kept as an EJBCA CA status (offline,
   PIN not available to the container) instead of a separate offline machine.
3. **EJBCA and EJBCA-DB on the same VM / same address.** The database listens only
   on 127.0.0.1, so it is not exposed on any network; TLS is not needed on a
   loopback connection (the bootstrap certificate of the previous design is gone).
4. **Issuance through the CLI** (`createcert` with the CSR) instead of the admin
   UI: same EJBCA operation, scriptable and reproducible.
5. **ejbca root filesystem is not read-only.** The image's start scripts rewrite
   their own configuration files on every start. The other hardening options apply.

## Known limitations

- The CA keys are software keys (EJBCA soft tokens), protected by their PINs, the
  database access control and the VM. In production they would be in an HSM
  (EJBCA Enterprise, PKCS#11) and the root on an offline machine.
- Some one-time values are passed as arguments to commands *inside* the container
  (EJBCA `--tokenPass`, `--code`, enrolment codes). They are visible only inside
  the container, for the duration of the command.
- The SuperAdmin enrolment code that the EJBCA image prints in its log on first
  start becomes useless: `setup-ca.sh` sets a new password and generates the
  keystore, so the end entity is no longer in status NEW.
