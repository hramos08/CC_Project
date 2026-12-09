# PKI

Two-tier PKI. The root is offline and its key is in SoftHSM2. The issuing CA is
online in EJBCA, which also provides CRL and OCSP.

```
CC Root CA  (ECDSA P-384, SHA-384, 20 y)     root-ca container: SoftHSM2 + OpenSSL 3.5
│                                            no network, started only for a ceremony
└── CC Issuing CA (ECDSA P-384, 5 y, pathlen 0)   ejbca container (EJBCA CE 9.6.3)
    ├── ejbca-db   (TLS server)                     CRL every 24 h and on each revocation
    ├── nginx, db… (TLS server, steps 2-3)          OCSP responder
    └── clients    (TLS client, e.g. rsyslog)

ManagementCA (EJBCA internal)  → only the administrator certificate (SuperAdmin)
```

## Commands

```bash
make pki-setup                       # build everything (safe to run again)
make pki-issue NAME=nginx TYPE=server CN=www.cc.local SAN="dns:www.cc.local"
make pki-revoke NAME=nginx REASON=1  # 1 = keyCompromise, 5 = cessationOfOperation
make pki-root-crl                    # yearly root CRL (offline ceremony)
make pki-integrity                   # CA database vs. sealed baseline
make pki-backup                      # pg_dump + HMAC
make pki-test                        # tests of the PKI policies
make ceremony CMD=status             # root token objects + root database
make pki-reset                       # delete the whole PKI (development)
```

Files:

| Path | Content | Git |
|---|---|---|
| `pki/trust/` | CA certificates, chain, CRLs (public) | ignored (per deployment) |
| `pki/ceremony/` | exchange directory with the offline root | ignored |
| `pki/state/` | CA database integrity baseline | ignored |
| `secrets/tls/<service>/` | `key.pem`, `cert.pem` (leaf + issuing CA), `ca.pem` | ignored |
| `secrets/superadmin.p12` | administrator certificate for the EJBCA admin UI | ignored |

## How each PKI policy is implemented

| Policy (Table 1) | Implementation |
|---|---|
| Secure access to the CA keys | Root key generated in SoftHSM2: `sensitive`, `never extractable`. Token directory 0700, owned by the dedicated user `rootca`. The volume is mounted only in `root-ca`, which has no network (`network_mode: none`). The PIN comes from a Docker secret and is written only to a 0600 file on a tmpfs. The Issuing CA key is in an EJBCA soft token (PKCS#12 in the database, encrypted with its PIN, also a Docker secret). `PASSWORD_ENCRYPTION_KEY` is changed from the public default. Nothing in the CA zone publishes ports. |
| Integrity of the CA configuration and database | 1. Configuration: HMAC-SHA3-256 manifests (`pki.conf`, `openssl.cnf`, `softhsm2.conf`, PostgreSQL configuration). 2. Root CA database (`index.txt`, `serial`, `crlnumber`): `STATE.hmac`, checked before and re-sealed after every ceremony. 3. EJBCA database: HMAC of the certificate and CRL state (`ca-db-integrity.sh`), re-sealed only by the PKI scripts. A direct `UPDATE` (for example un-revoking a certificate) is detected. 4. `pg_dump` backups with an HMAC. 5. EJBCA audit log in the database (`LOG_AUDIT_TO_DB`). |
| Full lifecycle | Issuance from a CSR: the key is generated on the service side and never reaches the CA (`issue-cert.sh`). Verification: `openssl verify` of the chain, OCSP and CRL. Revocation with a reason code (`revoke-cert.sh`). |
| CRL and OCSP | Every certificate has a CDP and an AIA (OCSP) extension. The Issuing CA publishes a CRL every 24 h and immediately on revocation. The root CRL is renewed yearly and published by EJBCA at the CDP of the Issuing CA certificate. The OCSP responder of EJBCA answers `good` / `revoked`. |

Profiles (created by `images/ejbca/tools/ProfileGen.java`, which uses EJBCA's own classes):

- `CC-TLS-Server` / `CC-TLS-Client`: ECDSA P-384 only (RSA CSRs are refused), 1 year,
  KeyUsage `digitalSignature` (critical), EKU serverAuth or clientAuth, SAN, CDP, AIA.
- `CC-Services` (end entity profile): CN, O, C, up to 4 DNS names and 1 IP address.
  Only the CC Issuing CA is allowed.

Administration: the admin UI listens on 8443 inside the CA zone only. It requires
the SuperAdmin client certificate (ManagementCA). Without it, the page shows
"Authorization Denied". It is reached only through the SSH tunnel (step 4,
`PermitOpen 10.10.0.10:8443`). The ManagementCA token PIN is changed from the
container's default `foo123`.

## Changes from the Assignment #1 plan (to justify in the report)

1. **Hybrid instead of EJBCA + SoftHSM2 for both CAs.** EJBCA Community 9.x no
   longer includes the PKCS#11 crypto token. Its only token type is `SoftCryptoToken`
   (checked in the image: `cryptotokens-impl` has only Soft/Null tokens).
   EJBCA 8.3.2 still had it, but it is from 2024 (missing security fixes) and
   amd64 only. So the most critical key, the root, was moved to SoftHSM2 with OpenSSL
   + pkcs11-provider, in an offline container. This is also closer to the
   "offline root, online issuing CA" model that #1 called ideal.
2. **EJBCA-DB bootstrap certificate.** EJBCA needs its database before any CA
   exists. The first EJBCA-DB certificate is self-signed and pinned by EJBCA
   (`sslmode=verify-full`). `setup-ca.sh` then replaces it with one issued by
   the CC Issuing CA and switches the trust anchor to the CC Root CA.
3. **Issuance through the CLI** (`createcert` with the CSR) instead of the
   admin UI: same EJBCA operation, scriptable and reproducible.
4. **ejbca root filesystem is not read-only.** The image's start scripts rewrite
   their own configuration files on every start. The other hardening options apply.

## Known limitations

- `openssl` with pkcs11-provider 1.0 sometimes crashes (exit 139) while unloading
  the PKCS#11 module, after writing its output. `root-ca.sh` tolerates only that
  exit code, and only after verifying the result (`openssl verify`, CRL signature,
  `index.txt` entry).
- Some one-time values are passed as arguments to commands *inside* the containers
  (SoftHSM2 token initialisation, EJBCA `--tokenPass`, enrolment codes). They are
  visible only inside that container, for the duration of the command.
- The SuperAdmin enrolment code that the EJBCA image prints in its log on first
  start becomes useless: `setup-ca.sh` sets a new password and generates the
  keystore, so the end entity is no longer in status NEW.
- In production the root would be on an offline machine with a hardware HSM, and the
  Issuing CA key in a network HSM (EJBCA Enterprise or a PKCS#11-capable CA).
