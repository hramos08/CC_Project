# Internal VM (Internal zone, 10.30.0.10)

Debian trixie VM with two native services (no containers):

| Service | Listens on | Accepts (host firewall + service config) |
|---|---|---|
| ORG-DB, PostgreSQL 17 | 10.30.0.10:5432, **TLS 1.3 only** | only the DMZ VM (app), 10.20.0.10 (`pg_hba.conf` + nftables) |
| OpenSSH | 10.30.0.10:22 | from the Internet through the Firewall VM (DNAT TCP/22) |

Network: static `10.30.0.10/24`, gateway `10.30.0.1` (Firewall VM).

## Usage (from the VM console, as root)

```bash
sudo ADMIN_PUBKEY=/path/admin_ed25519.pub ./provision.sh   # first installation
sudo ./provision.sh config        # after an intended change in services/*/config
sudo ./tls.sh request             # TLS certificate of ORG-DB from EJBCA (once the CA VM is ready)
sudo ./tls.sh status              # certificate in use, TLS of the open connections
sudo ./test.sh                    # tests (evidence for the report)
journalctl -u 'cc-integrity@*'    # integrity checks (every 60 s)
```

`provision.sh` installs the packages, writes `/etc/hosts` (`pki.cc.local`),
creates the ORG-DB passwords in `/etc/cc/secrets` (root 0700; copy them to
`dmz-vm/secrets/`), the `admin` account (password locked), the database
`org` with the roles `app_rw` (SELECT/INSERT/UPDATE on `news`) and `app_ro`
(SELECT), and installs the configuration with its integrity manifests.

## ORG-DB over TLS (step 2)

| Setting | Value | Where |
|---|---|---|
| TLS | `ssl = on`, `ssl_min_protocol_version = 'TLSv1.3'` (TLS 1.2 refused) | `postgresql.conf` |
| Without TLS | `hostnossl all all 0.0.0.0/0 reject` (first TCP line); the app has only a `hostssl` line, with SCRAM-SHA-256 | `pg_hba.conf` |
| Certificate | CC Issuing CA (EJBCA), profile `CC-TLS-Server`: CN `db.cc.local`, SAN `DNS:db.cc.local, IP:10.30.0.10`, EKU serverAuth, 1 year | `/etc/cc/tls/db/cert.pem` (leaf + issuing CA) |
| Key | ECDSA P-384, generated on this VM, `root:postgres 0640` (PostgreSQL reads it, cannot change it) | `/etc/cc/tls/db/key.pem` |
| Key exchange / cipher | `ssl_ecdh_curve = secp384r1`; TLS 1.3 suites of OpenSSL (negotiated: `TLS_AES_256_GCM_SHA384`) | `postgresql.conf` |
| Integrity | `key.pem`, `cert.pem`, `ca.pem` in the manifest `db-tls`: checked before PostgreSQL starts and every 60 s | `tls.sh` |

Certificate lifecycle (`tls.sh`):

1. `provision.sh` creates a **temporary self-signed** certificate (30 days) on the
   first run, because `ssl = on` needs one: the database never accepts TCP
   without TLS, but no client trusts it (`verify-full` fails).
2. `sudo ./tls.sh request` (one command, on this VM):
   new key pair + CSR here → the CSR is copied to the CA VM (`scp cc@10.10.0.10`,
   flow 7 of the firewall) → `make pki-issue NAME=db CSR=...` there → the
   certificate and the chain are copied back → `tls.sh install` checks them
   (issuer CC Issuing CA, chain, serverAuth, `db.cc.local` and `10.30.0.10`, matches
   the new key), installs them, renews the `db-tls` manifest and restarts PostgreSQL.
   The private key never leaves the VM.
3. Manual way (same result): `sudo ./tls.sh csr` → copy `/etc/cc/tls/db/db.csr` to
   the CA VM → `sudo make pki-issue NAME=db CSR=<file> CN=db.cc.local SAN="dns:db.cc.local ip:10.30.0.10"`
   → copy back `pki/issued/db/cert.pem` and `ca.pem` → `sudo ./tls.sh install cert.pem ca.pem`.
4. Renewal: `tls.sh request` again (new key every time). Revocation: on the CA VM
   `make pki-revoke NAME=db`; the client (app) checks it with the CRL (below).

What the app (DMZ VM, step 3) must use, so that a fake server cannot pretend
to be ORG-DB (MITM): host `db.cc.local`, `sslmode=verify-full` (libpq) or, with
Node `pg`, `ssl: { ca, servername: 'db.cc.local', rejectUnauthorized: true, minVersion: 'TLSv1.3' }`,
with `ca` = `/etc/cc/tls/db/ca.pem` (CC chain) and the CRL `pki/trust/cc-crls.pem`
of the CA VM (`sslcrl` / `crl`), since PostgreSQL has no OCSP.

Limitation: PostgreSQL 17 sets a single key-exchange group (`ssl_ecdh_curve`),
so the hybrid post-quantum `X25519MLKEM768` of nginx and SSH is not available
for the database (tested: with `X25519MLKEM768` or `X25519` the handshake fails;
PostgreSQL 18 adds `ssl_groups`, which accepts a list). P-384 is the curve of
the PKI keys. The TLS 1.3 cipher suites are OpenSSL's defaults (PostgreSQL 17
has no setting for them); all are AEAD.

Mutual TLS (optional, step 3): give the app a `CC-TLS-Client` certificate, set
`ssl_ca_file` + a CRL in `postgresql.conf` and `clientcert=verify-full` in `pg_hba.conf`.

## Configuration integrity

`../common/integrity/vm-install.sh <svc> services/<svc> <unit>`:

- installs every file of `services/<svc>/integrity.list` at its destination,
  **owned by root** (`postgres` can read `postgresql.conf` / `pg_hba.conf` but not change them);
- HMAC-SHA3-256 key `/etc/cc/integrity/<svc>.key` (root 0600, created on the VM,
  never leaves it) and manifest `/etc/cc/integrity/<svc>.MANIFEST`;
- systemd drop-in `ExecStartPre=+integrity.sh verify`: PostgreSQL, sshd and
  nftables **refuse to start** with a modified configuration;
- `cc-integrity@<svc>.timer` checks every 60 s; failures are logged as
  `INTEGRITY FAIL <file>` in the journal and the unit shows in `systemctl --failed`.

Protected: `db` (postgresql.conf, pg_hba.conf), `db-tls` (TLS key and certificates, by `tls.sh`), `ssh` (sshd_config), `host` (nftables.conf).

## SSH and the database on the same VM

SSH is no longer isolated in its own container, so the isolation from the
database data is done on the VM: the data directory is `0700 postgres`, the
configuration is owned by root, `admin` is not in the `postgres` group and has no
sudo for PostgreSQL, and forwarding is limited by `PermitOpen` (step 4) to the
EJBCA admin UI (10.10.0.10:8443) and the CA VM (10.10.0.10:22).
