# Internal VM (Internal zone, 10.30.0.10)

Debian trixie VM with two native services (no containers):

| Service | Listens on | Accepts (host firewall + service config) |
|---|---|---|
| ORG-DB, PostgreSQL 17 | 10.30.0.10:5432, **TLS 1.3 only** (only the Unix socket until it has a CC certificate) | only the DMZ VM (app), 10.20.0.10 (`pg_hba.conf` + nftables) |
| OpenSSH | 10.30.0.10:22, **OpenSSH certificates only**, at most 5 sessions | from the Internet through the Firewall VM (DNAT TCP/22) |

Network: static `10.30.0.10/24`, gateway `10.30.0.1` (Firewall VM).

## Usage (from the VM console, as root)

```bash
sudo ADMIN_PUBKEY=/path/admin_ed25519.pub ./provision.sh   # first installation
sudo ./provision.sh config        # after an intended change in services/*/config
sudo ./tls.sh pin <SHA256>        # once: fingerprint of the CC Root CA (read on the CA VM console)
sudo ./tls.sh request             # TLS certificate of ORG-DB from EJBCA (once the CA VM is ready)
sudo ./tls.sh status              # pin, network mode, certificate, TLS of the open connections
sudo ./ssh-ca.sh pin SHA256:...   # once: fingerprint of the SSH user CA (CA VM console, make ssh-ca)
sudo ./ssh-ca.sh request          # host certificate + admin certificate from the SSH CA (CA VM)
sudo ./ssh-ca.sh krl              # install the current KRL after a revocation on the CA VM
sudo ./ssh-ca.sh status           # pin, CAs, certificates, KRL, bootstrap, open sessions
sudo ../common/logging/log-tls.sh pin <SHA256>   # log channel to the Firewall VM (INSTALL step 8)
sudo ../common/logging/log-tls.sh request        # certificate internal.cc.local from EJBCA (over SSH)
sudo ../common/logging/test-logs.sh              # forwarding tests (then on the Firewall VM)
sudo ./test.sh                    # tests (evidence for the report)
./test-ssh.sh                     # from the administrator's computer: SSH tests (INSTALL step 9)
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
| Network exposure | `listen_addresses` + `ssl`: `''` + `off` (Unix socket only) until a certificate chaining to the pinned CC Root CA is installed, then `'10.30.0.10'` + `on`. Written only by `tls.sh`; `include` (not `include_if_exists`): if the file is missing PostgreSQL does not start | `/etc/cc/tls/db/network.conf`, included at the end of `postgresql.conf` |
| TLS | `ssl_min_protocol_version = 'TLSv1.3'` (TLS 1.2 refused) | `postgresql.conf` |
| Trust anchor | SHA-256 fingerprint of the CC Root CA, typed from the CA VM console (`tls.sh pin`); `tls.sh install` verifies the chain with that root as the **only** anchor | `/etc/cc/tls/cc-root-ca.sha256` |
| `ALTER SYSTEM` | `allow_alter_system = off`: a DB superuser cannot override `ssl` / `listen_addresses` in `postgresql.auto.conf` (outside the integrity check) | `postgresql.conf` |
| Without TLS | `hostnossl all all 0.0.0.0/0 reject` (first TCP line); the app has only a `hostssl` line, with SCRAM-SHA-256 | `pg_hba.conf` |
| Certificate | CC Issuing CA (EJBCA), profile `CC-TLS-Server`: CN `db.cc.local`, SAN `DNS:db.cc.local, IP:10.30.0.10`, EKU serverAuth, 1 year | `/etc/cc/tls/db/cert.pem` (leaf + issuing CA) |
| Key | ECDSA P-384, generated on this VM, `root:postgres 0640` (PostgreSQL reads it, cannot change it) | `/etc/cc/tls/db/key.pem` |
| Key exchange / cipher | `ssl_ecdh_curve = secp384r1`; TLS 1.3 suites of OpenSSL (negotiated: `TLS_AES_256_GCM_SHA384`) | `postgresql.conf` |
| Integrity | `key.pem`, `cert.pem`, `ca.pem`, `network.conf` and the pin in the manifest `db-tls`: checked before PostgreSQL starts and every 60 s | `tls.sh` |

Certificate lifecycle (`tls.sh`):

1. `provision.sh` runs `tls.sh init`: with no certificate of the CC PKI,
   `network.conf` says `listen_addresses = ''` and `ssl = off`. PostgreSQL listens
   **only on the Unix socket** (provision.sh creates the database through it):
   nothing on TCP, so no client can connect, and there is **no self-signed
   certificate** that a client could be tempted to trust (`sslmode=require`).
2. `sudo ./tls.sh pin <SHA256>` (once): on the **CA VM console**,
   `openssl x509 -in pki/trust/cc-root-ca.pem -noout -fingerprint -sha256`, and type
   the value on the **Internal VM console**. It travels out of band (by the
   administrator, not over the network), so whoever controls the network cannot
   replace it. It becomes the only trust anchor of `tls.sh`.
3. `sudo ./tls.sh request` (one command, on this VM):
   new key pair + CSR here → the CSR is copied to the CA VM (`scp cc@10.10.0.10`,
   flow 7 of the firewall) → `make pki-issue NAME=db CSR=...` there → the
   certificate and the chain are copied back → `tls.sh install` checks them:
   the root inside `ca.pem` must have the **pinned fingerprint** (so a fake CA
   with the same names, e.g. after an SSH MITM on the first connection, is
   refused), the chain must verify up to that root only, issuer CC Issuing CA,
   serverAuth, `db.cc.local` and `10.30.0.10`, matches the new key. Then it installs
   them, writes `network.conf` in network mode (`10.30.0.10`, `ssl = on`), renews
   the `db-tls` manifest and restarts PostgreSQL. The private key never leaves the VM.
4. Manual way (same result, the same checks): `sudo ./tls.sh csr` → copy `/etc/cc/tls/db/db.csr` to
   the CA VM → `sudo make pki-issue NAME=db CSR=<file> CN=db.cc.local SAN="dns:db.cc.local ip:10.30.0.10"`
   → copy back `pki/issued/db/cert.pem` and `ca.pem` → `sudo ./tls.sh install cert.pem ca.pem`.
5. Renewal: `tls.sh request` again (new key every time). Revocation: on the CA VM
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

## SSH server (step 4)

| Policy | How | Where |
|---|---|---|
| **Authentication with certificates** | `TrustedUserCAKeys` = the CC SSH user CA (Ed25519, on the CA VM, independent of EJBCA: OpenSSH does not use X.509), only after its fingerprint matches the **pin** typed from the CA VM console. `AuthorizedPrincipalsFile`: the certificate must name the principal `admin`. Passwords, keyboard-interactive and root login off; `AllowUsers admin` | `sshd_config`, `/etc/ssh/cc/` (`ssh-ca.sh`) |
| User certificates | Ed25519 keys only; signed with `-O clear -O permit-pty -O permit-port-forwarding` (no agent / X11 forwarding, no `~/.ssh/rc`); 30 days; serial + key ID logged at every login (`LogLevel VERBOSE`) | `ca-vm/pki/ssh-ca.sh` |
| Revocation | KRL (`RevokedKeys`): `make ssh-revoke SERIAL=` on the CA VM, `./ssh-ca.sh krl` here; sshd refuses every key if the KRL is missing | `/etc/ssh/cc/revoked.krl` |
| **Server identity** | host certificate (`HostCertificate`) signed by the CC SSH host CA for `ssh.cc.local` and `10.30.0.10`; clients trust the host CA (`@cert-authority`), so a man in the middle cannot present another key (no trust on first use) | `/etc/ssh/ssh_host_ed25519_key-cert.pub` |
| No user-managed keys | `AuthorizedKeysFile /etc/ssh/cc/authorized_keys/%u`, root-owned: an administrator cannot add a key that bypasses the CA | `ssh-ca.sh` |
| **5 simultaneous sessions** | `cc-ssh-maxsessions` (`pam_exec`, PAM **account** phase) counts the sshd sessions in systemd-logind (all users, with or without a terminal: shell, scp, `-N`/`-L` tunnels, `-J`) and refuses the 6th login, so sshd closes it. A second check in the session phase catches two logins at the same instant. `MaxSessions 1`: one session per connection, so multiplexing cannot hide sessions. Refusals: `cc-ssh-limit` in the journal | `pam-sshd`, `cc-ssh-maxsessions` |
| Unauthenticated / brute force | `MaxStartups 10:30:60`, `PerSourceMaxStartups 3`, `LoginGraceTime 30`, `MaxAuthTries 3`, `PerSourcePenalties` (5 s per failed authentication, refused from 15 s, max 600 s); Fail2ban on the Firewall VM on top | `sshd_config` |
| **Forwarding** | `AllowTcpForwarding local` + `PermitOpen 10.10.0.10:8443` (EJBCA admin UI) `10.10.0.10:22` `10.20.0.10:22` `10.30.0.1:22` (other VMs, `ssh -J`); no remote forwarding (`PermitListen none`), tunnels, agent or X11 forwarding. ORG-DB (5432) cannot be reached through SSH | `sshd_config` |
| Cryptography | `mlkem768x25519-sha256` (hybrid post-quantum), `sntrup761x25519-sha512`, `curve25519-sha256`; `chacha20-poly1305` / `aes256-gcm`; `hmac-sha2-512-etm`; Ed25519 host, user and CA keys | `sshd_config` |
| **Integrity** | manifest `ssh` (`sshd_config`, `/etc/pam.d/sshd`, `cc-ssh-maxsessions`) and `ssh-ca` (trusted CA, pin, principals, KRL, keys, certificates): sshd refuses to start on a mismatch, checked every 60 s | `vm-install.sh`, `ssh-ca.sh` |

Changes from the Assignment #1 plan (to justify in the report):

- **Session limit with `pam_exec` instead of `pam_limits maxsyslogins 5`**: tested on
  Debian 13, `maxsyslogins` counts through systemd-logind and also counts the
  "manager" session (`systemd --user`) of each logged-in user, so "5" allows 4
  sessions or fewer; and when `pam_limits` refuses, sshd does not close the
  connection, it only restricts it, so the refused connection keeps its place.
  Assignment #1 already named a `pam_exec` counter as the fallback.
- **SSH not in its own container** (see below): forwarding is limited by `PermitOpen`.
- **Host certificate** in addition to the planned user certificates.

Bootstrap of the administrator's certificate: the administrator's computer
reaches the zones only through SSH, which needs the certificate. `provision.sh`
(with `ADMIN_PUBKEY`) therefore adds the admin key with
`restrict,expiry-time=+24h,command="cat <its certificate>"`: that key can print
its own (public) certificate and nothing else (no shell, no forwarding, no
terminal). `./ssh-ca.sh bootstrap off` removes it.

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

Protected: `db` (postgresql.conf, pg_hba.conf), `db-tls` (TLS key, certificates, `network.conf` and pinned root, by `tls.sh`), `ssh` (sshd_config, PAM, session counter), `ssh-ca` (trusted CA, pin, principals, KRL, certificates, by `ssh-ca.sh`), `host` (nftables.conf), `rsyslog` (forwarding of the auth logs to the Firewall VM), `log-tls` (key, certificate and pin of the log channel, by `log-tls.sh`).

## Logs

rsyslog forwards the `auth`/`authpriv` messages (sshd and sshd-session with the
certificate ID and serial, sudo) and `cc-ssh-limit` to the Firewall VM, over RELP
with mutual TLS 1.3 (`services/rsyslog`, certificate `internal.cc.local`), where
Fail2ban bans an address after 3 failed SSH connections in 10 minutes
(`../firewall-vm/README.md`, "Logs and Fail2ban"). They are also kept locally
(`journalctl`, `/var/log/auth.log`).

## SSH and the database on the same VM

SSH is no longer isolated in its own container, so the isolation from the
database data is done on the VM: the data directory is `0700 postgres`, the
configuration is owned by root, `admin` is not in the `postgres` group and has no
sudo, and forwarding is limited by `PermitOpen` to the EJBCA admin UI
(10.10.0.10:8443) and the SSH of the other VMs: 5432 is not reachable through SSH.
