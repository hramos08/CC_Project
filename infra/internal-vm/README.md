# Internal VM (Internal zone, 10.30.0.10)

Debian trixie VM with two native services (no containers):

| Service | Listens on | Accepts (host firewall + service config) |
|---|---|---|
| ORG-DB, PostgreSQL 17 | 10.30.0.10:5432 | only the DMZ VM (app), 10.20.0.10 (`pg_hba.conf` + nftables) |
| OpenSSH | 10.30.0.10:22 | from the Internet through the Firewall VM (DNAT TCP/22) |

Network: static `10.30.0.10/24`, gateway `10.30.0.1` (Firewall VM).

## Usage (from the VM console, as root)

```bash
sudo ADMIN_PUBKEY=/path/admin_ed25519.pub ./provision.sh   # first installation
sudo ./provision.sh config        # after an intended change in services/*/config
sudo ./test.sh                    # tests (evidence for the report)
journalctl -u 'cc-integrity@*'    # integrity checks (every 60 s)
```

`provision.sh` installs the packages, writes `/etc/hosts` (`pki.cc.local`),
creates the ORG-DB passwords in `/etc/cc/secrets` (root 0700; copy them to
`dmz-vm/secrets/`), the `admin` account (password locked), the database
`org` with the roles `app_rw` (SELECT/INSERT/UPDATE on `news`) and `app_ro`
(SELECT), and installs the configuration with its integrity manifests.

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

Protected: `db` (postgresql.conf, pg_hba.conf), `ssh` (sshd_config), `host` (nftables.conf).

## SSH and the database on the same VM

SSH is no longer isolated in its own container, so the isolation from the
database data is done on the VM: the data directory is `0700 postgres`, the
configuration is owned by root, `admin` is not in the `postgres` group and has no
sudo for PostgreSQL, and forwarding is limited by `PermitOpen` (step 4) to the
EJBCA admin UI (10.10.0.10:8443) and the CA VM (10.10.0.10:22).
