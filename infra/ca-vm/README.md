# CA VM (CA zone, 10.10.0.10 - `pki.cc.local`)

Debian trixie VM with the whole PKI:

| Component | How it runs | Listens on | Accepts (host firewall) |
|---|---|---|---|
| EJBCA CE 9.6.3 (CC Root CA offline + CC Issuing CA) | container, `network_mode: host` | 10.10.0.10:8080 (OCSP/CRL), :8443 (admin) | 8080 only from nginx 10.20.0.10; 8443 only from the SSH server 10.30.0.10 |
| EJBCA-DB, PostgreSQL 17 | native | 127.0.0.1:5432 | only EJBCA (loopback) |
| SSH (VM administration) | native | :22 | only from 10.30.0.10 (`ssh -J`) |
| SSH CA (OpenSSH certificates) | `pki/ssh-ca.sh`, keys in `secrets/ssh-ca/` (root 0600) | – (files) | signs on this console only |

EJBCA and its database share the VM and its address. Network: static
`10.10.0.10/24`, gateway `10.10.0.1` (Firewall VM).

## Usage (on the VM, as root)

```bash
sudo ./provision.sh        # packages, secrets, EJBCA-DB, host firewall, manifests, EJBCA
sudo make pki-setup        # Root CA + Issuing CA in EJBCA, profiles, admin certificate
sudo make pki-test         # PKI tests (evidence for the report)
sudo make ssh-ca           # SSH CA (user CA + host CA), prints the fingerprints to pin
sudo make ssh-list         # SSH certificates issued; ssh-sign-user / ssh-sign-host / ssh-revoke
sudo make verify           # every integrity check now
sudo ../common/logging/log-tls.sh pin <SHA256>   # log channel to the Firewall VM (INSTALL step 8):
sudo ../common/logging/log-tls.sh request        # certificate ca.cc.local, signed here; logins and sudo
sudo ../common/logging/test-logs.sh              # are forwarded with RELP over TLS 1.3
sudo make help             # all targets
```

See [pki/README.md](pki/README.md) for the PKI, its policies and the changes
from Assignment #1.

## Layout

| Path | Content |
|---|---|
| `docker-compose.yml` | the ejbca container (host network, secrets, hardening) |
| `images/ejbca/` | EJBCA image + ProfileGen (certificate / end entity profiles) |
| `services/ejbca/` | `pki.conf`, mounted read-only, manifest checked by the container |
| `services/ejbca-db/` | `postgresql.conf`, `pg_hba.conf` (native, `vm-install.sh`), `setup.sql` |
| `services/host/` | `nftables.conf` (native, `vm-install.sh`) |
| `services/rsyslog/` | forwarding of logins and sudo to the Firewall VM (native, `vm-install.sh`) |
| `pki/` | PKI scripts and tests |
| `secrets/` | generated, root 0700, never committed |
