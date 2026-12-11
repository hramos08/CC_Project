# Infrastructure

One host per zone (Assignment #1, Figure 1, updated after the professor's review):

| Host | Zone / subnet | Address | Services | Directory |
|---|---|---|---|---|
| Firewall VM | WAN + gateway of every zone | `.1` of each zone | nftables (default deny) + Fail2ban | [`firewall-vm/`](firewall-vm/) |
| CA VM | CA zone 10.10.0.0/24 | 10.10.0.10 (`pki.cc.local`) | EJBCA CE 9.6.3 (container, host network) with **CC Root CA** (offline) and **CC Issuing CA**; EJBCA-DB = native PostgreSQL 17 on 127.0.0.1 | [`ca-vm/`](ca-vm/) |
| DMZ VM | DMZ 10.20.0.0/24 | 10.20.0.10 (`www.cc.local`) | Nginx + ModSecurity and Node.js app (containers, host network; app on 127.0.0.1:3000) | [`dmz-vm/`](dmz-vm/) |
| Internal VM | Internal zone 10.30.0.0/24 | 10.30.0.10 (`db.cc.local`) | ORG-DB = native PostgreSQL 17, OpenSSH (native, not in a container) | [`internal-vm/`](internal-vm/) |

Shared: [`common/integrity/`](common/integrity/) - HMAC-SHA3-256 manifests, the
container entrypoint wrapper and, for the VMs, `vm-install.sh` + `cc-integrity@.timer`.

## What changed after the review

1. **One VM per zone** (CA, DMZ, Internal), instead of Docker networks on one
   Docker host. Containers remain only where they help (EJBCA, nginx, app), always
   with the VM's network, so each zone has a single address.
2. **SSH is not in a container**: OpenSSH runs natively on the Internal VM.
3. **The whole PKI is in EJBCA**: the CC Root CA is no longer a separate
   OpenSSL + SoftHSM2 container; both CAs are EJBCA CAs (the root kept offline).
   EJBCA and its database run on the same VM, at the same address.
4. **SoftHSM2 is removed** from the project.

## Data flows (all routed by the Firewall VM, no NAT between zones)

| # | From | To | Port | Purpose |
|---|---|---|---|---|
| 1 | Internet | Firewall VM -> DMZ VM 10.20.0.10 (nginx) | TCP/443 (DNAT -> 8443), TCP/80 (DNAT -> 8080) | HTTPS (TLS 1.3); 80 only answers 301 -> https |
| 2 | Internet | Firewall VM -> Internal VM 10.30.0.10 | TCP/22 (DNAT) | SSH (administration), OpenSSH certificates only, max 5 sessions |
| 3 | nginx | app | 127.0.0.1:3000 | HTTP inside the DMZ VM (does not cross the network) |
| 4 | DMZ VM 10.20.0.10 (app) | ORG-DB 10.30.0.10 | TCP/5432 | PostgreSQL over TLS 1.3 (verify-full + CRL) |
| 5 | DMZ VM 10.20.0.10 (nginx, `tls.sh crl`) | EJBCA 10.10.0.10 | TCP/8080 | OCSP (stapling) and CRL |
| 6 | Internal VM 10.30.0.10 (sshd) | EJBCA 10.10.0.10 | TCP/8443 | SSH tunnel to the EJBCA admin UI |
| 7 | Internal VM 10.30.0.10 (sshd) | CA VM 10.10.0.10 | TCP/22 | `ssh -J` to administer the CA VM |
| 8 | Internal VM 10.30.0.10 (sshd) | DMZ VM 10.20.0.10 | TCP/22 | `ssh -J` to administer the DMZ VM |
| - | EJBCA | EJBCA-DB | 127.0.0.1:5432 | inside the CA VM, never on the network |
| - | DMZ VM, CA VM, Internal VM | Firewall VM | TCP/6514 | rsyslog, RELP over TLS 1.3 (mutual, EJBCA certificates) -> Fail2ban (log flow) |

nginx and the app share the DMZ VM's address, so flows 4 and 5 are filtered by
host (10.20.0.10), not by container: ORG-DB additionally requires the app's
role and password (`pg_hba.conf`, SCRAM, TLS), and EJBCA's 8080 serves only
public data (OCSP, CRL, CA certificates).

Everything else between zones, and every connection from a zone to the
Internet, is dropped by the Firewall VM (nftables, `forward` policy drop). Each VM also has
its own host firewall (nftables, default drop) that accepts only its rows of
this table, as a second layer.

## Order of installation

Step by step, Debian 13: [INSTALL.md](INSTALL.md) (VMware Fusion) or
[INSTALL-virtualbox.md](INSTALL-virtualbox.md) (VirtualBox).

1. Firewall VM: `sudo ./provision.sh` (interfaces + rules above). While a host is
   provisioned, allow it to reach the Internet for 2 h:
   `sudo nft add element inet cc_fw egress { <address> }`.
2. CA VM: `sudo ./provision.sh && sudo make pki-setup`.
3. Internal VM: `sudo ./provision.sh`; copy `/etc/cc/secrets/db_app_*_password`
   to `dmz-vm/secrets/`.
4. DMZ VM: `sudo ./provision.sh` (copy the ORG-DB passwords to `dmz-vm/secrets/` first).
5. Certificates (step 2/3): each service makes its key + CSR on its own host, the
   CA VM signs it (`make pki-issue ... CSR=`), the certificate is copied back.

The diagram is in [`../Docs/diagram/`](../Docs/diagram/).
