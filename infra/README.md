# Infrastructure

One host per zone (Assignment #1, Figure 1, updated after the professor's review):

| Host | Zone / subnet | Address | Services | Directory |
|---|---|---|---|---|
| Firewall VM | WAN + gateway of every zone | `.1` of each zone | nftables (default deny) + Fail2ban | [`firewall-vm/`](firewall-vm/) |
| CA VM | CA zone 10.10.0.0/24 | 10.10.0.10 (`pki.cc.local`) | EJBCA CE 9.6.3 (container, host network) with **CC Root CA** (offline) and **CC Issuing CA**; EJBCA-DB = native PostgreSQL 17 on 127.0.0.1 | [`ca-vm/`](ca-vm/) |
| Docker host | DMZ 10.20.0.0/24 | nginx 10.20.0.10, app 10.20.0.20 (ipvlan) | Nginx + ModSecurity, Node.js app (containers) | [`docker-host/`](docker-host/) |
| Internal VM | Internal zone 10.30.0.0/24 | 10.30.0.10 (`db.cc.local`) | ORG-DB = native PostgreSQL 17, OpenSSH (native, not in a container) | [`internal-vm/`](internal-vm/) |

Shared: [`common/integrity/`](common/integrity/) - HMAC-SHA3-256 manifests, the
container entrypoint wrapper and, for the VMs, `vm-install.sh` + `cc-integrity@.timer`.

## What changed after the review

1. **CA zone and Internal zone are VMs**, not Docker networks on the Docker host.
   Only the DMZ (public services) stays in containers.
2. **SSH is not in a container**: OpenSSH runs natively on the Internal VM.
3. **The whole PKI is in EJBCA**: the CC Root CA is no longer a separate
   OpenSSL + SoftHSM2 container; both CAs are EJBCA CAs (the root kept offline).
   EJBCA and its database run on the same VM, at the same address.
4. **SoftHSM2 is removed** from the project.

## Data flows (all routed by the Firewall VM, no NAT between zones)

| # | From | To | Port | Purpose |
|---|---|---|---|---|
| 1 | Internet | Firewall VM -> nginx 10.20.0.10 | TCP/443 (DNAT) | HTTPS (TLS 1.3) |
| 2 | Internet | Firewall VM -> Internal VM 10.30.0.10 | TCP/22 (DNAT) | SSH (administration) |
| 3 | nginx 10.20.0.10 | app 10.20.0.20 | TCP/3000 | HTTP, same segment (does not cross the firewall) |
| 4 | app 10.20.0.20 | ORG-DB 10.30.0.10 | TCP/5432 | PostgreSQL over TLS |
| 5 | nginx 10.20.0.10 | EJBCA 10.10.0.10 | TCP/8080 | OCSP (stapling) and CRL |
| 6 | Internal VM 10.30.0.10 (sshd) | EJBCA 10.10.0.10 | TCP/8443 | SSH tunnel to the EJBCA admin UI |
| 7 | Internal VM 10.30.0.10 (sshd) | CA VM 10.10.0.10 | TCP/22 | `ssh -J` to administer the CA VM |
| - | EJBCA | EJBCA-DB | 127.0.0.1:5432 | inside the CA VM, never on the network |
| - | Docker host, VMs | Firewall VM | TCP/6514 | rsyslog over TLS -> Fail2ban (log flow) |

Everything else between zones, and every connection from a zone to the
Internet, is dropped by the Firewall VM (nftables, `forward` policy drop). Each VM also has
its own host firewall (nftables, default drop) that accepts only its rows of
this table, as a second layer.

## Order of installation

1. Firewall VM: `sudo ./provision.sh` (interfaces + rules above). While a host is
   provisioned, allow it to reach the Internet for 2 h:
   `sudo nft add element inet cc_fw egress { <address> }`.
2. CA VM: `sudo ./provision.sh && sudo make pki-setup`.
3. Internal VM: `sudo ./provision.sh`; copy `/etc/cc/secrets/db_app_*_password`
   to `docker-host/secrets/`.
4. Docker host: `make setup && make up`.
5. Certificates (step 2/3): each service makes its key + CSR on its own host, the
   CA VM signs it (`make pki-issue ... CSR=`), the certificate is copied back.

The diagram is in [`../Docs/diagram/`](../Docs/diagram/).
