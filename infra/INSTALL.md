# Installation: 4 Debian 13 VMs in VMware Fusion (Apple Silicon)

| VM (hostname) | RAM / vCPU / disk | Network adapters (final) | Address |
|---|---|---|---|
| `firewall` | 1 GB / 1 / 10 GB | 1: **Share with my Mac** (WAN) · 2: CA · 3: DMZ · 4: Internal | DHCP · 10.10.0.1 · 10.20.0.1 · 10.30.0.1 |
| `ca` | 4 GB / 2 / 20 GB | 1: CA | 10.10.0.10/24, gw 10.10.0.1 |
| `dmz` | 2 GB / 2 / 20 GB | 1: DMZ | 10.20.0.10/24, gw 10.20.0.1 |
| `internal` | 2 GB / 1 / 10 GB | 1: Internal | 10.30.0.10/24, gw 10.30.0.1 |

Plan: install **one** base VM on NAT, prepare it (SSH key, packages, project),
**clone** it 3 times, then move each VM to its zone network.

## 1. Base VM (on NAT)

1. Fusion: *File → New → ⋯ → Create a custom virtual machine* → Linux → *Debian
   12.x 64-bit Arm* → UEFI → new disk. In *Settings*: CD/DVD = the
   `debian-13.*-arm64-netinst.iso`, 2 GB RAM, 20 GB disk, network **Share with my Mac**.
2. Installer (*Install*): hostname `firewall`, **empty root password** (the user
   gets `sudo`), user `cc`, *Guided - use entire disk*, software: only
   **SSH server** + **standard system utilities**.
3. On the **Mac**, SSH access with a key (the VM address: `ip -4 -br addr` in the VM):
   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/cc_admin -C cc-admin
   ssh-copy-id -i ~/.ssh/cc_admin.pub cc@<vm-ip>
   cd "/Users/rodrigomanao/Mac Documents/University/MSc 1 ano/1 semestre/CC/CC_Project"
   git pull
   scp -i ~/.ssh/cc_admin -r . cc@<vm-ip>:CC_Project
   scp -i ~/.ssh/cc_admin ~/.ssh/cc_admin.pub cc@<vm-ip>:
   ```
4. In the VM (`ssh -i ~/.ssh/cc_admin cc@<vm-ip>`), the packages every VM needs:
   ```bash
   sudo apt-get update && sudo apt-get install -y git make curl openssl nftables
   sudo poweroff
   ```
5. Fusion: *Virtual Machine → Create Full Clone* three times: `ca`, `dmz`, `internal`.
   In each clone: RAM/CPU from the table, and after the first boot
   `sudo hostnamectl set-hostname <name>`.

Tip: while a VM is still on NAT you can also pre-install its own packages
(e.g. on `ca`: `sudo apt-get install -y postgresql-17 docker.io docker-compose docker-buildx bc`),
so that provisioning later needs less Internet through the firewall.

## 2. Zone networks in Fusion (when: after cloning, before provisioning)

*VMware Fusion → Settings… → Network* → **+** three times. For each network
**untick** NAT, **untick** "Connect the host Mac to this network" and **untick**
DHCP (the Mac must not reach the zones directly, only through the Firewall VM).

| Fusion network | Zone | Subnet |
|---|---|---|
| vmnet2 | CA | 10.10.0.0/24 |
| vmnet3 | DMZ | 10.20.0.0/24 |
| vmnet4 | Internal | 10.30.0.0/24 |

Then, with each VM powered off, *Settings → Network Adapter*:

- `firewall`: adapter 1 stays **Share with my Mac**; *Add Device → Network
  Adapter* three times: vmnet2, vmnet3, vmnet4.
- `ca` → vmnet2, `dmz` → vmnet3, `internal` → vmnet4.

From here the Mac reaches only the Firewall VM (its WAN address); the other VMs
through the Fusion console (or, later, `ssh -J` via the Internal VM).

## 3. Firewall VM

```bash
ip -br link          # e.g. enp2s0 (WAN), enp3s0, enp4s0, enp5s0: compare the MACs with
                     # Settings → Network Adapter N → Advanced options
```

`/etc/network/interfaces` (real names instead of `enpX`):

```
auto lo
iface lo inet loopback

allow-hotplug enp2s0          # adapter 1, WAN (NAT of the Mac)
iface enp2s0 inet dhcp

auto enp3s0                   # CA zone
iface enp3s0 inet static
    address 10.10.0.1/24

auto enp4s0                   # DMZ
iface enp4s0 inet static
    address 10.20.0.1/24

auto enp5s0                   # Internal zone
iface enp5s0 inet static
    address 10.30.0.1/24
```

`provision.sh` finds the four interfaces by address (and the WAN by the default
route) and writes them to `services/firewall/config/interfaces.nft`, so the
names do not have to be edited anywhere:

```bash
sudo systemctl restart networking
cd ~/CC_Project/infra/firewall-vm
sudo ./provision.sh
# Internet for the other VMs while they are provisioned (expires after 2 h):
sudo nft add element inet cc_fw egress { 10.10.0.10, 10.20.0.10, 10.30.0.10 }
```

## 4. Static address of the other VMs

Console of each VM, `/etc/network/interfaces` (interface `enp2s0`; check with `ip -br link`):

```
auto lo
iface lo inet loopback

auto enp2s0
iface enp2s0 inet static
    address 10.10.0.10/24        # dmz: 10.20.0.10/24 · internal: 10.30.0.10/24
    gateway 10.10.0.1            # .1 of the same zone
```

```bash
sudo reboot                      # not "restart networking": dhcpcd from the NAT
                                 # installation would stay and add a 169.254.x.x default route
ip route                         # default via 10.x0.0.1
# DNS: the same server as the Firewall VM (cat /etc/resolv.conf there; Fusion NAT: 172.16.x.2).
# Public resolvers such as 1.1.1.1 may be blocked by the network the Mac is on.
echo "nameserver 172.16.164.2" | sudo tee /etc/resolv.conf
sudo apt-get update              # works while the address is in the firewall's @egress set
                                 # (ping to the Internet does not: only DNS, HTTP(S), NTP pass)
```

## 5. CA VM

```bash
cd ~/CC_Project/infra/ca-vm
sudo ./provision.sh              # PostgreSQL, Docker, secrets, nftables, EJBCA (first start 2-3 min)
sudo make pki-setup              # CC Root CA + CC Issuing CA in EJBCA, profiles, admin cert
sudo make pki-test
sudo make ssh-ca                 # SSH CA (OpenSSH certificates): note the two fingerprints it prints
```

Write down, from this console, the **SSH user CA** and **SSH host CA**
fingerprints (`SHA256:...`, also `ssh-keygen -lf pki/trust/ssh_user_ca.pub` /
`ssh_host_ca.pub`) and the CC Root CA fingerprint (step 6): they are typed on the
other machines, so the trust anchors never depend on the network.

## 6. Internal VM

```bash
cd ~/CC_Project/infra/internal-vm
sudo ADMIN_PUBKEY=~/cc_admin.pub ./provision.sh
# on the CA VM console (step 5), read the fingerprint of the CC Root CA:
#   openssl x509 -in ~/CC_Project/infra/ca-vm/pki/trust/cc-root-ca.pem -noout -fingerprint -sha256
sudo ./tls.sh pin 'AA:BB:...'    # type that fingerprint here (once)
sudo ./tls.sh request            # ORG-DB TLS certificate from EJBCA (asks for the password of cc on the CA VM, then sudo)
sudo ./ssh-ca.sh pin 'SHA256:...'   # SSH user CA fingerprint of step 5
sudo ./ssh-ca.sh request            # host certificate of sshd + certificate of the admin key (CA VM over SSH)
sudo cat /etc/cc/secrets/db_app_rw_password; echo; sudo cat /etc/cc/secrets/db_app_ro_password   # for step 7
sudo ./test.sh
```

`tls.sh request` makes the key and CSR here, signs the CSR on the CA VM over
SSH (`cc@10.10.0.10`, flow 7) and installs the certificate; the private key never
leaves the Internal VM. The certificate is accepted only if it chains to the CC
Root CA **pinned** with `tls.sh pin`: read the fingerprint on the CA VM console
and type it on the Internal VM console, not over the network. Until the
certificate is installed, PostgreSQL listens **only on the Unix socket** (no TCP,
no self-signed certificate): the app cannot connect yet, by design.
Keep `/etc/cc/tls/db/ca.pem`: the app needs it (step 3).

`ssh-ca.sh request` does the same for SSH: the public host key and the admin's
public key go to the CA VM (`make ssh-sign-host` / `ssh-sign-user`), the
certificates and the KRL come back and are installed only if the user CA matches
the **pinned** fingerprint. From then on sshd accepts only certificates of that CA
with the principal `admin` (see `internal-vm/README.md`, "SSH").

## 7. DMZ VM

```bash
cd ~/CC_Project/infra/dmz-vm
sudo ./provision.sh              # Docker, nftables, secrets, manifests, images, app (nginx waits for its certificate)
# the two passwords of step 6:
sudo nano secrets/db_app_rw_password secrets/db_app_ro_password
sudo scripts/tls.sh pin 'AA:BB:...'   # same CC Root CA fingerprint as in step 6
sudo scripts/tls.sh csr               # nginx key (stays here) + requests/nginx.csr
```

Sign the CSR on the CA VM. The DMZ VM cannot reach the CA VM by SSH; the
Internal VM can reach both (flows 7 and 8), so do it from the **Internal VM**:

```bash
scp cc@10.20.0.10:CC_Project/infra/dmz-vm/requests/nginx.csr /tmp/
scp /tmp/nginx.csr cc@10.10.0.10:/tmp/
ssh -t cc@10.10.0.10 'cd CC_Project/infra/ca-vm && sudo make pki-issue NAME=nginx TYPE=server CSR=/tmp/nginx.csr CN=www.cc.local SAN="dns:www.cc.local"'
scp cc@10.10.0.10:CC_Project/infra/ca-vm/pki/issued/nginx/cert.pem cc@10.10.0.10:CC_Project/infra/ca-vm/pki/issued/nginx/ca.pem /tmp/
scp /tmp/cert.pem /tmp/ca.pem cc@10.20.0.10:/tmp/
cp /tmp/ca.pem /tmp/cc-chain.pem && chmod 644 /tmp/cc-chain.pem   # for the Mac (step 9)
```

Back on the DMZ VM:

```bash
sudo scripts/tls.sh install /tmp/cert.pem /tmp/ca.pem   # checks it against the pinned root, CRLs, starts nginx
sudo docker compose exec app node cli.js add-user alice editor   # asks the password; prints the TOTP secret / otpauth URI
sudo docker compose exec app node cli.js add-user bob reader
sudo make test
```

Load each `otpauth://` URI (or the secret) in an authenticator app (Google
Authenticator, Aegis, FreeOTP, 1Password...): it is shown only once.

Then, on the Firewall VM: `sudo nft flush set inet cc_fw egress` (no more Internet for the zones).

## 8. Logs to the Firewall VM (rsyslog, RELP over TLS 1.3) and Fail2ban

`provision.sh` already installed rsyslog on every VM: the DMZ, Internal and CA VMs
forward their security logs (nginx, app, sshd, logins) to the Firewall VM, where
Fail2ban reads them (`firewall-vm/README.md`, "Logs and Fail2ban"). The channel
needs one certificate per VM from EJBCA, made like the ORG-DB one: the key stays
on the VM, only the CSR goes to the CA VM, and the certificate is installed only
if it chains to the **pinned** CC Root CA (same fingerprint as in step 6). Until
then the messages wait in a disk queue on each VM.

CA VM and Internal VM (console), signed directly (locally / over SSH, flow 7):

```bash
cd ~/CC_Project/infra/ca-vm            # internal-vm on the Internal VM
sudo ../common/logging/log-tls.sh pin 'AA:BB:...'
sudo ../common/logging/log-tls.sh request    # ca.cc.local / internal.cc.local (TLS client)
```

Firewall VM and DMZ VM (console), they cannot reach the CA VM by SSH:

```bash
cd ~/CC_Project/infra/firewall-vm      # dmz-vm on the DMZ VM
sudo ../common/logging/log-tls.sh pin 'AA:BB:...'
sudo ../common/logging/log-tls.sh csr        # key (stays here) + /etc/cc/log-tls/request.csr
```

Sign both CSRs on the CA VM, from the **Internal VM** (it reaches the Firewall VM,
the DMZ VM and the CA VM):

```bash
scp cc@10.30.0.1:/etc/cc/log-tls/request.csr /tmp/log-server.csr
scp cc@10.20.0.10:/etc/cc/log-tls/request.csr /tmp/log-dmz.csr
scp /tmp/log-server.csr /tmp/log-dmz.csr cc@10.10.0.10:/tmp/
ssh -t cc@10.10.0.10 'cd CC_Project/infra/ca-vm &&
  sudo make pki-issue NAME=log-server TYPE=server CSR=/tmp/log-server.csr CN=log.cc.local SAN="dns:log.cc.local ip:10.10.0.1 ip:10.20.0.1 ip:10.30.0.1" &&
  sudo make pki-issue NAME=log-dmz TYPE=client CSR=/tmp/log-dmz.csr CN=dmz.cc.local SAN="dns:dmz.cc.local ip:10.20.0.10"'
I=CC_Project/infra/ca-vm/pki/issued
scp cc@10.10.0.10:$I/log-server/cert.pem /tmp/log-server-cert.pem; scp cc@10.10.0.10:$I/log-server/ca.pem /tmp/log-ca.pem
scp cc@10.10.0.10:$I/log-dmz/cert.pem /tmp/log-dmz-cert.pem
scp /tmp/log-server-cert.pem /tmp/log-ca.pem cc@10.30.0.1:/tmp/
scp /tmp/log-dmz-cert.pem /tmp/log-ca.pem cc@10.20.0.10:/tmp/
```

Back on the consoles:

```bash
sudo ../common/logging/log-tls.sh install /tmp/log-server-cert.pem /tmp/log-ca.pem   # Firewall VM
sudo ../common/logging/log-tls.sh install /tmp/log-dmz-cert.pem /tmp/log-ca.pem      # DMZ VM
```

Tests: first on the DMZ, Internal and CA VMs (each sends a marker line), then on
the Firewall VM (markers received, TLS policy, jails, filters, ban in nftables):

```bash
sudo ../common/logging/test-logs.sh
```

## 9. From the Mac (the "Internet")

WAN address of the Firewall VM: in the firewall, `ip -4 -br addr show enp2s0`.

**SSH** (certificates only, see `internal-vm/README.md`):

```bash
# 1. The certificate of the admin key: the plain key can only print it (bootstrap)
ssh -i ~/.ssh/cc_admin -o HostKeyAlias=ssh.cc.local -o UserKnownHostsFile=~/.ssh/cc_known_hosts \
    admin@<firewall-wan-ip> > ~/.ssh/cc_admin-cert.pub.new && mv ~/.ssh/cc_admin-cert.pub.new ~/.ssh/cc_admin-cert.pub
ssh-keygen -L -f ~/.ssh/cc_admin-cert.pub     # Signing CA = SSH user CA fingerprint (CA VM console)
# 2. The host CA: from now on the server is verified by its certificate, not by trust on first use
scp -i ~/.ssh/cc_admin -o CertificateFile=~/.ssh/cc_admin-cert.pub -o HostKeyAlias=ssh.cc.local -o UserKnownHostsFile=~/.ssh/cc_known_hosts \
    admin@<firewall-wan-ip>:/etc/ssh/cc/host_ca.pub ~/.ssh/cc_ssh_host_ca.pub
ssh-keygen -lf ~/.ssh/cc_ssh_host_ca.pub      # must be the SSH host CA fingerprint (CA VM console)
echo "@cert-authority ssh.cc.local $(cat ~/.ssh/cc_ssh_host_ca.pub)" > ~/.ssh/cc_known_hosts
```

`~/.ssh/config`:

```
Host cc-internal
    HostName <firewall-wan-ip>
    User admin
    IdentityFile ~/.ssh/cc_admin
    CertificateFile ~/.ssh/cc_admin-cert.pub
    IdentitiesOnly yes
    HostKeyAlias ssh.cc.local
    UserKnownHostsFile ~/.ssh/cc_known_hosts
    StrictHostKeyChecking yes
Host cc-ca cc-dmz cc-fw
    User cc
    IdentityFile ~/.ssh/cc_admin
    IdentitiesOnly yes
    ProxyJump cc-internal
Host cc-ca
    HostName 10.10.0.10
Host cc-dmz
    HostName 10.20.0.10
Host cc-fw
    HostName 10.30.0.1
```

```bash
ssh cc-internal                                   # Internal VM (certificate, host certificate checked)
ssh cc-ca                                         # CA VM through the Internal VM (PermitOpen 10.10.0.10:22)
ssh -N -L 8443:10.10.0.10:8443 cc-internal        # EJBCA admin UI: https://localhost:8443/ejbca/adminweb/
SSH_HOST=<firewall-wan-ip> KEY=~/.ssh/cc_admin HOST_CA=~/.ssh/cc_ssh_host_ca.pub \
  ~/CC_Project/infra/internal-vm/test-ssh.sh     # SSH tests (~1 min)
```

Then, on the Internal VM console: `sudo ./ssh-ca.sh bootstrap off` (only
certificates log in; it also expires by itself 24 h after `provision.sh` / `on`;
`on` again to fetch a renewed certificate). While it is on, always give the
certificate (`CertificateFile`, as in the config above): with only `-i` the client
offers the plain key first and gets the certificate printed instead of a session.

**Web**:

```bash
echo '<firewall-wan-ip>  www.cc.local' | sudo tee -a /etc/hosts
scp cc-internal:/tmp/cc-chain.pem .                              # CC Issuing CA + CC Root CA (step 7)
awk '/BEGIN/{n++} n==2' cc-chain.pem > cc-root-ca.pem
openssl x509 -in cc-root-ca.pem -noout -fingerprint -sha256        # must be the value read on the CA VM console
curl --cacert cc-root-ca.pem https://www.cc.local/login            # TLS 1.3, login page
curl -I http://www.cc.local/                                       # 301 -> https
nmap -Pn -p 1-1024 <firewall-wan-ip>                     # only 22, 80 and 443 open
WEB=<firewall-wan-ip> CA=cc-root-ca.pem EDITOR='alice:<pw>:<totp secret>' READER='bob:<pw>:<totp secret>' \
  ~/CC_Project/infra/dmz-vm/scripts/test-web.sh       # needs openssl 3.5 (brew install openssl@3) for the ML-KEM check
WEB=<firewall-wan-ip> CA=cc-root-ca.pem \
  ~/CC_Project/infra/dmz-vm/scripts/perf-web.sh       # performance end to end (dmz-vm/README.md, "Performance");
                                                      # needs curl with OpenSSL 3.5 (brew install curl) for --curves
```

In a browser: trust `cc-root-ca.pem` (macOS: Keychain Access → System → import,
then "Always Trust" for SSL; Firefox: Settings → Certificates → Import), open
<https://www.cc.local>, log in with the password and the code of the authenticator app.

**Fail2ban** (`firewall-vm/README.md`, "Logs and Fail2ban"). The test scripts
above fail logins on purpose (`test-ssh.sh`: expired, revoked, wrong keys;
`test-web.sh`: wrong passwords, TOTP reuse, rate limit), so Fail2ban bans the Mac
after the third one. Before running them, exempt the Mac on the Firewall VM (until
Fail2ban restarts), and take it out again afterwards:

```bash
sudo tail -3 /var/log/cc/10.30.0.10/sshd-session.log      # the Mac's address as the firewall sees it
for j in cc-sshd cc-app-login cc-nginx-login-limit cc-nginx-modsecurity; do
  sudo fail2ban-client set $j addignoreip <mac-ip>         # after the tests: delignoreip
done
```

To see a ban (from the Mac, without the exemption):

```bash
ssh-keygen -q -t ed25519 -N '' -f /tmp/wrong_key                # a key the server does not know
for i in 1 2 3; do ssh -o IdentitiesOnly=yes -i /tmp/wrong_key admin@<firewall-wan-ip> true; done
ssh cc-internal                                            # now: timeout (banned for 30 min)
# Firewall VM console:
sudo fail2ban-client status cc-sshd                        # Banned IP list: <mac-ip>
sudo nft list table inet f2b-table                         # set addr-set-cc-sshd, hook forward
sudo fail2ban-client set cc-sshd unbanip <mac-ip>
```

## Problems

| Symptom | Check |
|---|---|
| A VM has no Internet during provisioning | firewall: `sudo nft list set inet cc_fw egress`; VM: `gateway`, `/etc/resolv.conf` |
| Zones cannot reach each other | firewall: `sysctl net.ipv4.ip_forward` = 1 (0 = LOCKDOWN: `journalctl -u cc-firewall`); interface names in the `define`s; `journalctl -k \| grep CC-FW` |
| No logs on the Firewall VM | VM: `sudo ../common/logging/log-tls.sh status`, `journalctl -u rsyslog \| grep omrelp`; firewall: `ss -tn sport = :6514`, `journalctl -u rsyslog \| grep imrelp` |
| The Mac cannot connect any more (timeout) | banned by Fail2ban: firewall `sudo fail2ban-client banned`, then `sudo fail2ban-client unban <ip>` |
| A service does not start | `journalctl -u <unit>`: look for `INTEGRITY FAIL` (config edited without `./provision.sh config`) |
| EJBCA not ready | CA VM: `sudo docker compose logs -f ejbca` (first start takes 2-3 minutes) |
