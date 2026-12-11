# Firewall VM (perimeter firewall and router between the zones)

Debian trixie VM, `.1` and default gateway of every zone. Planned with iptables
in Assignment #1; implemented with **nftables**, the native interface of the
`nf_tables` kernel module that `iptables-nft` already uses: one ruleset for
filter and NAT, atomic loading, named sets with timeouts (Fail2ban, SSH rate
limit, provisioning egress), and the same tool as the host firewalls of the
other VMs.

| Interface | Network | Address | Hosts |
|---|---|---|---|
| `WAN_IF` | bridged / NAT (Mac's network) | DHCP, default route | Internet, clients, attacker |
| `CA_IF` | CA zone (VMware vmnet2 / VirtualBox `cc-ca`) | 10.10.0.1/24 | CA VM 10.10.0.10 |
| `DMZ_IF` | DMZ (vmnet3 / `cc-dmz`) | 10.20.0.1/24 | DMZ VM 10.20.0.10 (nginx + app) |
| `INT_IF` | Internal zone (vmnet4 / `cc-internal`) | 10.30.0.1/24 | Internal VM 10.30.0.10 |

The zone networks must be private to the VMs (VMware: no "connect the host";
VirtualBox: *Internal Network*, not host-only): otherwise the physical host
reaches the zones directly, without crossing the firewall.

The interface names depend on the hypervisor and the CPU (VirtualBox on Intel:
`enp0s3`...; VMware: `enp2s0`...; different again on Apple Silicon), so
`provision.sh` finds them: the interface with 10.10.0.1 is `CA_IF`, and so on,
and the one with the default route is `WAN_IF`. It writes them to
`services/firewall/config/interfaces.nft` (not committed), which `nftables.conf`
includes and the integrity manifest covers. Override with
`sudo WAN_IF=... CA_IF=... DMZ_IF=... INT_IF=... ./provision.sh`. Addresses and
ports are `define`s at the top of `services/firewall/config/nftables.conf`.

Installation of the VMs: [../INSTALL.md](../INSTALL.md) (VMware Fusion),
[../INSTALL-virtualbox.md](../INSTALL-virtualbox.md) (VirtualBox).
Every zone has a single VM with a single address (the DMZ VM runs nginx and
the app as containers with the VM's network).

## Usage (from the VM console, as root)

```bash
sudo ./provision.sh             # first installation
sudo ./provision.sh config      # after an intended change in services/*/config
sudo nft list ruleset
journalctl -k | grep CC-FW      # dropped packets
journalctl -u 'cc-integrity@*'  # integrity checks (every 60 s)

# Provisioning of a host that needs the Internet (apt, docker pull), for 2 h:
sudo nft add element inet cc_fw egress { 10.10.0.10 }
sudo nft delete element inet cc_fw egress { 10.10.0.10 }   # or wait for it to expire
```

## Rules (`inet cc_fw`)

Default `drop` on `input` and `forward`; `invalid` dropped and
`established,related` accepted first; a rate-limited log before each final drop.

| # | From | To | Port | Rule |
|---|---|---|---|---|
| 1 | Internet | DMZ VM 10.20.0.10 (nginx) | TCP/443 → 8443 (HTTPS), TCP/80 → 8080 (301 → https) | DNAT, `ct status dnat` in forward |
| 2 | Internet | Internal VM 10.30.0.10 | TCP/22 | DNAT; max. 10 new connections/min per IP |
| 4 | DMZ VM 10.20.0.10 (app) | ORG-DB 10.30.0.10 | TCP/5432 | forward, no NAT |
| 5 | DMZ VM 10.20.0.10 (nginx) | EJBCA 10.10.0.10 | TCP/8080 | forward, no NAT |
| 6, 7 | Internal VM 10.30.0.10 | CA VM 10.10.0.10 | TCP/8443, TCP/22 | forward, no NAT |
| 8 | Internal VM 10.30.0.10 | DMZ VM 10.20.0.10 | TCP/22 | forward, no NAT (`ssh -J`) |
| – | DMZ VM, CA VM, Internal VM | Firewall VM | TCP/6514 | input (rsyslog, RELP over TLS 1.3 → Fail2ban) |
| – | Internal VM | Firewall VM | TCP/22 | input (`ssh -J`, administration) |
| – | host in `@egress` | Internet | 53, 80, 443, 123 | forward + masquerade, temporary |

- Inbound traffic is DNAT-ed **without masquerade**, and nothing is translated
  between zones: nginx, sshd, `pg_hba.conf`, the host firewalls of the VMs and
  Fail2ban all see the real source address.
- `ct status dnat`: the forward rules for flows 1 and 2 accept only connections
  created by the DNAT, never packets sent straight to the internal address.
- Anti-spoofing: reverse-path check with `fib` (one zone cannot use another
  zone's addresses) and drop of private sources arriving on the WAN.
- UDP/TCP 53 is not exposed: the scenario has no DNS server.
- TCP/80 is open only for the HTTP → HTTPS redirect: nginx answers every request
  on it with a 301 and no content (HSTS then keeps browsers on HTTPS). It is the
  one exception to "only 22 and 443".
- Flow 3 (nginx → app) is inside the DMZ VM (127.0.0.1:3000) and does not cross this VM.

## Configuration integrity

The same mechanism as the other VMs (`../common/integrity/vm-install.sh`):
HMAC-SHA3-256 key `/etc/cc/integrity/<svc>.key` (root, created on the VM, never
leaves it), manifest `/etc/cc/integrity/<svc>.MANIFEST`, and
`cc-integrity@<svc>.timer` every 60 s.

| Service | Files | Checked before start |
|---|---|---|
| `firewall` | `nftables.conf`, `interfaces.nft`, `99-cc-firewall.conf`, `cc-firewall-load`, `cc-firewall.service` | by `cc-firewall-load` |
| `rsyslog` | `rsyslog.d/10-cc-log-server.conf`, `logrotate.d/cc-remote` | `ExecStartPre` drop-in |
| `log-tls` | `/etc/cc/log-tls/`: key, certificate, CA chain, pin (`log-tls.sh`) | `ExecStartPre` drop-in of rsyslog |
| `fail2ban` | `jail.d/00-cc-nftables.local`, `jail.d/10-cc-jails.local`, `filter.d/cc-*.conf` | `ExecStartPre` drop-in |

The firewall **fails closed**, unlike the services of the other VMs (where a
unit that refuses to start is enough): `ip_forward` is 0 at boot
(`99-cc-firewall.conf`) and `cc-firewall-load` enables it only after the check,
`nft -c` and the load succeed. On any failure it loads a lockdown ruleset
(loopback and replies only, no forwarding) and logs `LOCKDOWN` with priority
`auth.crit`. Debian's `nftables.service` is masked, since it would load
`/etc/nftables.conf` without the check.

## Logs and Fail2ban

The DMZ, Internal and CA VMs send their security logs to this VM with rsyslog;
Fail2ban reads them and bans the client address in nftables.

```
DMZ VM       nginx, app (Docker journald driver) ─┐
Internal VM  sshd, cc-ssh-limit, sudo ─────────────┼─ RELP over TLS 1.3 ─▶ rsyslog (6514) ─▶ /var/log/cc/<VM address>/<program>.log
CA VM        logins, sudo ─────────────────────────┘   mutual, EJBCA certs                     │
                                                                                               ▼
                                         ban: inet f2b-table, hook forward, priority -1 ◀── Fail2ban
```

**Channel** (`services/rsyslog`, `../common/logging/log-tls.sh`):

| Property | How |
|---|---|
| Confidentiality, integrity | TLS 1.3 only, AES-256-GCM / ChaCha20-Poly1305, X25519MLKEM768 (hybrid post-quantum) first |
| Authentication of the server | certificate `log.cc.local` (TLS server, SAN `DNS:log.cc.local`; the clients connect to that name, mapped in `/etc/hosts` to the firewall address of their zone) from the CC Issuing CA; each client checks the chain (CC chain only) and the name |
| Authentication of the clients | certificates `dmz.cc.local`, `internal.cc.local`, `ca.cc.local` (TLS client); the server accepts only those names (`permittedPeer`) with a CC chain |
| Trust anchor | CC Root CA, its SHA-256 **pinned** on each VM (`log-tls.sh pin`), typed from the CA VM console |
| Which VM wrote a line | the file is named after the TCP peer address (`fromhost-ip`), not after the HOSTNAME the sender writes; nftables accepts 6514 only from the three VMs, on their own interface, with anti-spoofing |
| No loss, no duplicates | RELP: every message is acknowledged and kept in a disk queue on the sender until then (also while this VM is down). Plain syslog over TLS (RFC 5425) was tested and lost the first message after a server restart and repeated the next one, which would make Fail2ban miss or double-count failures |
| Private keys | ECDSA P-384, made on each VM, root 0600, never leave it; covered by the `log-tls` manifest |

Limitation: librelp has no CRL option, so the log server does not check
revocation of the client certificates. A stolen client key only works from the
address of that VM (nftables), where its own rsyslog could already write. To
exclude a VM, remove its name from `permittedPeer` (`./provision.sh config`).

**Jails** (`services/fail2ban`). Policy: a client that fails more than 2 times
in 10 minutes is banned for 30 minutes; again within a day, twice as long each
time (at most 1 week). The ban drops every forwarded port of that address
(`allports`, also connections already open), in `inet f2b-table` (priority -1,
before `inet cc_fw`), so a firewall reload keeps the bans.

| Jail | Log | Counted | maxretry |
|---|---|---|---|
| `cc-sshd` | `10.30.0.10/sshd-session.log` | each SSH connection that ends without a login: refused key or certificate (expired, revoked, other CA), unknown or forbidden user, `MaxAuthTries` | 3 |
| `cc-app-login` | `10.20.0.10/app.log` | `LOGIN FAIL` (wrong password, unknown user, wrong or reused TOTP, bad CSRF token) | 3 |
| `cc-nginx-login-limit` | `10.20.0.10/nginx.log` | requests refused with 429 by `limit_req` zone `login` | 3 |
| `cc-nginx-modsecurity` | `10.20.0.10/nginx.log` | requests denied by ModSecurity (OWASP CRS) | 5 |

- Never banned (`ignoreip`): the three zones. The VMs are not clients, and banning
  10.30.0.10 would also cut the replies of ORG-DB to the app.
- Not counted: the 6th SSH session of a valid user (`cc-ssh-maxsessions`), scanners
  that never try a login (limited by the SSH rate limit of the firewall), the
  general rate limit of the site.
- Filters anchored on the fields the server writes: the address in a request
  path, in an SSH user name (spaces included) or in a header never becomes the
  banned address (tested in `test-logs.sh`). The time is the reception time on
  this VM, not a date inside the message.
- Debian's own `sshd` jail is off: this VM's sshd accepts only the Internal VM.

```bash
sudo fail2ban-client status cc-sshd           # failures, banned addresses
sudo fail2ban-client banned                   # all jails
sudo fail2ban-client set cc-sshd unbanip <ip>
sudo nft list table inet f2b-table
sudo tail -f /var/log/cc/10.20.0.10/app.log   # logs received from the DMZ VM
sudo ../common/logging/log-tls.sh status      # certificate, RELP sessions
```

## Tests

```bash
# From the Internet side
nmap -Pn -p- <WAN IP>                     # only 22, 80 (redirect) and 443 open
nmap -Pn -sU -p 53 <WAN IP>               # 53 not open
# From the DMZ (e.g. docker exec into nginx / app)
nc -vz -w3 10.30.0.10 5432                # from nginx: dropped; from app: open
nc -vz -w3 10.10.0.10 8443                # from the DMZ: dropped
curl -s -o /dev/null -w '%{http_code}\n' http://example.com   # from any zone: no Internet
# Integrity: change one character in /etc/nftables.conf, then
sudo systemctl reload cc-firewall         # -> LOCKDOWN, ip_forward = 0
sudo systemctl start cc-integrity@firewall  # -> INTEGRITY FAIL /etc/nftables.conf
# Logs and Fail2ban (after test-logs.sh on the DMZ, Internal and CA VMs):
sudo ../common/logging/test-logs.sh
# From the Internet side: 3 failed SSH logins (INSTALL.md, step 9), then
sudo fail2ban-client status cc-sshd
sudo nft list table inet f2b-table
```
