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
| – | DMZ VM, CA VM, Internal VM | Firewall VM | TCP/6514 | input (rsyslog TLS → Fail2ban) |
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
| `fail2ban` | `jail.d/00-cc-nftables.local` | `ExecStartPre` drop-in |

The firewall **fails closed**, unlike the services of the other VMs (where a
unit that refuses to start is enough): `ip_forward` is 0 at boot
(`99-cc-firewall.conf`) and `cc-firewall-load` enables it only after the check,
`nft -c` and the load succeed. On any failure it loads a lockdown ruleset
(loopback and replies only, no forwarding) and logs `LOCKDOWN` with priority
`auth.crit`. Debian's `nftables.service` is masked, since it would load
`/etc/nftables.conf` without the check.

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
# Fail2ban: 3 failed SSH logins, then
sudo nft list table inet f2b-table
```
