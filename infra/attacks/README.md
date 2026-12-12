# Red team: attacks on the deployed services

Scripts for the security evaluation (Assignment #2, section 4). The attacker is
the Mac on the WAN side of the Firewall VM, the same place as any client on the
Internet. Plan, justification, results and mitigations (in Portuguese):
[`../../Docs/ATAQUES.md`](../../Docs/ATAQUES.md).

| Script | Service | Attack | Tools |
|---|---|---|---|
| `00-recon.sh` | Firewall (all) | Port scan TCP/UDP, versions, TLS/SSH algorithms, auth methods, routing to the internal networks | nmap (+ NSE) |
| `10-mitm.sh` | Web, SSH | Rogue HTTPS server (self-signed and look-alike CA), SSL stripping checks, rogue sshd (plain key and fake host CA), TOFU contrast | openssl s_server, sshd, curl, ssh |
| `20-web-bruteforce.sh` | Web | Dictionary attack on the 2FA login, CSRF-aware and with hydra; right password without TOTP | curl, hydra |
| `30-web-scan.sh` | Web (+ DB behind it) | Content discovery, SQLi/XSS/traversal/command injection/Log4Shell/Shellshock payloads, sqlmap | gobuster, curl, sqlmap (optional) |
| `40-ssh-bruteforce.sh` | SSH | Unauthenticated connection flood, password brute force, key spraying and forged user certificate | bash /dev/tcp, hydra, ssh |
| `fw-evidence.sh` | (blue team) | Firewall VM console: Fail2ban jails, ban set, logs about the attacker, unban | fail2ban-client, nft |

## Running

```bash
export TARGET=172.16.164.143            # Firewall VM WAN address
export CA=~/cc/cc-root-ca.pem            # real CC Root CA (victim trust)
export HOST_CA=~/cc/ssh_host_ca.pub      # real SSH host CA (victim known_hosts)
export KNOWN='alice:<password>'          # optional: right password of a test account
infra/attacks/run-all.sh                 # or one: infra/attacks/run-all.sh 2
```

Output: `Docs/evidence/<date>/attack-*.txt`. Each attack step ends in a line
`RESULT BLOCKED|SUCCEEDED ...` (from the attacker's point of view) or `NOTE`.

**Fail2ban bans the attacker (every port, 30 min, doubling on each repeat).**
After a ban the Mac cannot reach the lab at all, not even the bastion, so after
each attack run on the **Firewall VM console**:

```bash
sudo infra/attacks/fw-evidence.sh <Mac address seen by the firewall> --unban | tee fw-attack-N.txt
```

and copy that file into the same evidence folder. The scripts wait (polling) for
the unban before going on. Needs: nmap, hydra, gobuster (Homebrew), OpenSSL 3.5+,
OpenSSH 9.9+; sqlmap is optional.
