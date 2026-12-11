# DMZ VM (DMZ, 10.20.0.10)

Debian trixie VM with the public services, as containers that use the VM's
network (`network_mode: host`), like EJBCA on the CA VM:

| Service | Listens on | Reached by |
|---|---|---|
| nginx + ModSecurity/CRS | 10.20.0.10:**8443** (HTTPS), :8080 (301 → https) | Internet, through the Firewall VM (DNAT TCP/443 and TCP/80) |
| Node.js app | **127.0.0.1:3000** | only nginx, on the same VM |

Network: static `10.20.0.10/24`, gateway `10.20.0.1` (Firewall VM). See
[`../README.md`](../README.md) for the whole architecture and the data flows.

## Usage (on the VM)

```bash
sudo ./provision.sh            # packages, host firewall, /etc/hosts, secrets, manifests, app, CRL timer
# copy the ORG-DB passwords of the Internal VM (/etc/cc/secrets/db_app_*_password)
# to secrets/db_app_rw_password and secrets/db_app_ro_password, then:
sudo make restart SVC=app
# certificate of www.cc.local (section "Certificates"), then the users:
sudo docker compose exec app node cli.js add-user alice editor
sudo make test                 # tests on the VM (evidence for the report)
sudo make perf LOGIN_USER=alice  # performance and cost of the security measures (section "Performance")
sudo make help                 # all targets
```

From a client on the "Internet" (the Mac): `scripts/test-web.sh` (TLS, OCSP,
headers, 2FA login, roles, CSRF, WAF, rate limit; usage in its header).

## Web service

- **TLS (nginx)**: TLS 1.3 only, `TLS_AES_256_GCM_SHA384` and
  `TLS_CHACHA20_POLY1305_SHA256`, key exchange `X25519MLKEM768` (hybrid
  post-quantum) then `X25519`, `secp384r1`; no session tickets, no 0-RTT.
  Certificate of `www.cc.local` issued by the CC Issuing CA (EJBCA), **OCSP
  stapling** from EJBCA (flow 5); nginx refuses to staple a `revoked` answer.
  HSTS, CSP `default-src 'none'`, `X-Frame-Options DENY`, no version.
- **WAF**: ModSecurity v3 + OWASP CRS 4 (paranoia level 1, anomaly scoring,
  blocking); only GET/HEAD/POST and form bodies. The password field is excluded
  from CRS inspection on `/login` (no false positives, it is never shown or
  stored in clear). Audit log as JSON in `docker compose logs nginx`.
- **Rate limit**: 10 login attempts/min per address (burst 10) and 20 req/s for
  the site; over it, 429. nginx and the app log to journald (Docker log driver),
  and rsyslog of the VM forwards them to the Firewall VM (RELP over TLS 1.3),
  where Fail2ban bans after 3 `LOGIN FAIL` lines of the app, 3 refusals of the
  login rate limit or 5 ModSecurity denials (`../firewall-vm/README.md`).
- **App (Node.js/Express)**: login with password (**Argon2id**, 64 MiB, t=3, p=4)
  **and TOTP** (RFC 6238, 6 digits, 30 s, ±1 step). One error message for every
  failure; the same work is done for unknown users (no timing oracle); each
  TOTP step is accepted once per user (`totp_last_step`, atomic `UPDATE`).
  TOTP secrets are stored with AES-256-GCM (key = Docker secret `app_totp_enc_key`,
  AAD = username). Sessions: random 256-bit id in a `__Host-` cookie
  (`Secure; HttpOnly; SameSite=Strict`), rotated at login, 15 min idle / 8 h max;
  CSRF token on every form. Roles `editor` (writes news, ORG-DB role `app_rw`)
  and `reader` (reads, `app_ro`). All SQL is parameterised.
- **App → ORG-DB**: TLS 1.3, `verify-full` against the CC chain
  (`db.cc.local`) and the **CRLs** of both CAs; a revoked ORG-DB certificate
  makes the app refuse the connection (503).

## Performance

`scripts/perf-web.sh` (`sudo make perf`) measures the web service with and
without its security layers, on the VM (loopback: only the server's cost, no
network) or from a client (`WEB=... CA=...`, the end-to-end path). Requests are
paced under the nginx rate limits (they are a security measure, tested by the
attacks); every sample goes to a CSV in `/tmp/cc-perf-*`.

| Scenario | What changes |
|---|---|
| A | app alone, HTTP on 127.0.0.1:3000: no TLS, nginx or WAF (baseline) |
| B / C / D | nginx, new TLS 1.3 connection per request, key exchange X25519MLKEM768 / X25519 / secp384r1 |
| E | nginx, one keep-alive TLS connection for every request (what a browser does) |
| F | login POST with a wrong password: Argon2id (64 MiB, t=3, p=4), unknown user vs existing user |
| G | CPU and memory of nginx and the app: idle, 4 clients making TLS handshakes, after logins |

Results in the lab (containers on an Apple M-series Mac, N=30, loopback; run
it again on the VMs for the report, the absolute values depend on the CPU):

| Measure | Result |
|---|---|
| A: app alone (HTTP) | 0.2 ms per request |
| B: TLS 1.3 + X25519MLKEM768 + nginx + ModSecurity, new connection | 7.3 ms total, of which 5.3 ms TCP + TLS handshake |
| C: the same with X25519 | 7.2 ms (handshake 5.0 ms) |
| D: the same with secp384r1 | 8.9 ms (handshake 6.7 ms) |
| E: keep-alive, after the first request | 0.9 ms per request |
| F: login (Argon2id) | 32 ms vs 7-9 ms for the GET of the form; existing and unknown user 0.7 ms apart |
| G: CPU | idle ~0%; ~3850 full TLS 1.3 handshakes/s used 1.15 cores of nginx |
| G: memory | nginx 98 MiB (ModSecurity + OWASP CRS loaded), app 24 MiB idle, **218 MiB peak** after parallel logins |

Conclusions on the impact of the security measures:

- **TLS** is the largest cost, and it is paid **per connection**: the handshake
  (ECDSA P-384 certificate signature + key exchange) is ~5 ms of the ~7 ms of a
  new connection. With keep-alive and HTTP/2, which browsers use, a request costs
  0.9 ms instead of 0.2 ms without TLS/nginx/WAF: ~0.7 ms for TLS records, the
  proxy and ModSecurity (OWASP CRS) together.
- **Post-quantum key exchange costs nothing measurable**: X25519MLKEM768 and
  X25519 are within the noise of each other (5.3 vs 5.0 ms here; 4.2 vs 4.6 ms
  from a client), and both are faster than secp384r1. The price is a larger
  ClientHello/ServerHello (~2.3 KB more), not latency.
- **Argon2id** adds ~25 ms of CPU and **64 MiB of memory per password being
  checked**: that is the point (it makes offline guessing expensive), but it also
  makes the login an easy target for a resource-exhaustion DoS. This is why the
  login has its own rate limit (10/min per client and user) and why Fail2ban
  bans after 3 failures: they bound the number of hashes an attacker can force.
- The same work is done for unknown users (0.7 ms apart), so the login time does
  not reveal which user names exist.
- Capacity is far above what the scenario needs (thousands of handshakes per
  second per core), so the security measures do not limit the service; their
  cost shows only as a few milliseconds per new connection.

## Certificates

`scripts/tls.sh` (the same idea as `tls.sh` on the Internal VM):

| Command | Does |
|---|---|
| `pin 'AA:BB:...'` | stores the SHA-256 fingerprint of the CC Root CA (read on the CA VM console): every chain is checked against it |
| `csr` | new P-384 key for nginx (never leaves the VM) + `requests/nginx.csr` |
| `install cert.pem ca.pem` | checks key match, chain to the pinned root, `serverAuth`, `www.cc.local`; installs, fetches the CRLs, reseals the manifests, (re)starts nginx and the app |
| `crl` | downloads the CRLs from EJBCA, checks their signature and `nextUpdate`, installs them and reloads the app (SIGHUP, no downtime) |
| `status` | certificate, chain, CRLs |

The CSR is signed on the CA VM with
`make pki-issue NAME=nginx TYPE=server CSR=... CN=www.cc.local SAN="dns:www.cc.local"`,
moving the files through the Internal VM (`../INSTALL.md`, step 7).
`cc-crl.timer` runs `tls.sh crl` every hour. Renewal or a revoked key:
`csr` → sign → `install` again.

After any intended configuration change: `sudo make manifests SVC=<service>` and
`sudo make restart SVC=<service>`. Without that, the container refuses to start
and the healthcheck reports it as `unhealthy`. For the host firewall:
`sudo ./provision.sh config`.

## Layout

| Path | Content |
|---|---|
| `docker-compose.yml` | services, secrets, hardening (host network) |
| `images/<image>/` | Dockerfiles (nginx, app) |
| `services/<service>/config/` | configuration, mounted read-only |
| `services/<service>/integrity.list` | files covered by the integrity check |
| `services/<service>/integrity/MANIFEST` | generated, not committed |
| `services/host/` | `nftables.conf` of the VM (native, `vm-install.sh`) |
| `../common/integrity/` | HMAC-SHA3-256 + verify/generate + entrypoint wrapper |

## Host network and segmentation

- Single address per zone: the Firewall VM, `pg_hba.conf` of ORG-DB and the
  host firewall of the CA VM all filter on 10.20.0.10.
- The app listens only on 127.0.0.1, so from the network only nginx's ports are
  reachable; the host firewall (default drop) accepts only 8080/8443 and SSH
  from the Internal VM.
- Trade-off: nginx and the app share the VM's address, so the Firewall VM cannot
  tell them apart (both could open 5432 to ORG-DB and 8080 to EJBCA). ORG-DB
  still needs the app's role password (a Docker secret mounted only in `app`),
  and EJBCA's 8080 serves only public data.

## Hardening applied to every container

`read_only` root filesystem (tmpfs only where needed), `cap_drop: ALL`,
`no-new-privileges`, `pids_limit`, log rotation, non-root users (`node`,
`nginx`), secrets as files under `/run/secrets`, configuration and manifests
mounted read-only.

## Configuration integrity

- One HMAC-SHA3-256 key (256 bits) per service, as a Docker secret mounted at
  `/run/secrets/integrity_key`. A compromised container can only forge the manifest
  of its own configuration.
- The manifest has one HMAC per file plus an `#END` trailer, an HMAC over the
  whole manifest, so removing or editing lines of the manifest is also detected.
- `hmac-sha3-256.sh` implements HMAC (RFC 2104, block of 136 bytes) over
  `openssl dgst -sha3-256`, so the key is never passed on a command line
  (`openssl dgst -hmac KEY` would expose it in `/proc/<pid>/cmdline`). The result
  matches `openssl dgst -sha3-256 -mac HMAC`.
- Verified in the entrypoint, before the service starts (exit 78 on failure),
  and every 60 s by the Docker `HEALTHCHECK`. Failures are logged as
  `INTEGRITY FAIL <file>` in `docker logs`.
- Configuration is mounted as directories, not single files: editors and
  `sed -i` replace files with a new inode, which a single-file bind mount does not follow.
- The host firewall (`nftables.conf`) uses the native mechanism of the VMs
  (`vm-install.sh`, `cc-integrity@host.timer`).
