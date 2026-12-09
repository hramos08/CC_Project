# Docker host

Containers of the scenario (Assignment #1, Figure 1). The Firewall VM is in `../firewall-vm`.

## Usage

With the Makefile (`make help` lists every target):

```bash
make setup        # .env + secrets + integrity manifests (first run)
make up           # build and start          make down     # stop (keeps data)
make ps           # status and health        make logs SVC=nginx
make verify       # integrity check now      make test     # test suite
make manifests SVC=nginx && make restart SVC=nginx   # after editing a config
make clean        # stop and DELETE volumes (asks first)
```

The same steps without make:

```bash
cp .env.example .env            # adjust ports / publish address
scripts/gen-secrets.sh          # Docker secrets -> secrets/ (never committed)
scripts/gen-manifests.sh        # integrity manifests (HMAC-SHA3-256)
docker compose up -d --build
scripts/test-base.sh            # tests of the base infrastructure
```

After any intended configuration change: `scripts/gen-manifests.sh <service>` and
`docker compose restart <service>`. Without that, the container refuses to start
and the healthcheck reports it as `unhealthy`.

PKI (CC Root CA offline in SoftHSM2, CC Issuing CA in EJBCA): see
[pki/README.md](pki/README.md). First time: `make pki-setup`.

## Layout

| Path | Content |
|---|---|
| `docker-compose.yml` | networks, services, secrets, hardening |
| `images/<image>/` | Dockerfiles (postgres is shared by `db` and `ejbca-db`) |
| `services/<service>/config/` | configuration, mounted read-only |
| `services/<service>/integrity.list` | files covered by the integrity check |
| `services/<service>/integrity/MANIFEST` | generated, not committed |
| `../common/integrity/` | HMAC-SHA3-256 + verify/generate + entrypoint wrapper |

## Zones and addresses

| Container | ca_zone 10.10.0.0/24 | dmz 10.20.0.0/24 | internal_zone 10.30.0.0/24 | Published |
|---|---|---|---|---|
| ejbca (alias `pki.cc.local`) | 10.10.0.10 | | | none |
| root-ca | no network (offline, run only for ceremonies) | | | none |
| ejbca-db | 10.10.0.20 | | | none |
| nginx | 10.10.0.30 (OCSP) | 10.20.0.10 | | 8080 (443 in step 3) |
| app | | 10.20.0.20 | 10.30.0.30 (PostgreSQL) | none |
| db | | | 10.30.0.10 | none |
| ssh | 10.10.0.40 (admin tunnel) | | 10.30.0.20 | 2222 -> 22 |

`ca_zone` is a Docker `internal` network (no route out of the host). `dmz` and
`internal_zone` have outbound NAT disabled (`enable_ip_masquerade=false`), so on
the Linux Docker host, with the Firewall VM as default gateway, connections opened
by the containers to the Internet are dropped by the VM. Docker Desktop
(macOS) does not honour this option, so `test-base.sh` reports these checks as
warnings there.

## Hardening applied to every container

`read_only` root filesystem (tmpfs only where needed), `cap_drop: ALL`,
`no-new-privileges`, `pids_limit`, log rotation, non-root users (`postgres`,
`node`, `nginx`; sshd keeps root for privilege separation with only the
capabilities it uses), secrets as files under `/run/secrets`, configuration and
manifests mounted read-only.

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

## Recommended settings on the Linux Docker host

`/etc/docker/daemon.json`:

```json
{ "userland-proxy": false, "no-new-privileges": true, "icc": true, "log-driver": "json-file" }
```

`userland-proxy: false` makes published ports use iptables DNAT, so the services
(and Fail2ban) see the real client IP instead of the Docker proxy address.
