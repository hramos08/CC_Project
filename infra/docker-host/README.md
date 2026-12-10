# Docker host (DMZ)

Public services of the scenario: `nginx` (10.20.0.10) and `app` (10.20.0.20).
The CA zone and the Internal zone are VMs ([`../ca-vm`](../ca-vm),
[`../internal-vm`](../internal-vm)); see [`../README.md`](../README.md) for the
whole architecture and the data flows.

## Usage

With the Makefile (`make help` lists every target):

```bash
make setup        # .env + secrets + integrity manifests (first run)
make up           # build and start          make down     # stop
make ps           # status and health        make logs SVC=nginx
make verify       # integrity check now      make test     # test suite
make manifests SVC=nginx && make restart SVC=nginx   # after editing a config
make clean        # stop and delete containers + network (asks first)
```

Before `make up` in the lab, copy the ORG-DB passwords created by the Internal VM
(`/etc/cc/secrets/db_app_rw_password`, `db_app_ro_password`) to `secrets/`
(`make setup` writes placeholders until then).

After any intended configuration change: `scripts/gen-manifests.sh <service>` and
`docker compose restart <service>`. Without that, the container refuses to start
and the healthcheck reports it as `unhealthy`.

## Network

`dmz` is an **ipvlan (L2)** network on the Docker host's DMZ interface
(`DMZ_PARENT_IF` in `.env`). The containers are real hosts of the DMZ segment:

| Container | Address | Gateway | Reaches |
|---|---|---|---|
| nginx | 10.20.0.10 | 10.20.0.1 (Firewall VM) | app:3000; EJBCA 10.10.0.10:8080 (OCSP) |
| app | 10.20.0.20 | 10.20.0.1 (Firewall VM) | ORG-DB 10.30.0.10:5432 |

No ports are published and there is no NAT: the Firewall VM DNATs TCP/443 to
nginx and routes the inter-zone flows, so the VMs see the real address of the
app (`pg_hba.conf`) and of nginx (host firewall of the CA VM).

Local development on Docker Desktop (no ipvlan): set
`COMPOSE_FILE=docker-compose.yml:docker-compose.dev.yml` in `.env`. The dmz
becomes a bridge and nginx is published on `127.0.0.1:${HTTP_PORT}`; the flows
to the VMs are reported as warnings by `make test`.

## Layout

| Path | Content |
|---|---|
| `docker-compose.yml` | dmz network, services, secrets, hardening |
| `docker-compose.dev.yml` | override for Docker Desktop |
| `images/<image>/` | Dockerfiles |
| `services/<service>/config/` | configuration, mounted read-only |
| `services/<service>/integrity.list` | files covered by the integrity check |
| `services/<service>/integrity/MANIFEST` | generated, not committed |
| `../common/integrity/` | HMAC-SHA3-256 + verify/generate + entrypoint wrapper |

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
- The VMs use the same scripts natively (`vm-install.sh`, systemd timer).

## Recommended settings on the Linux Docker host

`/etc/docker/daemon.json`:

```json
{ "no-new-privileges": true, "log-driver": "json-file" }
```
