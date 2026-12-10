# DMZ VM (DMZ, 10.20.0.10)

Debian trixie VM with the public services, as containers that use the VM's
network (`network_mode: host`), like EJBCA on the CA VM:

| Service | Listens on | Reached by |
|---|---|---|
| nginx + ModSecurity/CRS | 10.20.0.10:8080 (8443 in step 3) | Internet, through the Firewall VM (DNAT TCP/443) |
| Node.js app | **127.0.0.1:3000** | only nginx, on the same VM |

Network: static `10.20.0.10/24`, gateway `10.20.0.1` (Firewall VM). See
[`../README.md`](../README.md) for the whole architecture and the data flows.

## Usage (on the VM)

```bash
sudo ./provision.sh            # packages, host firewall, /etc/hosts, secrets, manifests, up
# copy the ORG-DB passwords of the Internal VM (/etc/cc/secrets/db_app_*_password)
# to secrets/db_app_rw_password and secrets/db_app_ro_password, then:
sudo make restart SVC=app
sudo make test                 # tests (evidence for the report)
sudo make help                 # all targets
```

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
- The app listens only on 127.0.0.1, so from the network only nginx's port is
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
