# WANDer Simulated VPS Environment (`sim/`)

Local, reproducible Ubuntu 24.04 VPS simulation environment with real `systemd` (PID 1), `openssh-server`, `nftables`, `iptables`, `dockerd` (Docker-in-Docker backed by a named volume on `/var/lib/docker`), and `logrotate`.

No production servers, personal domains, or real credentials are ever used.

## Architecture

- **`Dockerfile`**: Ubuntu 24.04 running `/sbin/init` (`systemd` PID 1) with `ssh.service`, `docker.service`, `nftables`, `iptables`, `iproute2`, `docker-compose-v2`, `openssl`, `logrotate`, and `python3`.
- **`docker-compose.yml`**:
  - `sim-vps-1`: privileged, `cgroup: private`, `stop_signal: SIGRTMIN+3`, `tmpfs` for `/run`, `/run/lock`, `/tmp`, named volume `sim-vps-1-docker:/var/lib/docker` (avoids overlay-on-overlay failures), SSH bound strictly to `127.0.0.1:2221->22`.
  - `sim-vps-2` (optional `federation` profile): identical second simulated VPS bound to `127.0.0.1:2222->22`.
- **`fixtures/`**:
  - `gen-ssh-key.sh`: creates an ephemeral Ed25519 keypair under `sim/.state/` and installs it into `/root/.ssh/authorized_keys` (`0600`, `root:root`).
  - `inject-dirty-state.sh`: plants an active+enabled fake host `crowdsec.service` and orphan Docker containers (`wander-legacy-bouncer`, `wander-orphan-exited`).
  - `make-config.sh`: renders secret-free `.test` configs for `wrong-ssh-port`, `solo-base`, `solo-monitor`, and `combo-base-monitor`.
- **`e2e.sh`**: one-command full lifecycle acceptance script (build -> boot -> 6 end-to-end assertions -> `docker compose down -v` zero-residue teardown).

## Run Full E2E Suite

```sh
./sim/e2e.sh
```

What `sim/e2e.sh` proves end-to-end across all 5 independent modules:
1. **Solo `monitor` independence**: deploys `modules = ["monitor"]` with zero `base` dependency (no `table inet wander_fw` created), passes `wander vps verify` and zero `drift`.
2. **Wrong `ssh_port` / `sshd_port` fail-fast**: `base` preflight refuses to modify `nftables` or `iptables` when the configured SSH port does not match an active `sshd` listener.
3. **Solo `base` independence + 180s Watchdog + `--confirm-fw` persistence**: opens only `sshd_port`, arms `wander-fw-watchdog.timer`, cancels watchdog and enables `wander-fw.service` upon `--confirm-fw`, passes `verify` and zero `drift`.
4. **Dirty state auto-cleanup**: disables/stops planted active `crowdsec.service` and removes planted orphan containers cleanly.
5. **Solo `proxy` independence**: deploys `vps-xray` directly on `:443` without `ingress`, auto-mints `0600` X25519 keys, enforces zero anonymous Docker volumes, passes `verify` and zero `drift`.
6. **Solo `security` independence**: disables re-planted host `crowdsec.service`, brings up `vps-crowdsec` (`127.0.0.1:8081` LAPI, `/var/log:/var/log/host:ro` dir bind, 30s `wget` healthcheck) and `vps-endlessh` (auto-avoiding host `sshd_port=22` + `logrotate`), passes `verify` and zero `drift`.
7. **Mid-deploy SSH SIGKILL disconnect drill**: kills the local `ssh` process mid-deploy of the full 5-module stack and proves the remote `systemd-run` unit in `system.slice` finishes undisturbed with `exit_code = 0`.
8. **Full 5-module (`base + ingress + proxy + security + monitor`) convergence + in-place TLS renewal**: verifies auto-aggregated firewall ports (TCP `80, 443, 2222` + SSH `22`; FRPS `7000` kept loopback with `proxy`), live HAProxy `:443` SNI routing (monitor `/register=404`, static HTML site, UA-aware Clash/VLESS subscription), `wander vps tls renew --force` preserving `.pem` inode and reloading HAProxy zero-downtime via `USR2`, full `wander vps verify` all-green, zero `drift`, `/etc/nftables.conf` untouched, and `docker compose down -v` zero residue.

## Optional Multi-Node Federation Profile

```sh
cd sim
docker compose --profile federation up -d --build
# sim-vps-1 -> 127.0.0.1:2221
# sim-vps-2 -> 127.0.0.1:2222
docker compose --profile federation down -v
```
