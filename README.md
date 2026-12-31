# wander

Modular, decentralized VPS infrastructure & monitoring CLI from WANDer — freely compose 5 independent node modules (`base`, `ingress`, `proxy`, `security`, `monitor`), deploy safely over SSH via detached `systemd-run` (`system.slice`), audit live drift read-only, manage autonomous TLS renewals, and automate Cloudflare DNS, per-node `0600` secrets, and symmetric multi-node peer federation.

## Install

```sh
brew install ylang-ylang/tap/wander
```

Or build from source (Go 1.24+, `CGO_ENABLED=0`):

```sh
go install github.com/ylang-ylang/wander-cli/cmd/wander@latest
```

## Quickstart

```sh
# 1. Initialize declarative config (~/.config/wander/wander.toml) + 0700 secrets/
wander init --domain example.com --cf-zone-id <cloudflare-zone-id>

# 2. Save your scoped Cloudflare DNS API token (0600)
install -m 0600 /dev/null ~/.config/wander/secrets/cloudflare.token
printf '%s\n' '<your-cloudflare-token>' > ~/.config/wander/secrets/cloudflare.token

# 3. Register VPS nodes (auto-derives mon.<name>.<base_domain> & mints 0600 Basic Auth secrets)
wander node add \
  --name us1 \
  --type vps \
  --host 203.0.113.10 \
  --provider cloudco \
  --location "Los Angeles" \
  --quota-gib 500 \
  --reset-day 27

wander node add \
  --name eu1 \
  --type vps \
  --host 198.51.100.20 \
  --provider eurocloud \
  --location Frankfurt \
  --quota-gib 1000 \
  --reset-day 1

# 4. Preview & sync Cloudflare A records (proxied=false; unrelated & HTTPS records untouched)
wander dns sync --dry-run
wander dns sync

# 5. Render or deploy any independent module subset (base, ingress, proxy, security, monitor)
wander vps render all --modules base,ingress,proxy,security,monitor --out ./rendered
wander vps up us1 --modules base                              # first firewall apply arms 180s auto-rollback watchdog
wander vps up us1 --modules base --confirm-fw                 # verify SSH, then persist /etc/wander-fw + wander-fw.service
wander vps up all --confirm-fw                                # deploy all modules declared on each node
wander vps tls renew all                                      # trigger in-place TLS renewal + zero-downtime HAProxy USR2 reload

# Standalone v0.1.0-compatible monitor shortcuts remain 100% supported:
wander vps mon render all --out ./rendered
wander vps mon up all

# 6. Verify all enabled modules and audit read-only drift
wander vps verify all
wander vps drift all --json

# 7. Check live fleet status (quota %, reset countdown, CPU, RAM)
wander status

# 8. Read a node's bootstrapped initial admin password over SSH
wander vps creds us1
```

## Configuration Layout

Default directory: `~/.config/wander/` (overridable via `--config <path>` or `WANDER_CONFIG`).

- `wander.toml` — declarative, secret-free fleet inventory (safe to version control).
- `secrets/` (`0700`) — private credentials never stored in `wander.toml`:
  - `cloudflare.token` (`0600`)
  - `<node>.basic.json` (`0600`) — auto-generated `username`, 32-byte random `password`, and `gate_secret`.

### Example `wander.toml`

```toml
base_domain = "example.com"

[dns]
provider = "cloudflare"
zone_id = "0123456789abcdef0123456789abcdef"
token_file = "secrets/cloudflare.token"

[nodes.us1]
type = "vps"
host = "203.0.113.10"
ssh_user = "root"
ssh_port = 22
ssh_key = "~/.ssh/id_ed25519"
public_ip = "203.0.113.10"
domain = "mon.us1.example.com"
provider = "cloudco"
location = "Los Angeles"
quota_gib = 500
reset_day = 27
reverse_proxy = "caddy"
dashboard_image = "ghcr.io/ylang-ylang/wander-dashboard:latest"
peers = "auto"
modules = ["base", "monitor"]

[nodes.us1.base]
firewall_enabled = true
sshd_port = 22
watchdog_seconds = 180
journal_max_use = "100M"

[nodes.us1.base.swap]
enabled = true       # default: true (auto-sizes swapfile to 2x host physical RAM)
multiplier = 2       # default: 2 (set size_mb = 2048 to pin an explicit MiB size)
swappiness = 15      # default: 15 (persisted in /etc/sysctl.d/99-wander-swap.conf)
path = "/swapfile"   # default: "/swapfile"
```

Modules are **independent and freely composable** (zero forced linear dependency chain):
- **`base`**: SSH listen-port preflight fail-fast, independent `table inet wander_fw` (never touches `/etc/nftables.conf`), `DOCKER-USER` DROP catch-all, 180s watchdog + `--confirm-fw` persistence, default **2× physical RAM auto-swap** (`/swapfile`, `vm.swappiness = 15`, `/etc/fstab` + `/etc/sysctl.d/99-wander-swap.conf` with disk headroom protection and container-safe fallback), `journald` 100M cap + `logrotate`, conflict host service & orphan container cleanup. Automatically aggregates public TCP/UDP ports declared by every other enabled module on the node.
- **`ingress`**: Unified `:443` SNI HAProxy router + `:80` 301 redirect + loopback TLS vhosts + optional `bwlim`, `lego` DNS-01 or `selfsigned` TLS with in-place `.pem` inode preservation & zero-downtime `kill -USR2 1` reload (`wander-tls-renew.timer` + `wander vps tls renew`), TLS-enforced `vps-frps` (auto-loopback when `proxy` is enabled for `frp-over-xray`), optional `vps-derper` and static HTML sites. When `monitor` is also enabled, automatically emits `tls_in` SNI syslog lines to loopback `127.0.0.1:8491` and enables `send-proxy-v2` to `xray` for symmetric traffic attribution.
- **`proxy`**: `vps-xray` (VLESS + REALITY with auto-minted `0600` X25519 keys/UUIDs, whole-directory bind mounts with zero anonymous Docker volumes, `xray run -test` preflight; listens directly on `:443` standalone or `127.0.0.1:10443` behind `ingress`; enables `acceptProxyProtocol` automatically when combined with `ingress` + `monitor`) + optional UA-aware `vps-xray-sub` (generic Clash YAML / Base64 VLESS with user-supplied rules).
- **`security`**: Containerized `vps-crowdsec` (`127.0.0.1:8081` LAPI, lightweight 30s `wget` healthcheck, `/var/log:/var/log/host:ro` directory mount preventing logrotate inode drift, default `DISABLE_COLLECTIONS` pruning unused HTTP collections, auto-disables legacy host `crowdsec.service`), optional host `crowdsec-firewall-bouncer`, and optional multi-port `vps-endlessh` honeypot (auto-avoids host `sshd_port` + `logrotate`).
- **`monitor`**: Decentralized `VictoriaMetrics` + `node_exporter` + `traffic-exporter` + symmetric `proxy-traffic` attribution exporter (`wander_proxy_bytes_total` / `wander_proxy_dst_bytes_total` on `127.0.0.1:8492` whenever `proxy` or `ingress` is enabled on the node) + hardened `vm-gate` + federated dashboard. Runs standalone with Caddy (`v0.1.0` compatible) or automatically integrates behind HAProxy (`reverse_proxy = "haproxy"`) when `ingress` is enabled on the same node.

Set `reverse_proxy = "none"` to omit Caddy and integrate loopback `127.0.0.1:8481` behind an existing HAProxy or Nginx reverse proxy.

## Security Design

- **Detached `systemd-run` execution**: `wander vps up` runs remote apply units inside `system.slice` (`systemd-run --unit=wander-deploy-... --collect --property=Slice=system.slice`), writing logs to `/opt/wander/state/logs/` and exit codes to `/opt/wander/state/runs/<id>/exit_code` so mid-deploy SSH disconnects never leave half-applied state. Pass `--foreground` to run directly in the SSH session.
- **Lockout-proof `base` firewall**: Pre-flight checks that `sshd` is actively listening on `sshd_port` before touching `nftables` or `iptables` (fail-fast on mismatch). Uses an independent `table inet wander_fw` (never modifying `/etc/nftables.conf`), adds a `DOCKER-USER` `DROP` catch-all, arms a 180s rollback watchdog on first enable, and persists to `/etc/wander-fw/` + `wander-fw.service` only after `--confirm-fw`.
- **Host hygiene & drift auditing**: Caps `systemd-journald` (`100M`) + `logrotate`, disables conflicting host services (e.g. legacy `crowdsec.service`), removes orphan containers, records `0600` `/opt/wander/state/manifest.json` SHA-256 fingerprints, and supports strictly read-only `wander vps drift`.
- **Loopback-only internals**: VictoriaMetrics (`8428`), `node_exporter` (`9100`), `traffic-exporter` (`8490`), `vm-gate` (`8481`), and `dashboard` (`8400`) bind exclusively to `127.0.0.1`.
- **Hardened `vm-gate`**:
  - `/register` and `/register/*` permanently return `404`.
  - First startup automatically bootstraps a 24-character random admin password to `0600` `/var/lib/vm-gate/initial-admin-password.txt` (PBKDF2-HMAC-SHA256 in `0600` `users.json`), logging zero plaintext secrets.
  - Bitwarden-friendly login form with single-hop `302` redirect to `/dashboard/`.
  - Basic Auth protects `/api/v1/*`, `/metrics`, and `/dashboard/*`.
- **Symmetric peer federation**: Each node queries its own VictoriaMetrics over `http://127.0.0.1:8428` and peers over `https://<peer-domain>` using per-node Basic Auth stored exclusively in `0600` `dashboard.env`.

## Agent Workflow

Every inspection and action command supports `--json` for structured machine consumption:

```sh
wander node list --json
wander dns sync --dry-run --json
wander vps render all --modules base,monitor --out /tmp/wander-bundle --json
wander vps up all --modules base,monitor --dry-run --json
wander vps drift all --json
wander vps verify all --json
wander status --json
```

## Local Simulated VPS E2E Tests

Run the full local `systemd` + `dockerd` + `nftables` E2E acceptance suite (no production servers touched):

```sh
./sim/e2e.sh
```

See [sim/README.md](sim/README.md) for details.

## License

MIT — see [LICENSE](LICENSE).
