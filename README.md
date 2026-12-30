# wander

Modular, decentralized VPS infrastructure & monitoring CLI from WANDer — compose independent node modules (`base`, `monitor`, with `ingress`/`proxy`/`security` planned next), deploy safely over SSH via detached `systemd-run` (`system.slice`), audit live drift read-only, and automate Cloudflare DNS, per-node `0600` Basic Auth secrets, and symmetric multi-node peer federation.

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

# 5. Render or deploy independent modules (solo base, solo monitor, or combined base+monitor)
wander vps render all --modules base,monitor --out ./rendered
wander vps up us1 --modules base                # first firewall apply arms 180s auto-rollback watchdog
wander vps up us1 --modules base --confirm-fw   # verify SSH, then persist /etc/wander-fw + wander-fw.service
wander vps up all --modules base,monitor --confirm-fw

# Standalone v0.1.0-compatible monitor shortcuts remain 100% supported:
wander vps mon render all --out ./rendered
wander vps mon up all

# 6. Verify host baseline & monitoring stack, and audit read-only drift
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
```

Modules are **independent and freely composable** (no forced linear dependency chain):
- `modules = ["monitor"]` runs standalone without touching host firewall rules.
- `modules = ["base"]` runs standalone, opening only `sshd_port` (plus any explicit `allowed_tcp_ports`/`allowed_udp_ports`).
- Combining `modules = ["base", "monitor"]` enables optional synergy: `base` automatically aggregates public ports declared by other enabled modules (e.g., `80, 443` when `reverse_proxy = "caddy"`, or none when `reverse_proxy = "none"`).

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
