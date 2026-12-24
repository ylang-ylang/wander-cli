# wander

Decentralized VPS monitoring CLI from WANDer — bring your own config, deploy hardened monitoring stacks (`VictoriaMetrics` + `node_exporter` + `traffic-exporter` + hardened `vm-gate` + federated dashboard + optional `Caddy`), and let `wander` automate Cloudflare DNS, per-node `0600` Basic Auth secrets, and symmetric multi-node peer federation.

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

# 5. Deploy decentralized monitoring stack over SSH (or render locally first)
wander vps mon render all --out ./rendered
wander vps mon up all

# 6. Verify DNS, /register 404, login gate, VM API, and peer dashboard coverage
wander vps verify all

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
```

Set `reverse_proxy = "none"` to omit Caddy and integrate loopback `127.0.0.1:8481` behind an existing HAProxy or Nginx reverse proxy.

## Security Design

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
wander vps mon render all --out /tmp/mon-bundle --json
wander vps mon up all --dry-run --json
wander vps verify all --json
wander status --json
```

## License

MIT — see [LICENSE](LICENSE).
