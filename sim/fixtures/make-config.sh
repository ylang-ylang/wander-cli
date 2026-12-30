#!/usr/bin/env bash
# Generate scenario-specific wander.toml + 0600 secrets for sim-vps E2E tests.
# Uses strictly RFC 2606 .test domains and 127.0.0.1 loopback (zero personal data).
set -euo pipefail

SCENARIO="${1:?usage: make-config.sh <wrong-ssh-port|solo-base|solo-monitor|combo-base-monitor> <out-dir> <ssh-key> [dashboard-image] [endpoint-url]}"
OUT_DIR="${2:?missing out-dir}"
SSH_KEY="${3:?missing ssh-key}"
DASHBOARD_IMAGE="${4:-ghcr.io/ylang-ylang/wander-dashboard:latest}"
ENDPOINT_URL="${5:-http://127.0.0.1:18481}"

mkdir -p "${OUT_DIR}/secrets"
chmod 0700 "${OUT_DIR}/secrets"

# Create deterministic-per-run 0600 secrets if not already present (shared across scenarios when desired)
if [ ! -f "${OUT_DIR}/secrets/sim1.basic.json" ]; then
  PASS="$(openssl rand -hex 24)"
  GATE_SEC="$(openssl rand -hex 32)"
  cat > "${OUT_DIR}/secrets/sim1.basic.json" <<EOF
{
  "username": "wander",
  "password": "${PASS}",
  "gate_secret": "${GATE_SEC}"
}
EOF
  chmod 0600 "${OUT_DIR}/secrets/sim1.basic.json"
fi

case "${SCENARIO}" in
  wrong-ssh-port)
    # Intentionally omits sshd_port (so base checks ssh_port=2221 inside container,
    # whereas container sshd listens on 22) -> triggers L0 fail-fast!
    cat > "${OUT_DIR}/wander.toml" <<EOF
base_domain = "wander.test"

[dns]
provider = "cloudflare"
zone_id = ""
token_file = "secrets/cloudflare.token"

[nodes.sim1]
type = "vps"
host = "127.0.0.1"
ssh_user = "root"
ssh_port = 2221
ssh_key = "${SSH_KEY}"
public_ip = "127.0.0.1"
modules = ["base"]
EOF
    ;;

  solo-base)
    cat > "${OUT_DIR}/wander.toml" <<EOF
base_domain = "wander.test"

[dns]
provider = "cloudflare"
zone_id = ""
token_file = "secrets/cloudflare.token"

[nodes.sim1]
type = "vps"
host = "127.0.0.1"
ssh_user = "root"
ssh_port = 2221
ssh_key = "${SSH_KEY}"
public_ip = "127.0.0.1"
modules = ["base"]

[nodes.sim1.base]
firewall_enabled = true
sshd_port = 22
watchdog_seconds = 180
journal_max_use = "100M"
EOF
    ;;

  solo-monitor)
    cat > "${OUT_DIR}/wander.toml" <<EOF
base_domain = "wander.test"

[dns]
provider = "cloudflare"
zone_id = ""
token_file = "secrets/cloudflare.token"

[nodes.sim1]
type = "vps"
host = "127.0.0.1"
ssh_user = "root"
ssh_port = 2221
ssh_key = "${SSH_KEY}"
public_ip = "127.0.0.1"
domain = "mon.sim1.wander.test"
provider = "sim"
location = "Local"
quota_gib = 500
reset_day = 1
reverse_proxy = "none"
dashboard_image = "${DASHBOARD_IMAGE}"
peers = []
endpoint_url = "${ENDPOINT_URL}"
modules = ["monitor"]
EOF
    ;;

  combo-base-monitor)
    cat > "${OUT_DIR}/wander.toml" <<EOF
base_domain = "wander.test"

[dns]
provider = "cloudflare"
zone_id = ""
token_file = "secrets/cloudflare.token"

[nodes.sim1]
type = "vps"
host = "127.0.0.1"
ssh_user = "root"
ssh_port = 2221
ssh_key = "${SSH_KEY}"
public_ip = "127.0.0.1"
domain = "mon.sim1.wander.test"
provider = "sim"
location = "Local"
quota_gib = 500
reset_day = 1
reverse_proxy = "none"
dashboard_image = "${DASHBOARD_IMAGE}"
peers = []
endpoint_url = "${ENDPOINT_URL}"
modules = ["base", "monitor"]

[nodes.sim1.base]
firewall_enabled = true
sshd_port = 22
watchdog_seconds = 180
journal_max_use = "100M"
EOF
    ;;

  *)
    echo "unknown scenario: ${SCENARIO}" >&2
    exit 2
    ;;
esac
