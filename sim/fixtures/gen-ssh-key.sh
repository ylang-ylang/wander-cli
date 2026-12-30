#!/usr/bin/env bash
# Generate an ephemeral Ed25519 SSH keypair for sim-vps tests and install
# the public key into the target container(s) as root:root 0600 authorized_keys.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SIM_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
STATE_DIR="${SIM_DIR}/.state"
KEY_PATH="${STATE_DIR}/id_ed25519"

mkdir -p "${STATE_DIR}"
chmod 0700 "${STATE_DIR}"

if [ ! -f "${KEY_PATH}" ]; then
  ssh-keygen -t ed25519 -N "" -C "wander-sim-e2e" -f "${KEY_PATH}" >/dev/null
  chmod 0600 "${KEY_PATH}"
fi

PUB_KEY="$(cat "${KEY_PATH}.pub")"

for container in "$@"; do
  docker exec -i "${container}" bash -euo pipefail -c '
    mkdir -p /root/.ssh
    chmod 0700 /root/.ssh
    cat > /root/.ssh/authorized_keys
    chown root:root /root/.ssh/authorized_keys
    chmod 0600 /root/.ssh/authorized_keys
  ' <<< "${PUB_KEY}"
  echo "[fixture] installed ephemeral SSH key into ${container}"
done
