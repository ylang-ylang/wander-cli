#!/usr/bin/env bash
# Inject realistic dirty host state into a simulated VPS container:
#   1. An active AND enabled fake host crowdsec.service
#   2. Orphan Docker containers (both running labeled legacy container and exited container)
set -euo pipefail

CONTAINER="${1:-wander-sim-vps-1}"
ORPHAN_IMAGE="${2:-python:3.12-alpine}"

echo "[fixture] injecting dirty state into ${CONTAINER}..."

# 1. Fake active+enabled host crowdsec.service
docker exec "${CONTAINER}" bash -euo pipefail -c '
  cat > /etc/systemd/system/crowdsec.service <<EOF
[Unit]
Description=Fake legacy host CrowdSec service (wander sim fixture)
After=network.target

[Service]
Type=simple
ExecStart=/bin/sleep infinity

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now crowdsec.service
  systemctl is-active --quiet crowdsec.service
  systemctl is-enabled --quiet crowdsec.service
'
echo "[fixture] planted active+enabled crowdsec.service"

# 2. Fake orphan containers (1 running labeled legacy container + 1 exited container)
docker exec "${CONTAINER}" bash -euo pipefail -c "
  docker rm -f wander-legacy-bouncer wander-orphan-exited >/dev/null 2>&1 || true
  docker run -d --name wander-legacy-bouncer --label wander.orphan=true '${ORPHAN_IMAGE}' sleep 3600 >/dev/null
  docker run --name wander-orphan-exited '${ORPHAN_IMAGE}' /bin/sh -c 'exit 0' >/dev/null
"
echo "[fixture] planted orphan containers: wander-legacy-bouncer (running, labeled) + wander-orphan-exited (exited)"
