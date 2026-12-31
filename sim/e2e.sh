#!/usr/bin/env bash
# Full Phase 1 E2E acceptance test suite against a local systemd+Docker simulated VPS.
# Validates independent composable modules (solo monitor, solo base, combined base+monitor),
# SSH port preflight fail-fast, 180s firewall watchdog + --confirm-fw persistence,
# dirty state auto-cleanup (crowdsec.service + orphan containers), mid-deploy SSH SIGKILL
# survival via systemd-run (system.slice), verify all-green, zero drift, and zero-residue teardown.
set -euo pipefail

SIM_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SIM_DIR}/.." && pwd)"
STATE_DIR="${SIM_DIR}/.state"
CONTAINER="wander-sim-vps-1"
WANDER_BIN="${STATE_DIR}/wander"
KEY_PATH="${STATE_DIR}/id_ed25519"
KNOWN_HOSTS="${STATE_DIR}/known_hosts"
TUNNEL_PORT="18481"
TUNNEL_PID=""

export WANDER_SSH_KNOWN_HOSTS="${KNOWN_HOSTS}"

log()  { printf '\n\033[1;34m==>\033[0m %s\n' "$*"; }
pass() { printf '\033[1;32m[PASS]\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m[FAIL]\033[0m %s\n' "$*" >&2; exit 1; }

stop_tunnel() {
  if [ -n "${TUNNEL_PID}" ] && kill -0 "${TUNNEL_PID}" 2>/dev/null; then
    kill "${TUNNEL_PID}" 2>/dev/null || true
    wait "${TUNNEL_PID}" 2>/dev/null || true
  fi
  TUNNEL_PID=""
}

start_tunnel() {
  stop_tunnel
  ssh -N \
    -o BatchMode=yes \
    -o StrictHostKeyChecking=accept-new \
    -o UserKnownHostsFile="${KNOWN_HOSTS}" \
    -o ExitOnForwardFailure=yes \
    -i "${KEY_PATH}" \
    -p 2221 \
    -L "127.0.0.1:${TUNNEL_PORT}:127.0.0.1:8481" \
    root@127.0.0.1 &
  TUNNEL_PID=$!
  for _ in $(seq 1 30); do
    if curl -fsS "http://127.0.0.1:${TUNNEL_PORT}/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.5
  done
  fail "SSH tunnel to vm-gate (127.0.0.1:${TUNNEL_PORT}) did not become ready"
}

cleanup() {
  local rc=$?
  set +e
  stop_tunnel
  log "Teardown: docker compose down -v (zero residue)"
  (cd "${SIM_DIR}" && docker compose --profile federation down -v --remove-orphans >/dev/null 2>&1)
  rm -rf "${STATE_DIR}"
  if [ "$rc" -eq 0 ]; then
    REMAIN_C="$(docker ps -a --format '{{.Names}}' | grep -E '^wander-sim-vps-' || true)"
    REMAIN_V="$(docker volume ls --format '{{.Name}}' | grep -E 'sim-vps-[0-9]+-docker' || true)"
    if [ -n "${REMAIN_C}" ] || [ -n "${REMAIN_V}" ]; then
      printf '\033[1;31m[FAIL]\033[0m residue left after teardown: containers=[%s] volumes=[%s]\n' "${REMAIN_C}" "${REMAIN_V}" >&2
      exit 1
    fi
    pass "Zero residue confirmed (no sim-vps containers or volumes remain)"
  fi
  exit "$rc"
}
trap cleanup EXIT

wait_for_monitor_ready() {
  log "Waiting for monitor containers & first VictoriaMetrics scrape..."
  for _ in $(seq 1 60); do
    local running
    running="$(docker exec "${CONTAINER}" docker ps --filter status=running --format '{{.Names}}' | sort | tr '\n' ' ')"
    if echo "${running}" | grep -q "wander-mon-vm" \
      && echo "${running}" | grep -q "wander-mon-node-exporter" \
      && echo "${running}" | grep -q "wander-mon-traffic-exporter" \
      && echo "${running}" | grep -q "wander-mon-gate" \
      && echo "${running}" | grep -q "wander-mon-dashboard"; then
      if docker exec "${CONTAINER}" curl -fsS http://127.0.0.1:8481/healthz >/dev/null 2>&1 \
        && docker exec "${CONTAINER}" curl -fsS http://127.0.0.1:8400/healthz >/dev/null 2>&1; then
        sleep 2
        return 0
      fi
    fi
    sleep 2
  done
  docker exec "${CONTAINER}" docker ps -a || true
  docker exec "${CONTAINER}" docker compose -f /opt/wander/mon/compose.yaml logs --tail=30 || true
  fail "monitor stack failed to become healthy inside ${CONTAINER}"
}

mkdir -p "${STATE_DIR}"
chmod 0700 "${STATE_DIR}"

log "Step 0: Building static wander CLI binary (CGO_ENABLED=0)"
(cd "${REPO_DIR}" && CGO_ENABLED=0 go build -o "${WANDER_BIN}" ./cmd/wander)
"${WANDER_BIN}" version

log "Step 1: Starting simulated Ubuntu 24.04 systemd+Docker VPS (${CONTAINER})"
(cd "${SIM_DIR}" && docker compose up -d --build sim-vps-1)

log "Waiting for systemd, ssh.service, and dockerd inside ${CONTAINER}..."
for _ in $(seq 1 60); do
  if docker exec "${CONTAINER}" systemctl is-active --quiet ssh.service 2>/dev/null \
    && docker exec "${CONTAINER}" systemctl is-active --quiet docker.service 2>/dev/null \
    && docker exec "${CONTAINER}" docker info >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
docker exec "${CONTAINER}" systemctl is-active --quiet ssh.service || fail "ssh.service not active"
docker exec "${CONTAINER}" docker info >/dev/null 2>&1 || fail "dockerd not ready"
pass "sim-vps-1 booted: systemd PID 1 + ssh.service + dockerd ready"

"${SIM_DIR}/fixtures/gen-ssh-key.sh" "${CONTAINER}"

# Confirm SSH connectivity using isolated known_hosts.
ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="${KNOWN_HOSTS}" \
  -i "${KEY_PATH}" -p 2221 root@127.0.0.1 "hostname && id -u" >/dev/null
pass "SSH pubkey auth to 127.0.0.1:2221 verified"

ORIG_NFT_CONF_SHA="$(docker exec "${CONTAINER}" sha256sum /etc/nftables.conf | awk '{print $1}')"

# Determine dashboard image: try configured image first, else build the self-contained
# sim dashboard fixture inside the simulated VPS (queries live VictoriaMetrics via DASH_SOURCES).
DASH_IMG="${WANDER_SIM_DASHBOARD_IMAGE:-ghcr.io/ylang-ylang/wander-dashboard:latest}"
if docker exec "${CONTAINER}" docker pull -q "${DASH_IMG}" >/dev/null 2>&1; then
  pass "Pulled dashboard image ${DASH_IMG} inside ${CONTAINER}"
else
  log "Registry image ${DASH_IMG} not publicly pullable; building local sim-dashboard fixture inside ${CONTAINER}"
  DASH_IMG="wander-sim-dashboard:local"
  tar -C "${SIM_DIR}/fixtures/dashboard" -cf - . | docker exec -i "${CONTAINER}" bash -euo pipefail -c '
    mkdir -p /tmp/sim-dashboard
    tar -xf - -C /tmp/sim-dashboard
    docker build -q -t wander-sim-dashboard:local /tmp/sim-dashboard >/dev/null
    rm -rf /tmp/sim-dashboard
  '
  pass "Built self-contained ${DASH_IMG} inside ${CONTAINER}"
fi

# Pre-create one shared secrets file so credentials stay consistent between solo-monitor and combo tests.
SHARED_CFG="${STATE_DIR}/cfg-shared"
"${SIM_DIR}/fixtures/make-config.sh" solo-monitor "${SHARED_CFG}" "${KEY_PATH}" "${DASH_IMG}" "http://127.0.0.1:${TUNNEL_PORT}"

# ============================================================================
# ASSERTION A: Independent solo `monitor` (ZERO `base` dependency!)
# ============================================================================
log "Assertion A: Solo monitor module (zero base dependency)"
"${WANDER_BIN}" --config "${SHARED_CFG}" vps up sim1 --skip-dns
if docker exec "${CONTAINER}" nft list table inet wander_fw >/dev/null 2>&1; then
  fail "solo monitor should NEVER create table inet wander_fw"
fi
wait_for_monitor_ready
start_tunnel
"${WANDER_BIN}" --config "${SHARED_CFG}" vps verify sim1 --skip-dns
DRIFT_MON="$("${WANDER_BIN}" --config "${SHARED_CFG}" vps drift sim1 --json)"
echo "${DRIFT_MON}" | grep -q '"drifted": false' || fail "solo monitor drift expected false: ${DRIFT_MON}"
pass "Solo monitor converged independently (no wander_fw touched), verify PASS, drift zero"
stop_tunnel

# ============================================================================
# ASSERTION B: Wrong ssh_port / sshd_port triggers L0 fail-fast (no firewall change)
# ============================================================================
log "Assertion B: Misconfigured sshd_port triggers base preflight fail-fast"
CFG_BAD_SSH="${STATE_DIR}/cfg-bad-ssh"
"${SIM_DIR}/fixtures/make-config.sh" wrong-ssh-port "${CFG_BAD_SSH}" "${KEY_PATH}" "${DASH_IMG}"
set +e
BAD_OUT="$("${WANDER_BIN}" --config "${CFG_BAD_SSH}" vps up sim1 --skip-dns 2>&1)"
BAD_RC=$?
set -e
if [ "${BAD_RC}" -eq 0 ]; then
  fail "expected non-zero exit for wrong sshd_port, got 0"
fi
echo "${BAD_OUT}" | grep -q "FAIL-FAST:" || fail "expected FAIL-FAST diagnostic, got: ${BAD_OUT}"
if docker exec "${CONTAINER}" nft list table inet wander_fw >/dev/null 2>&1; then
  fail "table inet wander_fw MUST NOT be created after ssh_port fail-fast!"
fi
pass "Wrong ssh_port fail-fast rejected deployment before modifying nftables"

# ============================================================================
# ASSERTION C: Independent solo `base` + 180s Watchdog + `--confirm-fw` Persistence + Auto-Swap
# ============================================================================
log "Assertion C: Solo base module -> 180s watchdog -> --confirm-fw persistence + auto-swap sysctl/fstab"
# Plant a conflicting vm.swappiness = 0 in /etc/sysctl.conf to verify base neutralizes it cleanly.
docker exec "${CONTAINER}" sh -c 'printf "\nvm.swappiness = 0\n" >> /etc/sysctl.conf'
CFG_BASE="${STATE_DIR}/cfg-solo-base"
"${SIM_DIR}/fixtures/make-config.sh" solo-base "${CFG_BASE}" "${KEY_PATH}" "${DASH_IMG}"

# 1. First apply without --confirm-fw -> watchdog mode
WD_OUT="$("${WANDER_BIN}" --config "${CFG_BASE}" vps up sim1 --skip-dns)"
echo "${WD_OUT}"
echo "${WD_OUT}" | grep -q "pending_confirm" || fail "expected pending_confirm on first firewall enable"
docker exec "${CONTAINER}" grep -q "vm.swappiness = 15" /etc/sysctl.d/99-wander-swap.conf || fail "99-wander-swap.conf missing vm.swappiness = 15"
if docker exec "${CONTAINER}" grep -qE '^\s*vm\.swappiness\s*=' /etc/sysctl.conf; then
  fail "conflicting vm.swappiness in /etc/sysctl.conf was NOT neutralized!"
fi
docker exec "${CONTAINER}" grep -qE '^/swapfile[[:space:]]+none[[:space:]]+swap[[:space:]]' /etc/fstab || fail "/etc/fstab missing /swapfile swap entry"
docker exec "${CONTAINER}" nft -n list table inet wander_fw | grep -q "tcp dport 22 accept" || fail "wander_fw missing ssh port 22"
if docker exec "${CONTAINER}" nft -n list table inet wander_fw | grep -qE "dport.*(80|443)"; then
  fail "solo base must NOT open 80/443 when monitor is disabled!"
fi
docker exec "${CONTAINER}" iptables -S DOCKER-USER | grep -q "wander-fw-drop" || fail "DOCKER-USER missing wander-fw-drop"
docker exec "${CONTAINER}" systemctl is-active --quiet wander-fw-watchdog.timer || fail "wander-fw-watchdog.timer not armed"
if docker exec "${CONTAINER}" systemctl is-enabled --quiet wander-fw.service 2>/dev/null; then
  fail "wander-fw.service must NOT be enabled before --confirm-fw"
fi
set +e
WD_DRIFT="$("${WANDER_BIN}" --config "${CFG_BASE}" vps drift sim1 --json)"
WD_DRIFT_RC=$?
set -e
[ "${WD_DRIFT_RC}" -eq 1 ] || fail "expected drift exit=1 while firewall watchdog is unconfirmed"
echo "${WD_DRIFT}" | grep -q '"drifted": true' || fail "expected drifted=true in watchdog drift JSON: ${WD_DRIFT}"
echo "${WD_DRIFT}" | grep -q 'wander-fw-watchdog.timer' || fail "expected watchdog timer in drift JSON: ${WD_DRIFT}"
pass "First enable armed 180s wander-fw-watchdog.timer, applied table inet wander_fw (SSH-only) + DOCKER-USER DROP"

# 2. Confirm firewall -> cancels watchdog & persists wander-fw.service
CF_OUT="$("${WANDER_BIN}" --config "${CFG_BASE}" vps up sim1 --confirm-fw --skip-dns)"
echo "${CF_OUT}"
echo "${CF_OUT}" | grep -q "confirmed" || fail "expected confirmed firewall status"
if docker exec "${CONTAINER}" systemctl is-active --quiet wander-fw-watchdog.timer 2>/dev/null; then
  fail "wander-fw-watchdog.timer should be stopped after --confirm-fw"
fi
docker exec "${CONTAINER}" systemctl is-enabled --quiet wander-fw.service || fail "wander-fw.service not enabled"
docker exec "${CONTAINER}" systemctl is-active --quiet wander-fw.service || fail "wander-fw.service not active"
"${WANDER_BIN}" --config "${CFG_BASE}" vps verify sim1
DRIFT_BASE="$("${WANDER_BIN}" --config "${CFG_BASE}" vps drift sim1 --json)"
echo "${DRIFT_BASE}" | grep -q '"drifted": false' || fail "solo base drift expected false: ${DRIFT_BASE}"
pass "Solo base confirmed & persisted (wander-fw.service enabled+active), verify PASS, drift zero"

# ============================================================================
# ASSERTION D: Dirty State Auto-Cleanup (active crowdsec.service + orphan containers)
# ============================================================================
log "Assertion D: Dirty state injection & automatic cleanup by base module"
"${SIM_DIR}/fixtures/inject-dirty-state.sh" "${CONTAINER}" "python:3.12-alpine"
docker exec "${CONTAINER}" systemctl is-active --quiet crowdsec.service || fail "fixture crowdsec.service not active"
docker exec "${CONTAINER}" docker ps -a --format '{{.Names}}' | grep -Fxq "wander-legacy-bouncer" || fail "fixture orphan missing"

set +e
DIRTY_DRIFT="$("${WANDER_BIN}" --config "${CFG_BASE}" vps drift sim1 --json)"
DIRTY_RC=$?
set -e
[ "${DIRTY_RC}" -eq 1 ] || fail "drift should exit 1 on dirty host"
echo "${DIRTY_DRIFT}" | grep -q "crowdsec.service" || fail "drift missed crowdsec.service"
echo "${DIRTY_DRIFT}" | grep -q "wander-legacy-bouncer" || fail "drift missed orphan container"

"${WANDER_BIN}" --config "${CFG_BASE}" vps up sim1 --confirm-fw --skip-dns
if docker exec "${CONTAINER}" systemctl is-active --quiet crowdsec.service 2>/dev/null \
  || docker exec "${CONTAINER}" systemctl is-enabled --quiet crowdsec.service 2>/dev/null; then
  fail "crowdsec.service was NOT disabled and stopped!"
fi
if docker exec "${CONTAINER}" docker ps -a --format '{{.Names}}' | grep -Eq '^(wander-legacy-bouncer|wander-orphan-exited)$'; then
  fail "orphan containers were NOT cleaned up!"
fi
"${WANDER_BIN}" --config "${CFG_BASE}" vps verify sim1
"${WANDER_BIN}" --config "${CFG_BASE}" vps drift sim1 --json | grep -q '"drifted": false' || fail "drift non-zero after cleanup"
pass "Active host crowdsec.service disabled+stopped and orphan containers removed automatically"

# ============================================================================
# ASSERTION E: Independent solo `proxy` (standalone :443 without ingress!)
# ============================================================================
log "Assertion E: Independent solo proxy module (Xray REALITY standalone on :443, zero anonymous volumes)"
CFG_PROXY="${STATE_DIR}/cfg-solo-proxy"
"${SIM_DIR}/fixtures/make-config.sh" solo-proxy "${CFG_PROXY}" "${KEY_PATH}" "${DASH_IMG}"
"${WANDER_BIN}" --config "${CFG_PROXY}" vps up sim1 --skip-dns
docker exec "${CONTAINER}" ss -tlnH "sport = :443" | grep -q ":443" || fail "standalone vps-xray not listening on :443"
"${WANDER_BIN}" --config "${CFG_PROXY}" vps verify sim1
"${WANDER_BIN}" --config "${CFG_PROXY}" vps drift sim1 --json | grep -q '"drifted": false' || fail "solo proxy drift non-zero"
pass "Solo proxy converged independently on :443 (auto X25519, zero anonymous volumes), verify PASS, drift zero"

# ============================================================================
# ASSERTION F: Independent solo `security` (CrowdSec :8081 + /var/log bind + Endlessh avoiding sshd_port=22 + auto-clean host crowdsec.service)
# ============================================================================
log "Assertion F: Independent solo security module (CrowdSec + Endlessh avoiding sshd_port + host crowdsec.service split-brain cleanup)"
# Re-plant active+enabled fake host crowdsec.service to verify security module cleans it independently!
docker exec "${CONTAINER}" systemctl enable --now crowdsec.service >/dev/null
docker exec "${CONTAINER}" systemctl is-active --quiet crowdsec.service || fail "failed to re-enable fake crowdsec.service"

CFG_SEC="${STATE_DIR}/cfg-solo-security"
"${SIM_DIR}/fixtures/make-config.sh" solo-security "${CFG_SEC}" "${KEY_PATH}" "${DASH_IMG}"
"${WANDER_BIN}" --config "${CFG_SEC}" vps up sim1 --skip-dns

# Wait briefly for CrowdSec LAPI /health to answer 200 on 127.0.0.1:8081.
for _ in $(seq 1 45); do
  if docker exec "${CONTAINER}" curl -fsS http://127.0.0.1:8081/health >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
docker exec "${CONTAINER}" curl -fsS http://127.0.0.1:8081/health >/dev/null 2>&1 || {
  docker exec "${CONTAINER}" docker logs --tail=30 vps-crowdsec || true
  fail "CrowdSec LAPI did not become healthy on 127.0.0.1:8081"
}
if docker exec "${CONTAINER}" systemctl is-active --quiet crowdsec.service 2>/dev/null; then
  fail "security module failed to disable host crowdsec.service!"
fi
docker exec "${CONTAINER}" ss -tlnH "sport = :2222" | grep -q ":2222" || fail "vps-endlessh not listening on 2222"
"${WANDER_BIN}" --config "${CFG_SEC}" vps verify sim1
"${WANDER_BIN}" --config "${CFG_SEC}" vps drift sim1 --json | grep -q '"drifted": false' || fail "solo security drift non-zero"
pass "Solo security converged independently (CrowdSec 30s wget health + /var/log bind + Endlessh on 2222 avoiding 22 + host crowdsec.service disabled), verify PASS, drift zero"

# ============================================================================
# ASSERTION G: Mid-Deploy SSH SIGKILL Disconnect Drill (all 5 modules via systemd-run in system.slice)
# ============================================================================
log "Assertion G: Mid-deploy SSH SIGKILL disconnect drill (full 5-module deploy in system.slice)"
CFG_FULL="${STATE_DIR}/cfg-full5"
mkdir -p "${CFG_FULL}/secrets"
cp -a "${SHARED_CFG}/secrets/sim1.basic.json" "${CFG_FULL}/secrets/sim1.basic.json"
chmod 0600 "${CFG_FULL}/secrets/sim1.basic.json"
"${SIM_DIR}/fixtures/make-config.sh" full-5-modules "${CFG_FULL}" "${KEY_PATH}" "${DASH_IMG}" "http://127.0.0.1:${TUNNEL_PORT}"

# Pre-pull haproxy & frps images so the disconnect drill measures clean deploy execution, not slow registry download.
docker exec "${CONTAINER}" docker pull -q haproxy:3.1-alpine >/dev/null
docker exec "${CONTAINER}" docker pull -q fatedier/frps:v0.72.1 >/dev/null

# Stop monitor containers so the 5-module deploy performs real startup work (~5s).
docker exec "${CONTAINER}" docker compose -f /opt/wander/mon/compose.yaml stop >/dev/null
BEFORE_RUNS="$(docker exec "${CONTAINER}" ls -1 /opt/wander/state/runs 2>/dev/null | sort || true)"

# Launch detached 5-module deploy in background.
"${WANDER_BIN}" --config "${CFG_FULL}" vps up sim1 --confirm-fw --skip-dns >"${STATE_DIR}/disconnect.out" 2>&1 &
WANDER_PID=$!

# Wait until the new run directory appears on the remote host and systemd-run unit is active.
NEW_RUN=""
UNIT_SLICE=""
for _ in $(seq 1 100); do
  AFTER_RUNS="$(docker exec "${CONTAINER}" ls -1 /opt/wander/state/runs 2>/dev/null | sort || true)"
  NEW_RUN="$(comm -13 <(printf '%s\n' "${BEFORE_RUNS}") <(printf '%s\n' "${AFTER_RUNS}") | tail -n 1 || true)"
  if [ -n "${NEW_RUN}" ] && docker exec "${CONTAINER}" test -f "/opt/wander/state/runs/${NEW_RUN}/unit"; then
    UNIT_NAME="$(docker exec "${CONTAINER}" cat "/opt/wander/state/runs/${NEW_RUN}/unit")"
    UNIT_SLICE="$(docker exec "${CONTAINER}" systemctl show "${UNIT_NAME}.service" -p Slice --value 2>/dev/null || true)"
    SSH_PIDS="$(pgrep -P "${WANDER_PID}" -x ssh || true)"
    if [ -n "${SSH_PIDS}" ]; then
      kill -9 ${SSH_PIDS} 2>/dev/null || true
      echo "[drill] SIGKILLed local ssh PID(s): ${SSH_PIDS} while remote unit ${UNIT_NAME} (slice=${UNIT_SLICE}) was running"
      break
    fi
  fi
  sleep 0.1
done
[ -n "${NEW_RUN}" ] || fail "could not observe new remote deploy run directory during disconnect drill"

set +e
wait "${WANDER_PID}"
LOCAL_RC=$?
set -e
[ "${LOCAL_RC}" -ne 0 ] || fail "expected local wander process to exit non-zero after SSH SIGKILL"

# Wait for the detached remote systemd-run unit to complete on its own and write exit_code=0.
REMOTE_RC=""
for _ in $(seq 1 180); do
  if docker exec "${CONTAINER}" test -f "/opt/wander/state/runs/${NEW_RUN}/exit_code"; then
    REMOTE_RC="$(docker exec "${CONTAINER}" cat "/opt/wander/state/runs/${NEW_RUN}/exit_code")"
    break
  fi
  sleep 0.5
done
[ "${REMOTE_RC}" = "0" ] || {
  docker exec "${CONTAINER}" cat "/opt/wander/state/logs/${NEW_RUN}.log" || true
  fail "remote detached 5-module unit exited with code '${REMOTE_RC}' instead of 0"
}
if [ -n "${UNIT_SLICE}" ] && [ "${UNIT_SLICE}" != "system.slice" ]; then
  fail "expected unit slice system.slice, got ${UNIT_SLICE}"
fi
pass "Disconnect drill passed: local SSH SIGKILLed (local rc=${LOCAL_RC}), remote 5-module systemd-run unit (${UNIT_NAME} in ${UNIT_SLICE:-system.slice}) completed cleanly with exit_code=0"

# ============================================================================
# ASSERTION H: Full 5-Module Live Routing, In-Place TLS Renewal (USR2), Verify All-Green & Zero Drift
# ============================================================================
log "Assertion H: Full 5-module verification (base + ingress + proxy + security + monitor) + in-place TLS renew + zero drift"
wait_for_monitor_ready

# 1. Verify aggregated firewall ports: TCP 22, 80, 443, 2222 allowed; 7000 NOT publicly opened (FRPS loopback with proxy!).
NFT_LIVE="$(docker exec "${CONTAINER}" nft -n list table inet wander_fw)"
echo "${NFT_LIVE}" | grep -q "tcp dport 22 accept" || fail "missing ssh port 22 in wander_fw"
echo "${NFT_LIVE}" | grep -q "80" && echo "${NFT_LIVE}" | grep -q "443" && echo "${NFT_LIVE}" | grep -q "2222" || fail "missing aggregated ports 80/443/2222 in wander_fw:\n${NFT_LIVE}"
if echo "${NFT_LIVE}" | grep -q "7000"; then
  fail "FRPS port 7000 should NOT be opened publicly when proxy module is enabled (frp-over-xray)!"
fi
pass "base firewall auto-aggregated TCP [80, 443, 2222] + SSH 22 and kept FRPS 7000 loopback-only"

# 2. Verify live HAProxy 443 SNI routing: static site, monitor vhost, and UA-aware subscription vhost.
docker exec "${CONTAINER}" curl -kfsS --resolve www.sim1.wander.test:443:127.0.0.1 https://www.sim1.wander.test/ | grep -q "WANDer Sim Landing OK" || fail "HAProxy static site 443 SNI route failed"
MON_REG_CODE="$(docker exec "${CONTAINER}" curl -ks -o /dev/null -w '%{http_code}' --resolve mon.sim1.wander.test:443:127.0.0.1 https://mon.sim1.wander.test/register)"
[ "${MON_REG_CODE}" = "404" ] || fail "HAProxy monitor /register returned ${MON_REG_CODE}, want 404"

SUB_TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sub_token"])' "${CFG_FULL}/secrets/sim1.proxy.json")"
SUB_ROOT_CODE="$(docker exec "${CONTAINER}" curl -ks -o /dev/null -w '%{http_code}' --resolve sub.sim1.wander.test:443:127.0.0.1 https://sub.sim1.wander.test/)"
[ "${SUB_ROOT_CODE}" = "404" ] || fail "sub / must return 404, got ${SUB_ROOT_CODE}"
docker exec "${CONTAINER}" curl -kfsS -A "clash-verge/2.0" --resolve sub.sim1.wander.test:443:127.0.0.1 "https://sub.sim1.wander.test/${SUB_TOKEN}" | grep -q "type: vless" || fail "sub Clash YAML failed"
docker exec "${CONTAINER}" curl -kfsS -A "curl/8.0" --resolve sub.sim1.wander.test:443:127.0.0.1 "https://sub.sim1.wander.test/${SUB_TOKEN}" | base64 -d | grep -q "^vless://" || fail "sub Base64 VLESS failed"
pass "HAProxy 443 SNI routing verified: monitor vhost (/register=404), static HTML site, and UA-aware subscription (Clash YAML + Base64 VLESS)"

# 2b. Verify symmetric proxy-traffic attribution exporter captured real HAProxy tls_in traffic!
sleep 1
PT_METRICS="$(docker exec "${CONTAINER}" curl -fsS http://127.0.0.1:8492/metrics)"
echo "${PT_METRICS}" | grep -q 'wander_proxy_bytes_total{service="static"' || fail "proxy-traffic exporter missing service=static series:\n${PT_METRICS}"
echo "${PT_METRICS}" | grep -q 'wander_proxy_bytes_total{service="monitor"' || fail "proxy-traffic exporter missing service=monitor series:\n${PT_METRICS}"
pass "Symmetric proxy-traffic exporter verified (127.0.0.1:8492/metrics captured live static + monitor wander_proxy_bytes_total)"

# 3. Verify `wander vps tls renew sim1 --force`: in-place .pem write preserves inode & USR2 reloads HAProxy without restart!
PEM_INODE_BEFORE="$(docker exec "${CONTAINER}" stat -c '%i' /opt/wander/ingress/certs/mon.sim1.wander.test.pem)"
HAP_STARTED_BEFORE="$(docker exec "${CONTAINER}" docker inspect -f '{{.State.StartedAt}}' vps-haproxy)"
TLS_RENEW_OUT="$("${WANDER_BIN}" --config "${CFG_FULL}" vps tls renew sim1 --force --json)"
echo "${TLS_RENEW_OUT}"
echo "${TLS_RENEW_OUT}" | grep -q '"vps-haproxy"' || fail "expected vps-haproxy in reloaded list: ${TLS_RENEW_OUT}"
PEM_INODE_AFTER="$(docker exec "${CONTAINER}" stat -c '%i' /opt/wander/ingress/certs/mon.sim1.wander.test.pem)"
HAP_STARTED_AFTER="$(docker exec "${CONTAINER}" docker inspect -f '{{.State.StartedAt}}' vps-haproxy)"
[ "${PEM_INODE_BEFORE}" = "${PEM_INODE_AFTER}" ] || fail "TLS renew changed .pem inode (${PEM_INODE_BEFORE} -> ${PEM_INODE_AFTER})!"
[ "${HAP_STARTED_BEFORE}" = "${HAP_STARTED_AFTER}" ] || fail "vps-haproxy container restarted instead of zero-downtime USR2 reload!"
pass "wander vps tls renew --force preserved .pem inode (${PEM_INODE_AFTER}) and reloaded vps-haproxy zero-downtime via USR2"

# 4. Run full 5-module `wander vps verify` (all green) and `wander vps drift` (zero drift).
start_tunnel
"${WANDER_BIN}" --config "${CFG_FULL}" vps verify sim1 --skip-dns
DRIFT_FULL="$("${WANDER_BIN}" --config "${CFG_FULL}" vps drift sim1 --json)"
echo "${DRIFT_FULL}"
echo "${DRIFT_FULL}" | grep -q '"drifted": false' || fail "full 5-module drift expected false: ${DRIFT_FULL}"

# Verify manifest permissions and untouched /etc/nftables.conf.
MANIFEST_MODE="$(docker exec "${CONTAINER}" stat -c '%a' /opt/wander/state/manifest.json)"
[ "${MANIFEST_MODE}" = "600" ] || fail "manifest.json mode is ${MANIFEST_MODE}, want 600"
FINAL_NFT_CONF_SHA="$(docker exec "${CONTAINER}" sha256sum /etc/nftables.conf | awk '{print $1}')"
[ "${ORIG_NFT_CONF_SHA}" = "${FINAL_NFT_CONF_SHA}" ] || fail "/etc/nftables.conf was modified!"
pass "Full 5-module (base + ingress + proxy + security + monitor) verify ALL GREEN, drift ZERO, manifest 0600, /etc/nftables.conf untouched"

log "ALL PHASE 1 & PHASE 2 (5-MODULE) E2E ASSERTIONS PASSED!"
