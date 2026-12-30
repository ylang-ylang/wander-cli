package render

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"

	"github.com/ylang-ylang/wander-cli/internal/config"
	"github.com/ylang-ylang/wander-cli/internal/module"
)

// RenderSecurityModule renders the independent `security` module:
// - vps-crowdsec (:8081 LAPI, 30s lightweight wget healthcheck, /var/log:/var/log/host:ro dir bind,
//   DISABLE_COLLECTIONS dropping retired HTTP collections, auto-disables host crowdsec.service)
// - Optional host crowdsec-firewall-bouncer configuration
// - Optional multi-port vps-endlessh honeypot (auto-avoids host sshd_port, feeds CrowdSec, logrotate)
func RenderSecurityModule(cfg *config.Config, nodeName string) (*ModuleBundle, error) {
	node, ok := cfg.Nodes[nodeName]
	if !ok || node == nil {
		return nil, fmt.Errorf("unknown node %q", nodeName)
	}
	if node.Type != config.NodeTypeVPS {
		return nil, fmt.Errorf("node %q has type %q, expected %q", nodeName, node.Type, config.NodeTypeVPS)
	}

	secCfg := node.EffectiveSecurityConfig()
	endlesshEnabled := secCfg.Endlessh != nil && secCfg.Endlessh.Enabled
	bouncerEnabled := secCfg.Bouncer != nil && secCfg.Bouncer.Enabled

	files := []BundleFile{
		{
			Name:    "crowdsec/acquis.yaml",
			Mode:    0o644,
			Content: []byte(renderCrowdSecAcquis(endlesshEnabled)),
		},
		{
			Name:    "compose.yaml",
			Mode:    0o644,
			Content: []byte(renderSecurityCompose(nodeName, secCfg, endlesshEnabled)),
		},
		{
			Name:    "apply-security.sh",
			Mode:    0o700,
			Content: []byte(renderApplySecurityScript(secCfg, endlesshEnabled, bouncerEnabled)),
		},
	}

	if endlesshEnabled {
		files = append(files,
			BundleFile{
				Name:    "endlessh/endlessh.py",
				Mode:    0o755,
				Content: []byte(renderEndlesshPy()),
			},
			BundleFile{
				Name:    "logrotate-endlessh",
				Mode:    0o644,
				Content: []byte(renderEndlesshLogrotate()),
			},
		)
	}

	fp, hashes := ComputeFingerprint(files)
	return &ModuleBundle{
		Module:      module.Security,
		Node:        nodeName,
		Domain:      node.Domain,
		Fingerprint: fp,
		FileHashes:  hashes,
		Files:       files,
	}, nil
}

func renderCrowdSecAcquis(endlesshEnabled bool) string {
	var b bytes.Buffer
	b.WriteString(`# Managed by wander CLI (module: security)
# Directory bind (/var/log:/var/log/host:ro) prevents logrotate inode drift.
filenames:
  - /var/log/host/auth.log
  - /var/log/host/syslog
labels:
  type: syslog
`)
	if endlesshEnabled {
		b.WriteString(`---
filenames:
  - /var/log/endlessh/endlessh-*.log
labels:
  type: endlessh
`)
	}
	return b.String()
}

func renderSecurityCompose(nodeName string, s config.SecurityModuleConfig, endlesshEnabled bool) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# Managed by wander CLI (module: security) for %s\nservices:\n", nodeName)
	fmt.Fprintf(&b, `  crowdsec:
    image: %s
    container_name: vps-crowdsec
    restart: unless-stopped
    environment:
      COLLECTIONS: %q
`, s.CrowdSecImage, strings.Join(s.Collections, " "))
	if len(s.DisableCollections) > 0 {
		fmt.Fprintf(&b, "      DISABLE_COLLECTIONS: %q\n", strings.Join(s.DisableCollections, " "))
	}
	fmt.Fprintf(&b, `    ports:
      - "127.0.0.1:%d:8080"
    volumes:
      - ./crowdsec/acquis.yaml:/etc/crowdsec/acquis.yaml:ro
      - ./crowdsec/config:/etc/crowdsec
      - ./crowdsec/data:/var/lib/crowdsec/data
      - /var/log:/var/log/host:ro
`, s.LAPIPort)
	if endlesshEnabled {
		b.WriteString("      - ./logs/endlessh:/var/log/endlessh:ro\n")
	}
	b.WriteString(`    healthcheck:
      # Lightweight BusyBox wget probe against LAPI /health (avoids 10s cscli IO-wait spikes).
      test: ["CMD", "wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8080/health"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 30s
`)

	if endlesshEnabled {
		e := s.Endlessh
		portStrs := make([]string, len(e.Ports))
		for i, p := range e.Ports {
			portStrs[i] = strconv.Itoa(p)
		}
		useBuiltinPy := strings.HasPrefix(e.Image, "python:")
		fmt.Fprintf(&b, `
  endlessh:
    image: %s
    container_name: vps-endlessh
`, e.Image)
		if useBuiltinPy {
			b.WriteString("    command: [\"python3\", \"/app/endlessh.py\"]\n")
		}
		fmt.Fprintf(&b, `    environment:
      PORTS: %q
      DELAY_MS: %q
      MAX_CLIENTS: %q
    ports:
`, strings.Join(portStrs, " "), strconv.Itoa(e.DelayMS), strconv.Itoa(e.MaxClients))
		for _, p := range e.Ports {
			fmt.Fprintf(&b, "      - \"0.0.0.0:%d:%d/tcp\"\n", p, p)
		}
		b.WriteString(`    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    volumes:
      - ./logs/endlessh:/logs
`)
		if useBuiltinPy {
			b.WriteString("      - ./endlessh/endlessh.py:/app/endlessh.py:ro\n")
			b.WriteString(`    healthcheck:
      # Process-based check (never connects to the honeypot port).
      test: ["CMD-SHELL", "pgrep -f 'endlessh.py' >/dev/null"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 10s
`)
		} else {
			fmt.Fprintf(&b, `    healthcheck:
      test: ["CMD-SHELL", "pgrep -f '^endlessh -4 -p %d ' >/dev/null"]
      interval: 30s
      timeout: 5s
      retries: 3
      start_period: 10s
`, e.Ports[0])
		}
	}
	return b.String()
}

func renderEndlesshLogrotate() string {
	return `# Managed by wander CLI (module: security / endlessh)
/opt/wander/security/logs/endlessh/*.log {
    daily
    rotate 7
    maxsize 10M
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
}
`
}

func renderApplySecurityScript(s config.SecurityModuleConfig, endlesshEnabled, bouncerEnabled bool) string {
	endlesshBlock := ""
	if endlesshEnabled {
		portStrs := make([]string, len(s.Endlessh.Ports))
		for i, p := range s.Endlessh.Ports {
			portStrs[i] = strconv.Itoa(p)
		}
		endlesshBlock = fmt.Sprintf(`
# Runtime safety check: refuse to bind any Endlessh port that live sshd is listening on
SSHD_LIVE_PORTS="$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | tr '\n' ' ' || true)"
for hp in %s; do
  for sp in $SSHD_LIVE_PORTS; do
    if [ "$hp" = "$sp" ]; then
      echo "FAIL-FAST: endlessh port ${hp} collides with live sshd port ${sp}" >&2
      exit 43
    fi
  done
done
mkdir -p /opt/wander/security/logs/endlessh /etc/logrotate.d
chmod 0755 /opt/wander/security/logs/endlessh
install -m 0644 /opt/wander/security/logrotate-endlessh /etc/logrotate.d/wander-endlessh
`, strings.Join(portStrs, " "))
	}

	bouncerBlock := ""
	if bouncerEnabled {
		bouncerBlock = fmt.Sprintf(`
# Optional host crowdsec-firewall-bouncer setup (skips cleanly if binary is absent/offline)
if command -v crowdsec-firewall-bouncer >/dev/null 2>&1; then
  echo "[security] waiting for CrowdSec LAPI on 127.0.0.1:%d..."
  for _ in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:%d/health >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  mkdir -p /etc/crowdsec/bouncers
  chmod 0700 /etc/crowdsec/bouncers
  KEY_FILE="/opt/wander/state/crowdsec-bouncer.key"
  if [ ! -f "$KEY_FILE" ]; then
    BKEY="$(docker exec vps-crowdsec cscli bouncers add wander-host-bouncer -o raw 2>/dev/null || true)"
    if [ -n "$BKEY" ]; then
      printf '%%s\n' "$BKEY" > "$KEY_FILE"
      chmod 0600 "$KEY_FILE"
    fi
  fi
  if [ -f "$KEY_FILE" ]; then
    BKEY="$(cat "$KEY_FILE")"
    cat >/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml <<EOF
mode: %s
api_url: http://127.0.0.1:%d/
api_key: ${BKEY}
update_frequency: 10s
EOF
    chmod 0600 /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml
    systemctl enable --now crowdsec-firewall-bouncer.service || true
  fi
else
  echo "[security] crowdsec-firewall-bouncer binary not installed on host; skipping bouncer setup"
fi
`, s.LAPIPort, s.LAPIPort, s.Bouncer.Mode, s.LAPIPort)
	}

	return fmt.Sprintf(`#!/usr/bin/env bash
# Managed by wander CLI (module: security)
set -euo pipefail
umask 077

# 1. Disable legacy host crowdsec.service before starting containerized vps-crowdsec
#    to prevent host+container split-brain.
if systemctl is-active --quiet crowdsec.service 2>/dev/null || systemctl is-enabled --quiet crowdsec.service 2>/dev/null; then
  echo "[security] disabling conflicting legacy host crowdsec.service"
  systemctl disable --now crowdsec.service || true
fi

# 2. Initialize persistent bind-mounted CrowdSec config & data dirs from image staging if empty
mkdir -p /opt/wander/security/crowdsec/config /opt/wander/security/crowdsec/data /opt/wander/security/logs/endlessh
chmod 0700 /opt/wander/security
if [ ! -f /opt/wander/security/crowdsec/config/config.yaml ]; then
  echo "[security] initializing bind-mounted CrowdSec state from image /staging..."
  docker run --rm --entrypoint /bin/sh \
    -v /opt/wander/security/crowdsec/config:/dest-config \
    -v /opt/wander/security/crowdsec/data:/dest-data \
    %q -c "cp -a /staging/etc/crowdsec/. /dest-config/ && cp -a /staging/var/lib/crowdsec/data/. /dest-data/"
fi
%s
# 3. Start containerized CrowdSec (+ optional Endlessh)
cd /opt/wander/security
docker compose -f /opt/wander/security/compose.yaml up -d --remove-orphans
%s
echo "[security] apply complete"
`, s.CrowdSecImage, endlesshBlock, bouncerBlock)
}

func renderEndlesshPy() string {
	return `#!/usr/bin/env python3
"""Lightweight multi-port SSH tarpit writing Endlessh-compatible logs for CrowdSec."""
import asyncio
import datetime
import os
import random
import signal

PORTS = [int(p) for p in os.environ.get("PORTS", "2222").split() if p.strip()]
DELAY_MS = max(100, int(os.environ.get("DELAY_MS", "10000")))
MAX_CLIENTS = max(1, int(os.environ.get("MAX_CLIENTS", "64")))
LOG_DIR = "/logs"

active_clients = 0


def log_line(port, msg):
    os.makedirs(LOG_DIR, exist_ok=True)
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    path = os.path.join(LOG_DIR, f"endlessh-{port}.log")
    with open(path, "a", encoding="utf-8") as f:
        f.write(f"{ts} {msg}\n")


async def handle_client(port, reader, writer):
    global active_clients
    peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
    host, rport = peer[0], peer[1]
    if active_clients >= MAX_CLIENTS:
        writer.close()
        return
    active_clients += 1
    log_line(port, f"ACCEPT host=::ffff:{host} port={rport} fd=0 n={active_clients}/{MAX_CLIENTS}")
    sent = 0
    started = asyncio.get_event_loop().time()
    try:
        while True:
            await asyncio.sleep(DELAY_MS / 1000.0)
            chunk = f"X-{random.randint(100000, 999999)}\r\n".encode("ascii")
            writer.write(chunk)
            await writer.drain()
            sent += len(chunk)
    except Exception:
        pass
    finally:
        elapsed = asyncio.get_event_loop().time() - started
        active_clients = max(0, active_clients - 1)
        log_line(port, f"CLOSE host=::ffff:{host} port={rport} fd=0 time={elapsed:.3f} bytes={sent}")
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def main():
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)

    servers = []
    for port in PORTS:
        srv = await asyncio.start_server(
            lambda r, w, p=port: handle_client(p, r, w),
            host="0.0.0.0",
            port=port,
        )
        servers.append(srv)
        log_line(port, f"LISTEN port={port} delay_ms={DELAY_MS} max_clients={MAX_CLIENTS}")

    await stop.wait()
    for srv in servers:
        srv.close()
        await srv.wait_closed()


if __name__ == "__main__":
    asyncio.run(main())
`
}
