package render

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ylang-ylang/wander-cli/internal/config"
	"github.com/ylang-ylang/wander-cli/internal/module"
)

// RenderProxyModule renders the independent `proxy` module:
// - vps-xray (VLESS + REALITY, auto-minted 0600 X25519/UUID, whole-dir bind mounts, xray -test preflight)
//   - Standalone (no ingress): listens directly on 0.0.0.0:<public_port> (default 443)
//   - With ingress: listens on 127.0.0.1:<internal_port> behind HAProxy SNI
// - Optional vps-xray-sub (UA-aware generic Clash YAML / Base64 VLESS feed, zero hardcoded personal rules)
func RenderProxyModule(cfg *config.Config, configDir, nodeName string, enabledModules []string) (*ModuleBundle, error) {
	node, ok := cfg.Nodes[nodeName]
	if !ok || node == nil {
		return nil, fmt.Errorf("unknown node %q", nodeName)
	}
	if node.Type != config.NodeTypeVPS {
		return nil, fmt.Errorf("node %q has type %q, expected %q", nodeName, node.Type, config.NodeTypeVPS)
	}

	hasIngress := module.Contains(enabledModules, module.Ingress)
	hasMonitor := module.Contains(enabledModules, module.Monitor)
	proxyCfg := node.EffectiveProxyConfig(nodeName, cfg.BaseDomain, enabledModules)
	inCfg := node.EffectiveIngressConfig(enabledModules)
	frpsPort := config.DefaultFRPSPort
	if inCfg.FRPS != nil && inCfg.FRPS.BindPort > 0 {
		frpsPort = inCfg.FRPS.BindPort
	}

	_, pSec, _, err := config.EnsureProxySecrets(configDir, nodeName, proxyCfg.ClientSlots)
	if err != nil {
		return nil, fmt.Errorf("ensure proxy secrets for %q: %w", nodeName, err)
	}

	// Build Xray REALITY server config.json.
	listenAddr := "0.0.0.0"
	listenPort := proxyCfg.PublicPort
	if hasIngress {
		listenAddr = "127.0.0.1"
		listenPort = proxyCfg.InternalPort
	}

	clients := []map[string]any{
		{"id": pSec.UUID, "email": "general-proxy", "flow": "xtls-rprx-vision"},
	}
	for i := 1; i <= proxyCfg.ClientSlots; i++ {
		slotName := fmt.Sprintf("slot-%d", i)
		clients = append(clients, map[string]any{
			"id":    pSec.SlotUUIDs[slotName],
			"email": slotName,
			"flow":  "xtls-rprx-vision",
		})
	}
	clients = append(clients, map[string]any{
		"id":    pSec.FRPUUID,
		"email": "frp-over-xray",
		"flow":  "xtls-rprx-vision",
	})

	streamSettings := map[string]any{
		"network":  "tcp",
		"security": "reality",
		"realitySettings": map[string]any{
			"show":         false,
			"dest":         proxyCfg.Dest,
			"xver":         0,
			"minClientVer": proxyCfg.MinClientVer,
			"serverNames":  []string{proxyCfg.ServerName},
			"privateKey":   pSec.RealityPrivateKey,
			"shortIds":     []string{"", pSec.RealityShortID},
		},
	}
	if hasIngress && hasMonitor {
		// Accept HAProxy PROXY protocol v2 so Xray access.log records the real
		// client (src_ip, src_port) for symmetric proxy-traffic dual-log correlation.
		streamSettings["sockopt"] = map[string]any{
			"acceptProxyProtocol": true,
		}
	}

	xrayCfgObj := map[string]any{
		"log": map[string]any{
			"loglevel": "warning",
			"access":   "/var/log/xray/access.log",
			"error":    "/var/log/xray/error.log",
		},
		"inbounds": []map[string]any{
			{
				"tag":      "vless-reality",
				"listen":   listenAddr,
				"port":     listenPort,
				"protocol": "vless",
				"settings": map[string]any{
					"clients":    clients,
					"decryption": "none",
				},
				"streamSettings": streamSettings,
			},
		},
		"outbounds": []map[string]any{
			{"tag": "direct", "protocol": "freedom"},
			{
				"tag":      "frp-loopback",
				"protocol": "freedom",
				"settings": map[string]any{
					"redirect": fmt.Sprintf("127.0.0.1:%d", frpsPort),
				},
			},
			{"tag": "blackhole", "protocol": "blackhole"},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []map[string]any{
				{
					"type":        "field",
					"inboundTag":  []string{"vless-reality"},
					"user":        []string{"frp-over-xray"},
					"network":     "tcp",
					"ip":          []string{"127.0.0.1"},
					"port":        fmt.Sprintf("%d", frpsPort),
					"outboundTag": "frp-loopback",
				},
				{
					"type":        "field",
					"inboundTag":  []string{"vless-reality"},
					"user":        []string{"frp-over-xray"},
					"outboundTag": "blackhole",
				},
			},
		},
	}

	xrayJSON, err := json.MarshalIndent(xrayCfgObj, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal xray config.json: %w", err)
	}
	xrayJSON = append(xrayJSON, '\n')

	subEnabled := proxyCfg.Subscription != nil && proxyCfg.Subscription.Enabled

	files := []BundleFile{
		{
			Name:    "xray/config.json",
			Mode:    0o600,
			Secret:  true,
			Content: xrayJSON,
		},
		{
			Name:    "compose.yaml",
			Mode:    0o644,
			Content: []byte(renderProxyCompose(nodeName, proxyCfg, listenPort, subEnabled)),
		},
		{
			Name:    "apply-proxy.sh",
			Mode:    0o700,
			Content: []byte(renderApplyProxyScript(proxyCfg)),
		},
	}

	if subEnabled {
		rules, err := resolveClashRules(configDir, proxyCfg.Subscription)
		if err != nil {
			return nil, err
		}
		pubAddr := node.PublicIP
		if pubAddr == "" {
			pubAddr = node.Host
		}
		pubPort := proxyCfg.PublicPort
		if hasIngress {
			pubPort = inCfg.PublicHTTPSPort
		}
		subEnv := fmt.Sprintf(
			"SUB_PORT=%d\nSUB_TOKEN=%s\nSUB_NODE_NAME=%s\nSUB_SERVER=%s\nSUB_PUBLIC_PORT=%d\nSUB_UUID=%s\nSUB_SNI=%s\nSUB_PUBLIC_KEY=%s\nSUB_SHORT_ID=%s\n",
			proxyCfg.Subscription.BackendPort,
			pSec.SubToken,
			nodeName,
			pubAddr,
			pubPort,
			pSec.UUID,
			proxyCfg.ServerName,
			pSec.RealityPublicKey,
			pSec.RealityShortID,
		)
		files = append(files,
			BundleFile{
				Name:    "sub/sub.env",
				Mode:    0o600,
				Secret:  true,
				Content: []byte(subEnv),
			},
			BundleFile{
				Name:    "sub/clash-rules.txt",
				Mode:    0o644,
				Content: []byte(strings.Join(rules, "\n") + "\n"),
			},
			BundleFile{
				Name:    "sub/sub-server.py",
				Mode:    0o755,
				Content: []byte(renderSubServerPy()),
			},
		)
	}

	fp, hashes := ComputeFingerprint(files)
	return &ModuleBundle{
		Module:      module.Proxy,
		Node:        nodeName,
		Domain:      proxyCfg.ServerName,
		Fingerprint: fp,
		FileHashes:  hashes,
		Files:       files,
	}, nil
}

func resolveClashRules(configDir string, sub *config.SubscriptionConfig) ([]string, error) {
	if strings.TrimSpace(sub.ClashRulesFile) != "" {
		p := sub.ClashRulesFile
		if !filepath.IsAbs(p) {
			p = filepath.Join(configDir, p)
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read clash_rules_file %s: %w", p, err)
		}
		var out []string
		for _, line := range strings.Split(string(raw), "\n") {
			t := strings.TrimSpace(line)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			out = append(out, t)
		}
		if len(out) > 0 {
			return out, nil
		}
	}
	if len(sub.ClashRules) > 0 {
		return sub.ClashRules, nil
	}
	// Minimal generic default rules — zero hardcoded personal domains or third-party links.
	return []string{
		"GEOIP,LAN,DIRECT,no-resolve",
		"MATCH,PROXY",
	}, nil
}

func renderProxyCompose(nodeName string, p config.ProxyModuleConfig, listenPort int, subEnabled bool) string {
	capAddBlock := ""
	if listenPort > 0 && listenPort < 1024 {
		capAddBlock = "    cap_add:\n      - NET_BIND_SERVICE\n"
	}
	subBlock := ""
	if subEnabled {
		subBlock = fmt.Sprintf(`
  xray-sub:
    image: python:3.12-alpine
    container_name: vps-xray-sub
    command: ["python3", "/app/sub-server.py"]
    user: "0:0"
    network_mode: host
    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    env_file:
      - ./sub/sub.env
    volumes:
      - ./sub/sub-server.py:/app/sub-server.py:ro
      - ./sub/clash-rules.txt:/app/clash-rules.txt:ro
    healthcheck:
      test: ["CMD", "python3", "-c", "import urllib.request as r; r.urlopen('http://127.0.0.1:%d/healthz', timeout=5)"]
      interval: 30s
      timeout: 5s
      retries: 3
`, p.Subscription.BackendPort)
	}

	return fmt.Sprintf(`# Managed by wander CLI (module: proxy) for %s
# Whole-directory bind mounts ONLY — zero anonymous Docker volumes.
services:
  xray:
    image: %s
    container_name: vps-xray
    command: ["run", "-c", "/etc/xray/config.json"]
    user: "0:0"
    network_mode: host
    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
%s    security_opt:
      - no-new-privileges:true
    volumes:
      - ./xray:/etc/xray:ro
      - ./xray:/usr/local/etc/xray:ro
      - ./logs:/var/log/xray
    healthcheck:
      test: ["CMD", "xray", "run", "-test", "-c", "/etc/xray/config.json"]
      interval: 30s
      timeout: 10s
      retries: 3
%s`, nodeName, p.Image, capAddBlock, subBlock)
}

func renderApplyProxyScript(p config.ProxyModuleConfig) string {
	return fmt.Sprintf(`#!/usr/bin/env bash
# Managed by wander CLI (module: proxy)
set -euo pipefail
umask 077

mkdir -p /opt/wander/proxy/xray /opt/wander/proxy/logs
chmod 0700 /opt/wander/proxy /opt/wander/proxy/xray /opt/wander/proxy/logs
chmod 0600 /opt/wander/proxy/xray/config.json
if [ -f /opt/wander/proxy/sub/sub.env ]; then
  chmod 0600 /opt/wander/proxy/sub/sub.env
fi

# Pre-flight validate Xray REALITY config before recreating container
echo "[proxy] validating xray/config.json with xray run -test..."
docker run --rm --network none --user 0:0 \
  -v /opt/wander/proxy/xray:/etc/xray:ro \
  -v /opt/wander/proxy/logs:/var/log/xray \
  %q run -test -c /etc/xray/config.json

cd /opt/wander/proxy
docker compose -f /opt/wander/proxy/compose.yaml up -d --remove-orphans --force-recreate

# Enforce zero anonymous Docker volumes on vps-xray
VOLS="$(docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}' vps-xray 2>/dev/null || true)"
if [ -n "$(echo "$VOLS" | xargs)" ]; then
  echo "FAIL: vps-xray has unexpected anonymous/named Docker volumes: $VOLS" >&2
  exit 1
fi
echo "[proxy] apply complete"
`, p.Image)
}

func renderSubServerPy() string {
	return `#!/usr/bin/env python3
"""Minimal UA-aware subscription server (Clash YAML or Base64 VLESS).

Never lists tokens at '/'; returns 404 for unknown paths.
"""
import base64
import hmac
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("SUB_PORT", "18482"))
TOKEN = os.environ["SUB_TOKEN"]
NODE_NAME = os.environ.get("SUB_NODE_NAME", "wander")
SERVER = os.environ["SUB_SERVER"]
PUBLIC_PORT = int(os.environ.get("SUB_PUBLIC_PORT", "443"))
UUID = os.environ["SUB_UUID"]
SNI = os.environ["SUB_SNI"]
PUBLIC_KEY = os.environ["SUB_PUBLIC_KEY"]
SHORT_ID = os.environ["SUB_SHORT_ID"]
RULES_FILE = "/app/clash-rules.txt"


def load_rules():
    try:
        with open(RULES_FILE, "r", encoding="utf-8") as f:
            return [line.strip() for line in f if line.strip() and not line.strip().startswith("#")]
    except OSError:
        return ["GEOIP,LAN,DIRECT,no-resolve", "MATCH,PROXY"]


def vless_uri():
    q = urllib.parse.urlencode({
        "encryption": "none",
        "flow": "xtls-rprx-vision",
        "security": "reality",
        "sni": SNI,
        "fp": "chrome",
        "pbk": PUBLIC_KEY,
        "sid": SHORT_ID,
        "type": "tcp",
    })
    return f"vless://{UUID}@{SERVER}:{PUBLIC_PORT}?{q}#wander-{NODE_NAME}"


def clash_yaml():
    rules = "\n".join(f"  - {r}" for r in load_rules())
    name = f"wander-{NODE_NAME}"
    return (
        "mixed-port: 7890\n"
        "allow-lan: false\n"
        "mode: rule\n"
        "log-level: info\n"
        "proxies:\n"
        f"  - name: {name}\n"
        "    type: vless\n"
        f"    server: {SERVER}\n"
        f"    port: {PUBLIC_PORT}\n"
        f"    uuid: {UUID}\n"
        "    network: tcp\n"
        "    tls: true\n"
        "    udp: true\n"
        "    flow: xtls-rprx-vision\n"
        f"    servername: {SNI}\n"
        "    client-fingerprint: chrome\n"
        "    reality-opts:\n"
        f"      public-key: {PUBLIC_KEY}\n"
        f"      short-id: {SHORT_ID}\n"
        "proxy-groups:\n"
        "  - name: PROXY\n"
        "    type: select\n"
        "    proxies:\n"
        f"      - {name}\n"
        "      - DIRECT\n"
        "rules:\n"
        f"{rules}\n"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _send(self, code, ctype, body_bytes):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body_bytes)))
        self.end_headers()
        self.wfile.write(body_bytes)

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/healthz":
            self._send(200, "text/plain; charset=utf-8", b"ok\n")
            return
        if not hmac.compare_digest(path, "/" + TOKEN):
            self._send(404, "text/plain; charset=utf-8", b"not found\n")
            return
        ua = (self.headers.get("User-Agent") or "").lower()
        if any(k in ua for k in ("clash", "mihomo", "stash", "meta")):
            self._send(200, "text/yaml; charset=utf-8", clash_yaml().encode("utf-8"))
        else:
            b64 = base64.b64encode(vless_uri().encode("utf-8")) + b"\n"
            self._send(200, "text/plain; charset=utf-8", b64)


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
`
}
