package render

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ylang-ylang/wander-cli/internal/config"
	"github.com/ylang-ylang/wander-cli/internal/module"
)

func TestRenderAllFiveModulesIndependenceAndSynergy(t *testing.T) {
	paths, cfg, _, _ := setupTwoNodeConfig(t)

	// Configure a full 5-module node on us1.
	us := cfg.Nodes["us1"]
	us.Modules = []string{module.Base, module.Security, module.Proxy, module.Monitor, module.Ingress}
	us.ReverseProxy = config.ReverseProxyCaddy // auto-upgrades to haproxy when ingress is enabled!
	us.Base = &config.BaseModuleConfig{SSHDPort: 22}
	us.Ingress = &config.IngressModuleConfig{
		TLSMode:         config.TLSModeSelfSigned,
		XrayUploadBps:   10485760,
		XrayDownloadBps: 20971520,
		FRPS: &config.FRPSConfig{
			Services: []config.FRPServiceConfig{
				{Name: "web", SNI: []string{"web.example.com"}, RemotePort: 18080, Fallback: true},
			},
		},
		DERP: &config.DERPConfig{
			Enabled:  true,
			Hostname: "derp.example.com",
			STUNPort: 3478,
		},
		StaticSites: []config.StaticSiteConfig{
			{Name: "home", Hostnames: []string{"home.example.com"}},
		},
	}
	us.Proxy = &config.ProxyModuleConfig{
		ClientSlots: 1,
		Subscription: &config.SubscriptionConfig{
			Enabled: true,
		},
	}
	us.Security = &config.SecurityModuleConfig{
		Endlessh: &config.EndlesshConfig{
			Enabled: true,
			Ports:   []int{22, 2222}, // 22 must be filtered out automatically!
		},
	}

	// 1. Render all 5 modules together.
	allBundles, err := RenderModules(cfg, paths.ConfigDir, "us1", us.Modules, us.Modules)
	if err != nil {
		t.Fatalf("RenderModules all 5: %v", err)
	}
	if len(allBundles) != 5 {
		t.Fatalf("expected 5 bundles, got %d", len(allBundles))
	}
	byMod := map[string]*ModuleBundle{}
	for _, b := range allBundles {
		byMod[b.Module] = b
	}
	fileText := func(mod, name string) string {
		for _, f := range byMod[mod].Files {
			if f.Name == name {
				return string(f.Content)
			}
		}
		return ""
	}

	// Base firewall aggregates 80, 443, 2222 (TCP) and 3478 (UDP); NOT 7000 because FRPS is loopback with proxy!
	nft := fileText(module.Base, "wander-fw.nft")
	if !strings.Contains(nft, "tcp dport { 80, 443, 2222 } accept") {
		t.Fatalf("unexpected base nft TCP ports:\n%s", nft)
	}
	if !strings.Contains(nft, "udp dport 3478 accept") {
		t.Fatalf("unexpected base nft UDP ports:\n%s", nft)
	}

	// Monitor automatically omits Caddyfile when ingress is enabled.
	if fileText(module.Monitor, "Caddyfile") != "" {
		t.Fatal("monitor should omit Caddyfile when ingress is enabled (HAProxy mode)")
	}

	// Ingress haproxy.cfg includes SNI routing for proxy, frp, derp, monitor, sub, static site, bwlim,
	// plus symmetric proxy-traffic syslog + SNI capture + send-proxy-v2 when monitor is enabled.
	hap := fileText(module.Ingress, "haproxy.cfg")
	for _, want := range []string{
		"log 127.0.0.1:8491 local0 info",
		"tcp-request content set-var(txn.sni) req.ssl_sni",
		"sni=%[var(txn.sni)] up=%U",
		"sni_xray_reality", "filter bwlim-in", "filter bwlim-out",
		"send-proxy-v2",
		"backend frp_web", "backend derp_backend",
		"frontend vm_tls", "frontend sub_tls", "frontend static_home_tls",
		"frontend reality_fallback",
	} {
		if !strings.Contains(hap, want) {
			t.Fatalf("haproxy.cfg missing %q:\n%s", want, hap)
		}
	}

	// Monitor renders symmetric proxy-traffic exporter & scrape job on ANY node when proxy/ingress is enabled.
	monCompose := fileText(module.Monitor, "compose.yaml")
	monScrape := fileText(module.Monitor, "vm-scrape.yml")
	proxyTrafficPy := fileText(module.Monitor, "proxy-traffic-exporter.py")
	if !strings.Contains(monCompose, "wander-mon-proxy-traffic") || !strings.Contains(monScrape, "job_name: proxy-traffic") || proxyTrafficPy == "" {
		t.Fatalf("monitor missing symmetric proxy-traffic wiring")
	}

	// Execute rendered proxy-traffic-exporter.py with real python3 to verify syntax, backend mapping (incl. static_*), and Prometheus output.
	if pyBin, err := exec.LookPath("python3"); err == nil {
		tmpScript := filepath.Join(t.TempDir(), "exporter.py")
		if err := os.WriteFile(tmpScript, []byte(proxyTrafficPy), 0o755); err != nil {
			t.Fatalf("write tmp exporter.py: %v", err)
		}
		pyCheck := `import importlib.util, sys
spec = importlib.util.spec_from_file_location("exp", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
assert mod.service_of_backend("xray_reality") == "xray"
assert mod.service_of_backend("frp_web") == "frp"
assert mod.service_of_backend("derp_backend") == "derp"
assert mod.service_of_backend("vm_tls_loopback") == "monitor"
assert mod.service_of_backend("static_home_tls_loopback") == "static"
s = mod.parse_tlsin_session("1.2.3.4:55555 [30/Dec/2026:10:00:00.100] tls_in static_home_tls_loopback/static_home_tls 1/0/5 4096 -- 1/1/0/0/0 0/0 sni=home.example.com")
assert s is not None and s[4] == 4096
mod.record_tlsin(s, 1700000000.0)
s_up = mod.parse_tlsin_session("1.2.3.4:55556 [30/Dec/2026:10:00:01.100] tls_in static_home_tls_loopback/static_home_tls 1/0/5 1000 -- 1/1/0/0/0 0/0 sni=home.example.com up=2500")
assert s_up is not None and s_up[4] == 3500
mod.record_tlsin(s_up, 1700000001.0)
text = mod.exposition()
assert 'wander_proxy_bytes_total{service="static",email="unknown",src_ip="1.2.3.4",sni="home.example.com",instance="us1"} 7596' in text, text
# Monotonic pinning: other bucket must never decrease across scrapes
mod.DST_TOP = 2
for i, b in enumerate((10, 20, 30)):
    mod.remember_xray("9.9.9.9", 40000 + i, 1700000002.0, "u", f"d{i}.example")
    mod.record_tlsin(("9.9.9.9", 40000 + i, 1700000002.0, "xray_reality", b, "relay.example"), 1700000002.0)
t1 = mod.exposition()
assert 'dst="other"' in t1 and '} 10\n' in t1, t1
mod.remember_xray("9.9.9.9", 40099, 1700000003.0, "u", "d0.example")
mod.record_tlsin(("9.9.9.9", 40099, 1700000003.0, "xray_reality", 500, "relay.example"), 1700000003.0)
t2 = mod.exposition()
assert 'dst="other"' in t2 and '} 510\n' in t2, t2
print("OK")
`
		out, err := exec.Command(pyBin, "-c", pyCheck, tmpScript).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "OK") {
			t.Fatalf("rendered proxy-traffic-exporter.py python3 check failed: err=%v out=%s", err, string(out))
		}
	}
	// FRPS binds 127.0.0.1 (frp-over-xray), enforces TLS, uses token file.
	frps := fileText(module.Ingress, "frps.toml")
	if !strings.Contains(frps, `bindAddr = "127.0.0.1"`) || !strings.Contains(frps, "transport.tls.force = true") {
		t.Fatalf("unexpected frps.toml:\n%s", frps)
	}
	// Renew script uses in-place write and kill -USR2 1 (never docker kill).
	renew := fileText(module.Ingress, "renew-tls.sh")
	if !strings.Contains(renew, "kill -USR2 1") || strings.Contains(renew, "docker kill") {
		t.Fatalf("renew-tls.sh must use kill -USR2 1 and never docker kill")
	}

	// Proxy binds loopback 127.0.0.1:10443 with ingress enabled, whole-dir bind mount, zero anonymous volumes.
	var xrayCfg map[string]any
	if err := json.Unmarshal([]byte(fileText(module.Proxy, "xray/config.json")), &xrayCfg); err != nil {
		t.Fatalf("invalid xray/config.json: %v", err)
	}
	inbounds := xrayCfg["inbounds"].([]any)
	inb0 := inbounds[0].(map[string]any)
	if inb0["listen"] != "127.0.0.1" || int(inb0["port"].(float64)) != config.DefaultXrayInternalPort {
		t.Fatalf("proxy with ingress expected listen 127.0.0.1:%d, got %v:%v", config.DefaultXrayInternalPort, inb0["listen"], inb0["port"])
	}
	streamSettings := inb0["streamSettings"].(map[string]any)
	sockopt, ok := streamSettings["sockopt"].(map[string]any)
	if !ok || sockopt["acceptProxyProtocol"] != true {
		t.Fatalf("proxy with ingress+monitor expected acceptProxyProtocol=true, got %#v", streamSettings["sockopt"])
	}
	proxyCompose := fileText(module.Proxy, "compose.yaml")
	if !strings.Contains(proxyCompose, "./xray:/etc/xray:ro") || !strings.Contains(proxyCompose, "./logs:/var/log/xray") {
		t.Fatalf("proxy compose missing whole-dir bind mounts:\n%s", proxyCompose)
	}

	// Security: CrowdSec uses /var/log:/var/log/host:ro, 30s wget healthcheck, DISABLE_COLLECTIONS, Endlessh avoids port 22.
	secCompose := fileText(module.Security, "compose.yaml")
	for _, want := range []string{
		"/var/log:/var/log/host:ro",
		"127.0.0.1:8081:8080",
		"http://127.0.0.1:8080/health",
		"DISABLE_COLLECTIONS",
		"0.0.0.0:2222:2222/tcp",
	} {
		if !strings.Contains(secCompose, want) {
			t.Fatalf("security compose missing %q:\n%s", want, secCompose)
		}
	}
	if strings.Contains(secCompose, "0.0.0.0:22:22") {
		t.Fatalf("endlessh MUST NOT bind host sshd_port 22:\n%s", secCompose)
	}
	applySec := fileText(module.Security, "apply-security.sh")
	if !strings.Contains(applySec, "systemctl disable --now crowdsec.service") {
		t.Fatal("apply-security.sh must disable legacy host crowdsec.service")
	}

	// 2. Standalone proxy (WITHOUT ingress) listens directly on 0.0.0.0:443!
	soloProxy, err := RenderProxyModule(cfg, paths.ConfigDir, "us1", []string{module.Proxy})
	if err != nil {
		t.Fatalf("RenderProxyModule standalone: %v", err)
	}
	for _, f := range soloProxy.Files {
		if f.Name == "xray/config.json" {
			var soloCfg map[string]any
			if err := json.Unmarshal(f.Content, &soloCfg); err != nil {
				t.Fatalf("unmarshal standalone xray config: %v", err)
			}
			sInb := soloCfg["inbounds"].([]any)[0].(map[string]any)
			if sInb["listen"] != "0.0.0.0" || int(sInb["port"].(float64)) != 443 {
				t.Fatalf("standalone proxy expected 0.0.0.0:443, got %v:%v", sInb["listen"], sInb["port"])
			}
			sStream := sInb["streamSettings"].(map[string]any)
			if _, hasSock := sStream["sockopt"]; hasSock {
				t.Fatalf("standalone proxy must not enable acceptProxyProtocol without ingress+monitor")
			}
		}
	}

	// 3. WriteModuleBundle writes nested paths with strict 0600 permissions on secret files.
	outDir := filepath.Join(t.TempDir(), "proxy-out")
	if _, err := WriteModuleBundle(soloProxy, outDir); err != nil {
		t.Fatalf("WriteModuleBundle proxy: %v", err)
	}
	info, err := os.Stat(filepath.Join(outDir, "xray", "config.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("xray/config.json perm = %o (err=%v), want 0600", info.Mode().Perm(), err)
	}
}
