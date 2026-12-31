package render

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ylang-ylang/wander-cli/internal/config"
)

func setupTwoNodeConfig(t *testing.T) (config.Paths, *config.Config, *config.NodeSecrets, *config.NodeSecrets) {
	t.Helper()
	tmp := t.TempDir()
	paths, err := config.ResolvePaths(tmp)
	if err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}
	cfg, err := config.Init(paths, "example.com", "zone-1", "", false)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	us := &config.NodeConfig{
		Type:         config.NodeTypeVPS,
		Host:         "203.0.113.10",
		Provider:     "cloudco",
		Location:     "Los Angeles",
		QuotaGiB:     500,
		ResetDay:     27,
		ReverseProxy: config.ReverseProxyCaddy,
	}
	if err := us.ApplyDefaults("us1", cfg.BaseDomain); err != nil {
		t.Fatalf("ApplyDefaults us1: %v", err)
	}
	eu := &config.NodeConfig{
		Type:         config.NodeTypeVPS,
		Host:         "198.51.100.20",
		Provider:     "eurocloud",
		Location:     "Frankfurt",
		QuotaGiB:     1000,
		ResetDay:     1,
		ReverseProxy: config.ReverseProxyNone,
	}
	if err := eu.ApplyDefaults("eu1", cfg.BaseDomain); err != nil {
		t.Fatalf("ApplyDefaults eu1: %v", err)
	}
	cfg.Nodes["us1"] = us
	cfg.Nodes["eu1"] = eu
	if err := cfg.Save(paths.ConfigFile); err != nil {
		t.Fatalf("Save: %v", err)
	}
	_, secUS, _, err := config.MintNodeSecrets(paths.ConfigDir, "us1", false)
	if err != nil {
		t.Fatalf("MintNodeSecrets us1: %v", err)
	}
	_, secEU, _, err := config.MintNodeSecrets(paths.ConfigDir, "eu1", false)
	if err != nil {
		t.Fatalf("MintNodeSecrets eu1: %v", err)
	}
	return paths, cfg, secUS, secEU
}

func TestRenderNodeBundlesSymmetricPeersAndPermissions(t *testing.T) {
	paths, cfg, secUS, secEU := setupTwoNodeConfig(t)

	usBundle, err := RenderNode(cfg, paths.ConfigDir, "us1")
	if err != nil {
		t.Fatalf("RenderNode us1: %v", err)
	}
	euBundle, err := RenderNode(cfg, paths.ConfigDir, "eu1")
	if err != nil {
		t.Fatalf("RenderNode eu1: %v", err)
	}

	outUS := filepath.Join(t.TempDir(), "us1")
	if _, err := WriteBundle(usBundle, outUS); err != nil {
		t.Fatalf("WriteBundle us1: %v", err)
	}
	outEU := filepath.Join(t.TempDir(), "eu1")
	if _, err := WriteBundle(euBundle, outEU); err != nil {
		t.Fatalf("WriteBundle eu1: %v", err)
	}

	// Verify Caddyfile rendered for caddy mode and omitted for none mode.
	if _, err := os.Stat(filepath.Join(outUS, "Caddyfile")); err != nil {
		t.Fatalf("expected Caddyfile for us1: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outEU, "Caddyfile")); !os.IsNotExist(err) {
		t.Fatalf("expected no Caddyfile for eu1 (reverse_proxy=none), got err=%v", err)
	}

	// Verify 0600 permissions on secret env files.
	for _, dir := range []string{outUS, outEU} {
		dirInfo, err := os.Stat(dir)
		if err != nil || dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("bundle dir %s perm = %o (err=%v), want 0700", dir, dirInfo.Mode().Perm(), err)
		}
		for _, secName := range []string{"vm.env", "dashboard.env"} {
			info, err := os.Stat(filepath.Join(dir, secName))
			if err != nil {
				t.Fatalf("stat %s: %v", secName, err)
			}
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Fatalf("%s perm = %o, want 0600", secName, perm)
			}
		}
		// Ensure compose.yaml never contains plaintext passwords.
		compBytes, err := os.ReadFile(filepath.Join(dir, "compose.yaml"))
		if err != nil {
			t.Fatalf("read compose.yaml: %v", err)
		}
		comp := string(compBytes)
		if strings.Contains(comp, secUS.Password) || strings.Contains(comp, secEU.Password) {
			t.Fatalf("compose.yaml in %s leaked plaintext password", dir)
		}
	}

	// Verify symmetric DASH_SOURCES across us1 and eu1 with per-node Basic Auth creds.
	parseDashSources := func(dir string) []dashSource {
		raw, err := os.ReadFile(filepath.Join(dir, "dashboard.env"))
		if err != nil {
			t.Fatalf("read dashboard.env: %v", err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "DASH_SOURCES=") {
				var sources []dashSource
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "DASH_SOURCES=")), &sources); err != nil {
					t.Fatalf("unmarshal DASH_SOURCES: %v", err)
				}
				return sources
			}
		}
		t.Fatalf("DASH_SOURCES missing in %s/dashboard.env", dir)
		return nil
	}

	usSources := parseDashSources(outUS)
	euSources := parseDashSources(outEU)
	if len(usSources) != 2 || len(euSources) != 2 {
		t.Fatalf("expected 2 symmetric sources on both nodes, got us=%d eu=%d", len(usSources), len(euSources))
	}
	// Sorted order: eu1 then us1.
	if usSources[0].Name != "eu1" || usSources[0].URL != "https://mon.eu1.example.com" || usSources[0].Password != secEU.Password {
		t.Fatalf("unexpected us1 peer source[0]: %+v", usSources[0])
	}
	if usSources[1].Name != "us1" || usSources[1].URL != "http://127.0.0.1:8428" || usSources[1].Password != secUS.Password {
		t.Fatalf("unexpected us1 self source[1]: %+v", usSources[1])
	}
	if euSources[0].Name != "eu1" || euSources[0].URL != "http://127.0.0.1:8428" || euSources[0].Password != secEU.Password {
		t.Fatalf("unexpected eu1 self source[0]: %+v", euSources[0])
	}
	if euSources[1].Name != "us1" || euSources[1].URL != "https://mon.us1.example.com" || euSources[1].Password != secUS.Password {
		t.Fatalf("unexpected eu1 peer source[1]: %+v", euSources[1])
	}
}

func TestRenderedGateAndTrafficExporterWithRealPython3(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}

	paths, cfg, secUS, _ := setupTwoNodeConfig(t)
	bundle, err := RenderNode(cfg, paths.ConfigDir, "us1")
	if err != nil {
		t.Fatalf("RenderNode: %v", err)
	}
	outDir := filepath.Join(t.TempDir(), "bundle")
	if _, err := WriteBundle(bundle, outDir); err != nil {
		t.Fatalf("WriteBundle: %v", err)
	}

	// Execute real python3 against rendered gate.py to test:
	// 1. /register (GET/POST/subpath) ALWAYS returns 404 before and after bootstrap
	// 2. bootstrap_default_admin() writes 0600 initial-admin-password.txt (24-char pass) & 0600 users.json
	// 3. stdout/stderr contain ZERO plaintext password
	// 4. unauthenticated GET / serves Bitwarden-friendly login form
	// 5. POST /login returns single-hop 302 Location: /dashboard/ with Set-Cookie
	// 6. GET /metrics enforces Basic Auth and returns 200 with cycle metrics
	stateDir := filepath.Join(t.TempDir(), "gate-state")
	pyTest := `
import base64, importlib.util, io, os, stat, sys
from contextlib import redirect_stdout
from pathlib import Path
from urllib.parse import urlencode

spec = importlib.util.spec_from_file_location("gate", sys.argv[1])
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)

# /register must return 404 even before users.json exists.
for method, path in [("GET", "/register"), ("POST", "/register"), ("GET", "/register/setup")]:
    status, _, _ = gate.route(method, path, {})
    assert status == 404, f"{method} {path} returned {status}, want 404"

# Run startup bootstrap and capture logs to ensure zero plaintext secret logging.
buf = io.StringIO()
with redirect_stdout(buf):
    gate.load_users()
    bootstrapped = gate.bootstrap_default_admin()
assert bootstrapped is True, "expected bootstrap_default_admin() to seed default admin"
logs = buf.getvalue()

creds_path = Path(gate.USERS_FILE).with_name("initial-admin-password.txt")
users_path = Path(gate.USERS_FILE)
assert creds_path.exists() and users_path.exists()
assert stat.S_IMODE(creds_path.stat().st_mode) == 0o600
assert stat.S_IMODE(users_path.stat().st_mode) == 0o600

creds = dict(line.split("=", 1) for line in creds_path.read_text().strip().splitlines())
username, password = creds["username"], creds["password"]
assert username == "admin"
assert len(password) == 24, f"expected 24-char password, got {len(password)}"
assert password not in logs, "plaintext password leaked into logs!"

# Second bootstrap must be a no-op.
assert gate.bootstrap_default_admin() is False

# /register still 404 after bootstrap.
status, _, _ = gate.route("GET", "/register", {})
assert status == 404

# Unauthenticated GET / serves Bitwarden-friendly login form.
status, _, body = gate.route("GET", "/", {})
html_text = body.decode("utf-8")
assert status == 200
assert 'id="login-form"' in html_text
assert 'autocomplete="username"' in html_text
assert 'autocomplete="current-password"' in html_text

# POST /login issues single-hop 302 to /dashboard/.
form = urlencode({"username": username, "password": password, "next": "/"}).encode("utf-8")
status, hdrs, _ = gate.route("POST", "/login", {}, form)
assert status == 302, f"login returned {status}"
assert hdrs.get("Location") == "/dashboard/", f"Location={hdrs.get('Location')}"
assert "vm_session=" in hdrs.get("Set-Cookie", "")

# /metrics enforces Basic Auth.
status, _, _ = gate.route("GET", "/metrics", {})
assert status == 401
auth_val = "Basic " + base64.b64encode(f"{os.environ['VM_AUTH_USER']}:{os.environ['VM_AUTH_PASS']}".encode()).decode()
status, _, body = gate.route("GET", "/metrics", {"Authorization": auth_val})
assert status == 200
metrics_txt = body.decode("utf-8")
assert "vps_traffic_cycle_period_start_seconds" in metrics_txt
assert "vps_traffic_cycle_period_end_seconds" in metrics_txt
print("GATE_OK")
`
	cmd := exec.Command("python3", "-c", pyTest, filepath.Join(outDir, "gate.py"))
	cmd.Env = append(os.Environ(),
		"VM_GATE_USERS_FILE="+filepath.Join(stateDir, "users.json"),
		"VM_AUTH_USER="+secUS.Username,
		"VM_AUTH_PASS="+secUS.Password,
	)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "GATE_OK") {
		t.Fatalf("gate.py python3 verification failed: err=%v output=%s", err, string(out))
	}

	// Execute real python3 against rendered traffic-exporter.py with synthetic /proc files.
	fakeProc := t.TempDir()
	routeFile := filepath.Join(fakeProc, "route")
	netDevFile := filepath.Join(fakeProc, "dev")
	if err := os.WriteFile(routeFile, []byte("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\neth0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\n"), 0o644); err != nil {
		t.Fatalf("write fake route: %v", err)
	}
	if err := os.WriteFile(netDevFile, []byte("Inter-|   Receive |  Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n  eth0: 1000000 100 0 0 0 0 0 0 2000000 100 0 0 0 0 0 0\n"), 0o644); err != nil {
		t.Fatalf("write fake dev: %v", err)
	}
	expTest := `
import importlib.util, sys
from pathlib import Path

spec = importlib.util.spec_from_file_location("exporter", sys.argv[1])
exp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(exp)

body1 = exp.metrics_body(1760000000.0).decode("utf-8")
for metric in [
    "vps_plan_info{",
    "vps_plan_traffic_quota_bytes{",
    "vps_plan_traffic_reset_day{",
    "vps_traffic_cycle_period_start_seconds{",
    "vps_traffic_cycle_period_end_seconds{",
    "vps_traffic_cycle_used_bytes{",
]:
    assert metric in body1, f"missing {metric} in:\n{body1}"
assert 'vps_plan_traffic_reset_day{instance="us1"} 27' in body1
assert 'vps_traffic_cycle_used_bytes{instance="us1"} 0' in body1

# Advance /proc/net/dev counters and verify delta accumulates.
Path(exp.PROC_NET_DEV).write_text(
    "Inter-|   Receive |  Transmit\n face |bytes\n  eth0: 1500000 100 0 0 0 0 0 0 2700000 100 0 0 0 0 0 0\n"
)
body2 = exp.metrics_body(1760000060.0).decode("utf-8")
assert 'vps_traffic_cycle_used_bytes{instance="us1"} 1200000' in body2, f"unexpected delta:\n{body2}"
print("EXPORTER_OK")
`
	expCmd := exec.Command("python3", "-c", expTest, filepath.Join(outDir, "traffic-exporter.py"))
	expCmd.Env = append(os.Environ(),
		"TRAFFIC_EXPORTER_STATE_FILE="+filepath.Join(fakeProc, "state.json"),
		"TRAFFIC_EXPORTER_PROC_ROUTE="+routeFile,
		"TRAFFIC_EXPORTER_PROC_NET_DEV="+netDevFile,
		"VM_UPSTREAM=http://127.0.0.1:1", // unreachable VM forces /proc/net/dev fallback
	)
	expOut, err := expCmd.CombinedOutput()
	if err != nil || !strings.Contains(string(expOut), "EXPORTER_OK") {
		t.Fatalf("traffic-exporter.py python3 verification failed: err=%v output=%s", err, string(expOut))
	}
}

func TestRenderNodeAutoGeneratesZeroCredentialDNSManifest(t *testing.T) {
	paths, cfg, _, _ := setupTwoNodeConfig(t)

	// Add ingress static site, DERP, FRP SNI and proxy subscription on us1 to verify full auto-discovery.
	cfg.Nodes["us1"].Ingress = &config.IngressModuleConfig{
		StaticSites: []config.StaticSiteConfig{{Name: "landing", Hostnames: []string{"www.example.com"}}},
		DERP:        &config.DERPConfig{Enabled: true, Hostname: "derp.us1.example.com"},
		FRPS: &config.FRPSConfig{
			Services: []config.FRPServiceConfig{{Name: "git", SNI: []string{"git.us1.example.com"}, RemotePort: 18443}},
		},
	}
	cfg.Nodes["us1"].Proxy = &config.ProxyModuleConfig{
		Subscription: &config.SubscriptionConfig{Enabled: true},
	}
	cfg.DNS.Resolvers = "https://cloudflare-dns.com/dns-query,https://dns.google/resolve"

	bundle, err := RenderNode(cfg, paths.ConfigDir, "us1")
	if err != nil {
		t.Fatalf("RenderNode: %v", err)
	}
	outDir := filepath.Join(t.TempDir(), "auto-dns")
	if _, err := WriteBundle(bundle, outDir); err != nil {
		t.Fatalf("WriteBundle: %v", err)
	}

	envRaw, err := os.ReadFile(filepath.Join(outDir, "dashboard.env"))
	if err != nil {
		t.Fatal(err)
	}
	envText := string(envRaw)
	if strings.Contains(envText, "CF_DNS_") {
		t.Fatalf("dashboard.env must not contain Cloudflare API vars:\n%s", envText)
	}
	for _, want := range []string{
		"DNS_MANIFEST_FILE=/etc/dashboard/dns/manifest.json",
		"DNS_RESOLVER_URLS=https://cloudflare-dns.com/dns-query,https://dns.google/resolve",
	} {
		if !strings.Contains(envText, want) {
			t.Fatalf("dashboard.env missing %q:\n%s", want, envText)
		}
	}

	compRaw, err := os.ReadFile(filepath.Join(outDir, "compose.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(compRaw), "- ./dns:/etc/dashboard/dns:ro") {
		t.Fatalf("compose.yaml missing directory mount ./dns:/etc/dashboard/dns:ro:\n%s", string(compRaw))
	}

	dnsDirInfo, err := os.Stat(filepath.Join(outDir, "dns"))
	if err != nil || !dnsDirInfo.IsDir() || dnsDirInfo.Mode().Perm() != 0o755 {
		t.Fatalf("dns dir stat err=%v mode=%o, want 0755 dir", err, dnsDirInfo.Mode().Perm())
	}
	manifestBytes, err := os.ReadFile(filepath.Join(outDir, "dns", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m dnsManifest
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		t.Fatalf("unmarshal manifest.json: %v", err)
	}
	if len(m.Zones) != 1 || m.Zones[0] != "example.com" {
		t.Fatalf("unexpected zones: %+v", m.Zones)
	}
	if m.Nodes["203.0.113.10"].Label != "Los Angeles" || m.Nodes["198.51.100.20"].Label != "Frankfurt" {
		t.Fatalf("unexpected nodes: %+v", m.Nodes)
	}
	domains := make(map[string]dnsManifestEntry, len(m.Entries))
	for _, e := range m.Entries {
		domains[e.Domain] = e
	}
	for _, wantDom := range []string{
		"mon.us1.example.com",
		"mon.eu1.example.com",
		"www.example.com",
		"derp.us1.example.com",
		"git.us1.example.com",
		"sub.us1.example.com",
	} {
		if _, ok := domains[wantDom]; !ok {
			t.Fatalf("manifest.json missing auto-discovered domain %q (got %+v)", wantDom, domains)
		}
	}
}
