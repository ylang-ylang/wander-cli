package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitNodeLifecycleAndSecretPermissions(t *testing.T) {
	tmp := t.TempDir()
	paths, err := ResolvePaths(tmp)
	if err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}

	cfg, err := Init(paths, "example.com", "zone-123", "", false)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	if cfg.BaseDomain != "example.com" || cfg.DNS.ZoneID != "zone-123" {
		t.Fatalf("unexpected init config: %+v", cfg)
	}

	// Second init without force must fail.
	if _, err := Init(paths, "example.com", "", "", false); err == nil {
		t.Fatal("expected second Init without --force to fail")
	}

	// Verify secrets/ dir is 0700.
	secInfo, err := os.Stat(paths.SecretsDir)
	if err != nil {
		t.Fatalf("stat secrets dir: %v", err)
	}
	if perm := secInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("secrets dir perm = %o, want 0700", perm)
	}

	// Add two nodes with auto-derived domains and minted 0600 secrets.
	n1 := &NodeConfig{
		Type:     NodeTypeVPS,
		Host:     "203.0.113.10",
		Provider: "cloudco",
		Location: "Los Angeles",
		QuotaGiB: 500,
		ResetDay: 27,
	}
	if err := n1.ApplyDefaults("us1", cfg.BaseDomain); err != nil {
		t.Fatalf("ApplyDefaults us1: %v", err)
	}
	if err := n1.Validate("us1"); err != nil {
		t.Fatalf("Validate us1: %v", err)
	}
	if n1.Domain != "mon.us1.example.com" {
		t.Fatalf("auto-derived domain = %q, want mon.us1.example.com", n1.Domain)
	}
	if n1.PublicIP != "203.0.113.10" {
		t.Fatalf("auto-inferred public_ip = %q, want 203.0.113.10", n1.PublicIP)
	}

	n2 := &NodeConfig{
		Type:         NodeTypeVPS,
		Host:         "eu1.example.net",
		PublicIP:     "198.51.100.20",
		QuotaGiB:     1000,
		ResetDay:     1,
		ReverseProxy: ReverseProxyNone,
	}
	if err := n2.ApplyDefaults("eu1", cfg.BaseDomain); err != nil {
		t.Fatalf("ApplyDefaults eu1: %v", err)
	}
	if err := n2.Validate("eu1"); err != nil {
		t.Fatalf("Validate eu1: %v", err)
	}

	secPath1, sec1, minted1, err := MintNodeSecrets(paths.ConfigDir, "us1", false)
	if err != nil || !minted1 {
		t.Fatalf("MintNodeSecrets us1: minted=%v err=%v", minted1, err)
	}
	if len(sec1.Password) < 32 || len(sec1.GateSecret) != 64 {
		t.Fatalf("unexpected secret lengths: pass=%d gate=%d", len(sec1.Password), len(sec1.GateSecret))
	}
	info, err := os.Stat(secPath1)
	if err != nil {
		t.Fatalf("stat secret file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("secret file perm = %o, want 0600", perm)
	}

	// Re-minting without overwrite preserves existing credentials.
	_, sec1Again, mintedAgain, err := MintNodeSecrets(paths.ConfigDir, "us1", false)
	if err != nil || mintedAgain {
		t.Fatalf("second MintNodeSecrets should reuse existing: minted=%v err=%v", mintedAgain, err)
	}
	if sec1Again.Password != sec1.Password {
		t.Fatal("password changed unexpectedly without overwrite")
	}

	if _, _, _, err := MintNodeSecrets(paths.ConfigDir, "eu1", false); err != nil {
		t.Fatalf("MintNodeSecrets eu1: %v", err)
	}

	cfg.Nodes["us1"] = n1
	cfg.Nodes["eu1"] = n2
	if err := cfg.Save(paths.ConfigFile); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// Ensure wander.toml contains ZERO secrets.
	rawTOML, err := os.ReadFile(paths.ConfigFile)
	if err != nil {
		t.Fatalf("read wander.toml: %v", err)
	}
	if strings.Contains(string(rawTOML), sec1.Password) || strings.Contains(string(rawTOML), sec1.GateSecret) {
		t.Fatal("wander.toml leaked node secrets")
	}

	// Reload and verify round-trip and auto peers.
	reloaded, err := Load(paths.ConfigFile)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	peersUS1, err := reloaded.ResolvePeers("us1")
	if err != nil {
		t.Fatalf("ResolvePeers us1: %v", err)
	}
	if len(peersUS1) != 1 || peersUS1[0] != "eu1" {
		t.Fatalf("peers(us1) = %v, want [eu1]", peersUS1)
	}
	peersEU1, err := reloaded.ResolvePeers("eu1")
	if err != nil {
		t.Fatalf("ResolvePeers eu1: %v", err)
	}
	if len(peersEU1) != 1 || peersEU1[0] != "us1" {
		t.Fatalf("peers(eu1) = %v, want [us1]", peersEU1)
	}

	// Remove secrets cleanly.
	if err := RemoveNodeSecrets(paths.ConfigDir, "us1"); err != nil {
		t.Fatalf("RemoveNodeSecrets: %v", err)
	}
	if _, err := os.Stat(filepath.Join(paths.SecretsDir, "us1.basic.json")); !os.IsNotExist(err) {
		t.Fatalf("expected us1.basic.json to be deleted, stat err=%v", err)
	}
}

func TestValidationRejectsBadInputs(t *testing.T) {
	if err := ValidateNodeName("all"); err == nil {
		t.Fatal("expected reserved name 'all' to fail")
	}
	if err := ValidateNodeName("../escape"); err == nil {
		t.Fatal("expected traversal node name to fail")
	}
	badReset := &NodeConfig{
		Type:         NodeTypeVPS,
		Host:         "203.0.113.10",
		SSHUser:      "root",
		SSHPort:      22,
		Domain:       "mon.bad.example.com",
		ResetDay:     31,
		ReverseProxy: ReverseProxyCaddy,
	}
	if err := badReset.Validate("bad"); err == nil {
		t.Fatal("expected reset_day=31 to fail validation")
	}
	badProxy := *badReset
	badProxy.ResetDay = 15
	badProxy.ReverseProxy = "nginx"
	if err := badProxy.Validate("bad"); err == nil {
		t.Fatal("expected unsupported reverse_proxy to fail validation")
	}
}

func TestIndependentModulesConfigAndPortAggregation(t *testing.T) {
	tmp := t.TempDir()
	paths, _ := ResolvePaths(tmp)
	cfg, err := Init(paths, "example.com", "", "", false)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}

	// 1. Solo base node: does not require domain, only opens sshd_port (no 80/443).
	soloBase := &NodeConfig{
		Type:    NodeTypeVPS,
		Host:    "203.0.113.11",
		SSHPort: 2221,
		Modules: []string{"base"},
		Base: &BaseModuleConfig{
			SSHDPort:        22,
			WatchdogSeconds: 180,
			JournalMaxUse:   "100M",
		},
	}
	if err := soloBase.ApplyDefaults("b1", ""); err != nil {
		t.Fatalf("ApplyDefaults soloBase: %v", err)
	}
	if err := soloBase.Validate("b1"); err != nil {
		t.Fatalf("Validate soloBase: %v", err)
	}
	tcp, udp := soloBase.AggregateFirewallPorts([]string{"base"})
	if len(tcp) != 0 || len(udp) != 0 {
		t.Fatalf("solo base should not open extra ports, got tcp=%v udp=%v", tcp, udp)
	}

	// 2. Combined base + monitor (caddy): base auto-aggregates 80 and 443.
	combo := &NodeConfig{
		Type:         NodeTypeVPS,
		Host:         "203.0.113.12",
		ReverseProxy: ReverseProxyCaddy,
		Modules:      []string{"monitor", "base"},
		Base: &BaseModuleConfig{
			AllowedTCPPorts: []int{8443},
			AllowedUDPPorts: []int{443},
		},
	}
	if err := combo.ApplyDefaults("c1", cfg.BaseDomain); err != nil {
		t.Fatalf("ApplyDefaults combo: %v", err)
	}
	if err := combo.Validate("c1"); err != nil {
		t.Fatalf("Validate combo: %v", err)
	}
	tcp, udp = combo.AggregateFirewallPorts(combo.Modules)
	if len(tcp) != 3 || tcp[0] != 80 || tcp[1] != 443 || tcp[2] != 8443 {
		t.Fatalf("combo caddy tcp ports = %v, want [80 443 8443]", tcp)
	}
	if len(udp) != 1 || udp[0] != 443 {
		t.Fatalf("combo caddy udp ports = %v, want [443]", udp)
	}

	// 3. Combined base + monitor (reverse_proxy=none): monitor declares zero public ports.
	comboNone := *combo
	comboNone.ReverseProxy = ReverseProxyNone
	comboNone.Base = nil
	tcp, udp = comboNone.AggregateFirewallPorts([]string{"base", "monitor"})
	if len(tcp) != 0 || len(udp) != 0 {
		t.Fatalf("combo reverse_proxy=none should open zero extra ports, got tcp=%v udp=%v", tcp, udp)
	}

	// 4. TOML round-trip preserves modules and [nodes.<name>.base].
	cfg.Nodes["b1"] = soloBase
	cfg.Nodes["c1"] = combo
	if err := cfg.Save(paths.ConfigFile); err != nil {
		t.Fatalf("Save: %v", err)
	}
	reloaded, err := Load(paths.ConfigFile)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(reloaded.Nodes["b1"].Modules) != 1 || reloaded.Nodes["b1"].Modules[0] != "base" {
		t.Fatalf("reloaded b1 modules = %v, want [base]", reloaded.Nodes["b1"].Modules)
	}
	if reloaded.Nodes["b1"].EffectiveBaseConfig().SSHDPort != 22 {
		t.Fatalf("reloaded b1 sshd_port = %d, want 22", reloaded.Nodes["b1"].EffectiveBaseConfig().SSHDPort)
	}
	if len(reloaded.Nodes["c1"].Modules) != 2 || reloaded.Nodes["c1"].Modules[0] != "base" || reloaded.Nodes["c1"].Modules[1] != "monitor" {
		t.Fatalf("reloaded c1 modules = %v, want [base monitor]", reloaded.Nodes["c1"].Modules)
	}
}

func TestPhase2ModulesConfigSecretsPortAggregationAndEndlesshSafety(t *testing.T) {
	tmp := t.TempDir()
	paths, _ := ResolvePaths(tmp)
	cfg, err := Init(paths, "example.com", "", "", false)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}

	// Full 5-module node:
	// - sshd_port=22
	// - endlessh specifies [22, 2222, 2200] -> must auto-filter out 22!
	// - ingress has FRPS (auto-loopback because proxy is enabled -> port 7000 NOT opened publicly!)
	//   + DERP STUN UDP 3478 + static site
	// - monitor has reverse_proxy="caddy" -> auto-upgrades to "haproxy" when ingress is enabled!
	n := &NodeConfig{
		Type:         NodeTypeVPS,
		Host:         "203.0.113.50",
		SSHPort:      2221,
		ReverseProxy: ReverseProxyCaddy,
		Modules:      []string{"base", "ingress", "proxy", "security", "monitor"},
		Base:         &BaseModuleConfig{SSHDPort: 22},
		Ingress: &IngressModuleConfig{
			TLSMode: TLSModeSelfSigned,
			FRPS: &FRPSConfig{
				Services: []FRPServiceConfig{
					{Name: "app", SNI: []string{"app.example.com"}, RemotePort: 18080},
				},
			},
			DERP: &DERPConfig{
				Enabled:  true,
				Hostname: "derp.example.com",
				STUNPort: 3478,
			},
			StaticSites: []StaticSiteConfig{
				{Name: "landing", Hostnames: []string{"www.example.com"}},
			},
		},
		Proxy: &ProxyModuleConfig{
			ClientSlots: 2,
			Subscription: &SubscriptionConfig{
				Enabled: true,
			},
		},
		Security: &SecurityModuleConfig{
			Endlessh: &EndlesshConfig{
				Enabled: true,
				Ports:   []int{22, 2222, 2200},
			},
		},
	}
	if err := n.ApplyDefaults("full5", cfg.BaseDomain); err != nil {
		t.Fatalf("ApplyDefaults: %v", err)
	}
	if err := n.Validate("full5"); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	// 1. Endlessh auto-filtered out sshd_port (22) and added crowdsecurity/endlessh collection.
	secCfg := n.EffectiveSecurityConfig()
	if len(secCfg.Endlessh.Ports) != 2 || secCfg.Endlessh.Ports[0] != 2200 || secCfg.Endlessh.Ports[1] != 2222 {
		t.Fatalf("endlessh ports = %v, want [2200 2222] (22 must be filtered)", secCfg.Endlessh.Ports)
	}
	hasEndlesshCol := false
	for _, c := range secCfg.Collections {
		if c == "crowdsecurity/endlessh" {
			hasEndlesshCol = true
		}
	}
	if !hasEndlesshCol {
		t.Fatalf("expected crowdsecurity/endlessh in collections: %v", secCfg.Collections)
	}
	if len(secCfg.DisableCollections) == 0 {
		t.Fatal("expected default DISABLE_COLLECTIONS to drop retired HTTP collections")
	}

	// 2. FRPS defaults to loopback when proxy is enabled; EffectiveReverseProxy upgrades to haproxy.
	inCfg := n.EffectiveIngressConfig(n.Modules)
	if inCfg.FRPS == nil || inCfg.FRPS.BindLoopback == nil || !*inCfg.FRPS.BindLoopback {
		t.Fatalf("expected FRPS BindLoopback=true when proxy is enabled")
	}
	if got := n.EffectiveReverseProxy(n.Modules); got != ReverseProxyHAProxy {
		t.Fatalf("EffectiveReverseProxy with ingress = %q, want haproxy", got)
	}
	if got := n.EffectiveReverseProxy([]string{"monitor"}); got != ReverseProxyCaddy {
		t.Fatalf("EffectiveReverseProxy solo monitor = %q, want caddy", got)
	}

	// 3. Port aggregation across all 5 modules: TCP [80, 443, 2200, 2222] (NO 7000 since FRPS loopback!), UDP [3478].
	tcp, udp := n.AggregateFirewallPorts(n.Modules)
	wantTCP := []int{80, 443, 2200, 2222}
	if len(tcp) != len(wantTCP) {
		t.Fatalf("tcp ports = %v, want %v", tcp, wantTCP)
	}
	for i := range wantTCP {
		if tcp[i] != wantTCP[i] {
			t.Fatalf("tcp[%d] = %d, want %d (all=%v)", i, tcp[i], wantTCP[i], tcp)
		}
	}
	if len(udp) != 1 || udp[0] != 3478 {
		t.Fatalf("udp ports = %v, want [3478]", udp)
	}

	// 4. Without proxy, FRPS binds publicly -> 7000 included in TCP ports.
	tcpNoProxy, _ := n.AggregateFirewallPorts([]string{"base", "ingress"})
	found7000 := false
	for _, p := range tcpNoProxy {
		if p == 7000 {
			found7000 = true
		}
	}
	if !found7000 {
		t.Fatalf("expected FRPS port 7000 open when proxy is not enabled, got %v", tcpNoProxy)
	}

	// 5. Proxy & Ingress secret auto-minting (0600, X25519 keypair, UUIDv4, slots, FRPS token).
	pPath, pSec, minted, err := EnsureProxySecrets(paths.ConfigDir, "full5", 2)
	if err != nil || !minted {
		t.Fatalf("EnsureProxySecrets: minted=%v err=%v", minted, err)
	}
	if len(pSec.RealityPrivateKey) < 40 || len(pSec.RealityPublicKey) < 40 || len(pSec.RealityShortID) != 8 || len(pSec.SlotUUIDs) != 2 {
		t.Fatalf("unexpected proxy secrets shape: %+v", pSec)
	}
	if info, err := os.Stat(pPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("proxy secrets perm = %o (err=%v), want 0600", info.Mode().Perm(), err)
	}
	iPath, iSec, iMinted, err := EnsureIngressSecrets(paths.ConfigDir, "full5")
	if err != nil || !iMinted || len(iSec.FRPToken) < 32 {
		t.Fatalf("EnsureIngressSecrets: minted=%v err=%v", iMinted, err)
	}
	if info, err := os.Stat(iPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("ingress secrets perm = %o (err=%v), want 0600", info.Mode().Perm(), err)
	}

	// 6. TOML round-trip preserves all extended module configs with zero secrets.
	cfg.Nodes["full5"] = n
	if err := cfg.Save(paths.ConfigFile); err != nil {
		t.Fatalf("Save: %v", err)
	}
	raw, _ := os.ReadFile(paths.ConfigFile)
	if strings.Contains(string(raw), pSec.RealityPrivateKey) || strings.Contains(string(raw), iSec.FRPToken) {
		t.Fatal("wander.toml leaked proxy or ingress secrets!")
	}
	reloaded, err := Load(paths.ConfigFile)
	if err != nil {
		t.Fatalf("Load reloaded: %v", err)
	}
	if reloaded.Nodes["full5"].Ingress == nil || reloaded.Nodes["full5"].Proxy == nil || reloaded.Nodes["full5"].Security == nil {
		t.Fatal("expected extended module blocks to survive TOML round-trip")
	}
}

func TestBaseSwapDefaultsValidationAndRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	paths, _ := ResolvePaths(tmp)
	cfg, err := Init(paths, "example.com", "", "", false)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}

	// 1. Default EffectiveBaseConfig enables 2x RAM auto-swap with swappiness=15 at /swapfile.
	defNode := &NodeConfig{
		Type:    NodeTypeVPS,
		Host:    "203.0.113.60",
		SSHPort: 22,
		Modules: []string{"base"},
	}
	if err := defNode.ApplyDefaults("swdef", ""); err != nil {
		t.Fatalf("ApplyDefaults: %v", err)
	}
	eff := defNode.EffectiveBaseConfig()
	if eff.Swap == nil || eff.Swap.Enabled == nil || !*eff.Swap.Enabled {
		t.Fatalf("expected default swap enabled, got %+v", eff.Swap)
	}
	if eff.Swap.Multiplier != 2.0 || eff.Swap.SizeMB != 0 || eff.Swap.Swappiness == nil || *eff.Swap.Swappiness != 15 || eff.Swap.Path != "/swapfile" {
		t.Fatalf("unexpected default swap config: %+v", eff.Swap)
	}

	// 2. Custom swap settings survive TOML save/load round-trip.
	disabled := false
	swappinessZero := 0
	customNode := &NodeConfig{
		Type:    NodeTypeVPS,
		Host:    "203.0.113.61",
		SSHPort: 22,
		Modules: []string{"base"},
		Base: &BaseModuleConfig{
			Swap: &SwapConfig{
				Enabled:    &disabled,
				Multiplier: 1.5,
				SizeMB:     4096,
				Swappiness: &swappinessZero,
				Path:       "/var/swap/wander.swap",
			},
		},
	}
	if err := customNode.ApplyDefaults("swcustom", ""); err != nil {
		t.Fatalf("ApplyDefaults custom: %v", err)
	}
	if err := customNode.Validate("swcustom"); err != nil {
		t.Fatalf("Validate custom: %v", err)
	}
	cfg.Nodes["swcustom"] = customNode
	if err := cfg.Save(paths.ConfigFile); err != nil {
		t.Fatalf("Save: %v", err)
	}
	reloaded, err := Load(paths.ConfigFile)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	relEff := reloaded.Nodes["swcustom"].EffectiveBaseConfig()
	if relEff.Swap.Enabled == nil || *relEff.Swap.Enabled || relEff.Swap.Multiplier != 1.5 || relEff.Swap.SizeMB != 4096 || *relEff.Swap.Swappiness != 0 || relEff.Swap.Path != "/var/swap/wander.swap" {
		t.Fatalf("reloaded swap mismatch: %+v", relEff.Swap)
	}

	// 3. Invalid swap values are rejected.
	badSwappiness := 101
	badCases := []SwapConfig{
		{Multiplier: -1},
		{Multiplier: 20},
		{SizeMB: -5},
		{Swappiness: &badSwappiness},
		{Path: "relative/swapfile"},
		{Path: "/"},
		{Path: "/etc/../swapfile"},
		{Path: "/swap file"},
	}
	for _, bc := range badCases {
		n := &NodeConfig{
			Type:    NodeTypeVPS,
			Host:    "203.0.113.62",
			SSHPort: 22,
			Modules: []string{"base"},
			Base:    &BaseModuleConfig{Swap: &bc},
		}
		_ = n.ApplyDefaults("swbad", "")
		if err := n.Validate("swbad"); err == nil {
			t.Fatalf("expected validation error for swap=%+v", bc)
		}
	}
}

func TestDNSResolversRoundTripAndValidation(t *testing.T) {
	tmp := t.TempDir()
	paths, err := ResolvePaths(tmp)
	if err != nil {
		t.Fatalf("ResolvePaths: %v", err)
	}
	cfg, err := Init(paths, "example.com", "zone-1", "", false)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	cfg.DNS.Resolvers = "https://223.5.5.5/resolve,https://dns.alidns.com/resolve"
	if err := cfg.Save(paths.ConfigFile); err != nil {
		t.Fatalf("Save: %v", err)
	}

	reloaded, err := Load(paths.ConfigFile)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if reloaded.DNS.Resolvers != "https://223.5.5.5/resolve,https://dns.alidns.com/resolve" {
		t.Fatalf("reloaded resolvers mismatch: %q", reloaded.DNS.Resolvers)
	}

	if err := (DNSConfig{Resolvers: "http://insecure.example/resolve"}).Validate(); err == nil {
		t.Fatal("expected non-https resolver URL to fail validation")
	}
	if err := (DNSConfig{Resolvers: "https://a.example/resolve, https://b.example/resolve"}).Validate(); err == nil {
		t.Fatal("expected whitespace in dns.resolvers to fail validation")
	}
}
