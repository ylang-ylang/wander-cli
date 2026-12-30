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
