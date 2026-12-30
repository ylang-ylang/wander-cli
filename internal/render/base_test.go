package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ylang-ylang/wander-cli/internal/config"
	"github.com/ylang-ylang/wander-cli/internal/module"
)

func TestRenderBaseModuleIndependenceAndPortAggregation(t *testing.T) {
	paths, cfg, _, _ := setupTwoNodeConfig(t)

	// 1. Solo base: should ONLY allow SSH port, NOT 80/443 even though us1 has reverse_proxy=caddy.
	soloBase, err := RenderBaseModule(cfg, "us1", []string{module.Base})
	if err != nil {
		t.Fatalf("RenderBaseModule solo: %v", err)
	}
	var nftSolo string
	for _, f := range soloBase.Files {
		if f.Name == "wander-fw.nft" {
			nftSolo = string(f.Content)
		}
	}
	if !strings.Contains(nftSolo, "table inet wander_fw") {
		t.Fatalf("missing table inet wander_fw:\n%s", nftSolo)
	}
	if !strings.Contains(nftSolo, "tcp dport 22 accept") {
		t.Fatalf("missing ssh port rule:\n%s", nftSolo)
	}
	if strings.Contains(nftSolo, "80") || strings.Contains(nftSolo, "443") {
		t.Fatalf("solo base should NOT open 80/443 when monitor is disabled:\n%s", nftSolo)
	}

	// 2. Combined base + monitor (caddy): base auto-aggregates 80 and 443.
	comboBundles, err := RenderModules(cfg, paths.ConfigDir, "us1", []string{module.Base, module.Monitor}, []string{module.Base, module.Monitor})
	if err != nil {
		t.Fatalf("RenderModules combo: %v", err)
	}
	if len(comboBundles) != 2 || comboBundles[0].Module != module.Base || comboBundles[1].Module != module.Monitor {
		t.Fatalf("unexpected module order: %+v", comboBundles)
	}
	var nftCombo, applyFW, applyBase string
	for _, f := range comboBundles[0].Files {
		switch f.Name {
		case "wander-fw.nft":
			nftCombo = string(f.Content)
		case "apply-fw.sh":
			applyFW = string(f.Content)
		case "apply-base.sh":
			applyBase = string(f.Content)
		}
	}
	if !strings.Contains(nftCombo, "tcp dport { 80, 443 } accept") {
		t.Fatalf("combo base+monitor(caddy) missing aggregated 80,443:\n%s", nftCombo)
	}
	if !strings.Contains(applyFW, "DOCKER-USER") || !strings.Contains(applyFW, "wander-fw-drop") {
		t.Fatalf("apply-fw.sh missing DOCKER-USER DROP:\n%s", applyFW)
	}
	if !strings.Contains(applyBase, "FAIL-FAST:") || !strings.Contains(applyBase, "wander-fw-watchdog") || !strings.Contains(applyBase, "crowdsec.service") {
		t.Fatalf("apply-base.sh missing required safety/cleanup steps:\n%s", applyBase)
	}

	// 3. Fingerprint determinism & WriteModuleBundle permissions.
	soloBase2, err := RenderBaseModule(cfg, "us1", []string{module.Base})
	if err != nil {
		t.Fatalf("RenderBaseModule solo 2: %v", err)
	}
	if soloBase.Fingerprint != soloBase2.Fingerprint || len(soloBase.Fingerprint) != 64 {
		t.Fatalf("fingerprint not deterministic: %q vs %q", soloBase.Fingerprint, soloBase2.Fingerprint)
	}
	if soloBase.Fingerprint == comboBundles[0].Fingerprint {
		t.Fatal("expected different fingerprint when aggregated ports change")
	}

	outDir := filepath.Join(t.TempDir(), "base-out")
	written, err := WriteModuleBundle(soloBase, outDir)
	if err != nil {
		t.Fatalf("WriteModuleBundle: %v", err)
	}
	if len(written) != len(soloBase.Files) {
		t.Fatalf("wrote %d files, want %d", len(written), len(soloBase.Files))
	}
	nftInfo, err := os.Stat(filepath.Join(outDir, "wander-fw.nft"))
	if err != nil || nftInfo.Mode().Perm() != 0o600 {
		t.Fatalf("wander-fw.nft perm = %o (err=%v), want 0600", nftInfo.Mode().Perm(), err)
	}

	// 4. Solo monitor renders without requiring base.
	monOnly, err := RenderModules(cfg, paths.ConfigDir, "eu1", []string{module.Monitor}, []string{module.Monitor})
	if err != nil {
		t.Fatalf("RenderModules solo monitor: %v", err)
	}
	if len(monOnly) != 1 || monOnly[0].Module != module.Monitor {
		t.Fatalf("expected only monitor module, got %+v", monOnly)
	}
	// Ensure base config custom sshd_port is respected.
	cfg.Nodes["eu1"].Base = &config.BaseModuleConfig{SSHDPort: 2222}
	euBase, err := RenderBaseModule(cfg, "eu1", []string{module.Base, module.Monitor})
	if err != nil {
		t.Fatalf("RenderBaseModule eu1: %v", err)
	}
	for _, f := range euBase.Files {
		if f.Name == "wander-fw.nft" && !strings.Contains(string(f.Content), "tcp dport 2222 accept") {
			t.Fatalf("expected custom sshd_port 2222 in wander-fw.nft:\n%s", string(f.Content))
		}
	}
}
