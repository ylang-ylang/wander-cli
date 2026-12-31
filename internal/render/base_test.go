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

func TestRenderBaseModuleAutoSwapAndDisable(t *testing.T) {
	_, cfg, _, _ := setupTwoNodeConfig(t)

	// 1. Default base render includes 99-wander-swap.conf (vm.swappiness = 15) and 2x auto-swap script.
	defBase, err := RenderBaseModule(cfg, "us1", []string{module.Base})
	if err != nil {
		t.Fatalf("RenderBaseModule default: %v", err)
	}
	var sysctlConf, applyBase string
	for _, f := range defBase.Files {
		switch f.Name {
		case "99-wander-swap.conf":
			sysctlConf = string(f.Content)
		case "apply-base.sh":
			applyBase = string(f.Content)
		}
	}
	if !strings.Contains(sysctlConf, "vm.swappiness = 15") {
		t.Fatalf("missing default vm.swappiness = 15 in 99-wander-swap.conf:\n%s", sysctlConf)
	}
	for _, want := range []string{
		`SWAP_PATH="/swapfile"`,
		`SWAP_MULTIPLIER="2"`,
		`SWAP_SIZE_MB="0"`,
		`SWAP_SWAPPINESS="15"`,
		"/etc/sysctl.d/99-wander-swap.conf",
		"/etc/sysctl.conf",
		"ensure_swap_fstab",
		"/proc/meminfo",
		"WANDER_SWAP_STATUS=skipped_container",
		"WANDER_SWAP_STATUS=active",
	} {
		if !strings.Contains(applyBase, want) {
			t.Fatalf("apply-base.sh missing %q:\n%s", want, applyBase)
		}
	}

	// 2. Explicit size_mb, swappiness, and custom path are reflected cleanly.
	swappiness := 10
	cfg.Nodes["us1"].Base = &config.BaseModuleConfig{
		Swap: &config.SwapConfig{
			SizeMB:     2048,
			Swappiness: &swappiness,
			Path:       "/var/swapfile",
		},
	}
	customBase, err := RenderBaseModule(cfg, "us1", []string{module.Base})
	if err != nil {
		t.Fatalf("RenderBaseModule custom swap: %v", err)
	}
	var customSysctl, customApply string
	for _, f := range customBase.Files {
		switch f.Name {
		case "99-wander-swap.conf":
			customSysctl = string(f.Content)
		case "apply-base.sh":
			customApply = string(f.Content)
		}
	}
	if !strings.Contains(customSysctl, "vm.swappiness = 10") {
		t.Fatalf("expected vm.swappiness = 10, got:\n%s", customSysctl)
	}
	if !strings.Contains(customApply, `SWAP_PATH="/var/swapfile"`) || !strings.Contains(customApply, `SWAP_SIZE_MB="2048"`) {
		t.Fatalf("custom swap settings missing in apply-base.sh:\n%s", customApply)
	}

	// 3. Disabling swap omits 99-wander-swap.conf and skips swap setup.
	disabled := false
	cfg.Nodes["us1"].Base = &config.BaseModuleConfig{
		Swap: &config.SwapConfig{Enabled: &disabled},
	}
	noSwapBase, err := RenderBaseModule(cfg, "us1", []string{module.Base})
	if err != nil {
		t.Fatalf("RenderBaseModule swap disabled: %v", err)
	}
	for _, f := range noSwapBase.Files {
		if f.Name == "99-wander-swap.conf" {
			t.Fatal("99-wander-swap.conf must not be rendered when swap.enabled=false")
		}
		if f.Name == "apply-base.sh" && !strings.Contains(string(f.Content), "WANDER_SWAP_STATUS=disabled") {
			t.Fatalf("expected WANDER_SWAP_STATUS=disabled in apply-base.sh")
		}
	}
}
