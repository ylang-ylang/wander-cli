package deploy

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/ylang-ylang/wander-cli/internal/config"
	"github.com/ylang-ylang/wander-cli/internal/module"
	"github.com/ylang-ylang/wander-cli/internal/render"
)

func TestUpModulesDetachedForegroundAndTarContents(t *testing.T) {
	tmp := t.TempDir()
	paths, _ := config.ResolvePaths(tmp)
	cfg, err := config.Init(paths, "example.com", "", "", false)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	node := &config.NodeConfig{
		Type:         config.NodeTypeVPS,
		Host:         "203.0.113.10",
		SSHUser:      "root",
		SSHPort:      2221,
		ReverseProxy: config.ReverseProxyCaddy,
		Modules:      []string{module.Base, module.Monitor},
		Base:         &config.BaseModuleConfig{SSHDPort: 22},
	}
	if err := node.ApplyDefaults("sim1", cfg.BaseDomain); err != nil {
		t.Fatalf("ApplyDefaults: %v", err)
	}
	cfg.Nodes["sim1"] = node
	if _, _, _, err := config.MintNodeSecrets(paths.ConfigDir, "sim1", false); err != nil {
		t.Fatalf("MintNodeSecrets: %v", err)
	}

	bundles, err := render.RenderModules(cfg, paths.ConfigDir, "sim1", node.Modules, node.Modules)
	if err != nil {
		t.Fatalf("RenderModules: %v", err)
	}

	// 1. Dry-run does not invoke SSH.
	runner := &mockSSHRunner{}
	dryRes, err := UpModules(context.Background(), runner, node, bundles, ModuleUpOptions{DryRun: true, RunID: "test-run-1"})
	if err != nil || runner.calls != 0 || !dryRes.DryRun || !dryRes.Detached {
		t.Fatalf("dry-run unexpected: err=%v calls=%d res=%+v", err, runner.calls, dryRes)
	}

	// 2. Default detached mode uses systemd-run with system.slice and --collect.
	runner.stdout = "[wander] starting deploy\nWANDER_FW_STATUS=pending_confirm\n[wander] deploy complete\n"
	res, err := UpModules(context.Background(), runner, node, bundles, ModuleUpOptions{RunID: "test-run-2"})
	if err != nil {
		t.Fatalf("UpModules detached: %v", err)
	}
	if runner.calls != 1 || res.FirewallStatus != "pending_confirm" {
		t.Fatalf("unexpected detached result: calls=%d fw=%q", runner.calls, res.FirewallStatus)
	}
	remoteCmd := runner.lastArgs[len(runner.lastArgs)-1]
	for _, want := range []string{"systemd-run", "--collect", "--property=Slice=system.slice", "wander-deploy-sim1-test-run-2"} {
		if !strings.Contains(remoteCmd, want) {
			t.Fatalf("detached launcher missing %q:\n%s", want, remoteCmd)
		}
	}

	// Verify tar contents include run.sh, base/*, monitor/*, and meta/*.json.
	entries := map[string]int64{}
	tr := tar.NewReader(bytes.NewReader(runner.lastStdin))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read tar: %v", err)
		}
		entries[hdr.Name] = hdr.Mode
	}
	for _, want := range []string{"run.sh", "base/apply-base.sh", "base/wander-fw.nft", "monitor/compose.yaml", "monitor/vm.env", "meta/base.json", "meta/monitor.json"} {
		if _, ok := entries[want]; !ok {
			t.Fatalf("missing tar entry %q in %v", want, entries)
		}
	}
	if entries["monitor/vm.env"] != 0o600 || entries["base/wander-fw.nft"] != 0o600 {
		t.Fatalf("unexpected secret/fw modes: vm.env=%o nft=%o", entries["monitor/vm.env"], entries["base/wander-fw.nft"])
	}

	// 3. Foreground mode runs directly without systemd-run.
	runner2 := &mockSSHRunner{stdout: "WANDER_FW_STATUS=confirmed\n"}
	resFG, err := UpModules(context.Background(), runner2, node, bundles, ModuleUpOptions{Foreground: true, ConfirmFW: true, RunID: "test-run-3"})
	if err != nil {
		t.Fatalf("UpModules foreground: %v", err)
	}
	if resFG.Detached || resFG.FirewallStatus != "confirmed" {
		t.Fatalf("unexpected foreground result: %+v", resFG)
	}
	fgCmd := runner2.lastArgs[len(runner2.lastArgs)-1]
	if strings.Contains(fgCmd, "systemd-run") {
		t.Fatalf("foreground command should not invoke systemd-run:\n%s", fgCmd)
	}
}

func TestEvaluateDriftAndVerifyBaseChecks(t *testing.T) {
	tmp := t.TempDir()
	paths, _ := config.ResolvePaths(tmp)
	cfg, _ := config.Init(paths, "example.com", "", "", false)
	node := &config.NodeConfig{
		Type:         config.NodeTypeVPS,
		Host:         "203.0.113.10",
		SSHPort:      22,
		ReverseProxy: config.ReverseProxyCaddy,
		Modules:      []string{module.Base, module.Monitor},
	}
	_ = node.ApplyDefaults("n1", cfg.BaseDomain)
	cfg.Nodes["n1"] = node
	_, _, _, _ = config.MintNodeSecrets(paths.ConfigDir, "n1", false)

	bundles, err := render.RenderModules(cfg, paths.ConfigDir, "n1", node.Modules, node.Modules)
	if err != nil {
		t.Fatalf("RenderModules: %v", err)
	}
	baseB, monB := bundles[0], bundles[1]

	swappiness15 := 15
	cleanSnap := &hostSnapshot{
		ManifestExists: true,
		ManifestMode:   "0600",
		ManifestModules: map[string]manifestModSnap{
			module.Base:    {Fingerprint: baseB.Fingerprint, Files: baseB.FileHashes},
			module.Monitor: {Fingerprint: monB.Fingerprint, Files: monB.FileHashes},
		},
		DirModes: map[string]string{
			RemoteStateDir:   "0700",
			RemoteFWDir:      "0700",
			RemoteMonitorDir: "0700",
		},
		FileModes: map[string]string{
			RemoteFWDir + "/wander-fw.nft":    "0600",
			RemoteMonitorDir + "/vm.env":      "0600",
			RemoteMonitorDir + "/dashboard.env": "0600",
		},
		FileHashes: map[string]string{
			RemoteFWDir + "/wander-fw.nft": baseB.FileHashes["wander-fw.nft"],
			RemoteJournalConf:              baseB.FileHashes["journald-limit.conf"],
			RemoteLogrotate:                baseB.FileHashes["logrotate-wander"],
			RemoteSwapSysctl:               baseB.FileHashes["99-wander-swap.conf"],
		},
		NFTTableExists:    true,
		NFTRuleset:        "table inet wander_fw {\n  chain input {\n    tcp dport 22 accept\n    tcp dport { 80, 443 } accept\n  }\n}\n",
		NFTablesConfClean: true,
		DockerUserRules:   "-N DOCKER-USER\n-A DOCKER-USER -m comment --comment \"wander-fw-drop\" -j DROP\n",
		FWConfirmed:       baseB.FileHashes["wander-fw.nft"],
		FWStateStatus:     "confirmed",
		FWServiceEnabled:  true,
		FWServiceActive:   true,
		WatchdogActive:    false,
		MemTotalKB:        1024 * 1024, // 1 GiB RAM
		SwapTotalKB:       2048 * 1024, // 2 GiB Swap (2x RAM)
		SwapSwappiness:    &swappiness15,
		SwapSysctlConfOK:  true,
		SwapFstabPresent:  true,
		SwapFileMode:      "0600",
		RunningContainers: []string{"wander-mon-caddy", "wander-mon-dashboard", "wander-mon-gate", "wander-mon-node-exporter", "wander-mon-traffic-exporter", "wander-mon-vm"},
	}
	for _, f := range monB.Files {
		cleanSnap.FileHashes[RemoteMonitorDir+"/"+f.Name] = monB.FileHashes[f.Name]
	}

	// Zero drift when everything matches.
	rep := EvaluateDrift(node, bundles, node.Modules, cleanSnap)
	if rep.Drifted || len(rep.Items) != 0 {
		t.Fatalf("expected zero drift, got: %+v", rep.Items)
	}

	// All base verify checks pass.
	checks := EvaluateBaseChecks(node, baseB, node.Modules, cleanSnap)
	for _, c := range checks {
		if !c.OK {
			t.Fatalf("expected base check %s OK, got detail=%q", c.Name, c.Detail)
		}
	}

	// Drift detected when watchdog is still active and crowdsec conflict exists.
	dirtySnap := *cleanSnap
	dirtySnap.WatchdogActive = true
	dirtySnap.FWServiceEnabled = false
	dirtySnap.ActiveConflicts = []string{"crowdsec.service"}
	dirtySnap.OrphanContainers = []string{"wander-orphan-old"}

	dirtyRep := EvaluateDrift(node, []*render.ModuleBundle{baseB}, node.Modules, &dirtySnap)
	if !dirtyRep.Drifted || len(dirtyRep.Items) < 3 {
		t.Fatalf("expected multiple drift items on dirty snap, got %+v", dirtyRep.Items)
	}

	// Test DriftAudit end-to-end with stub SSH runner returning JSON snapshot.
	snapJSON, _ := json.Marshal(cleanSnap)
	stub := &mockSSHRunner{stdout: string(snapJSON)}
	liveRep, err := DriftAudit(context.Background(), stub, node, bundles, node.Modules)
	if err != nil || liveRep.Drifted {
		t.Fatalf("DriftAudit stub: err=%v rep=%+v", err, liveRep)
	}

	// Swap drift cases: undersized swap & conflicting /etc/sysctl.conf on a non-container host.
	lowSwapSnap := *cleanSnap
	lowSwapSnap.SwapTotalKB = 256 * 1024 // 256 MiB << 2048 MiB target
	lowSwapSnap.SwapSysctlConfOK = false
	lowSwapRep := EvaluateDrift(node, []*render.ModuleBundle{baseB}, node.Modules, &lowSwapSnap)
	if !lowSwapRep.Drifted {
		t.Fatal("expected drift when swap is undersized and sysctl.conf conflicts")
	}
	foundSwapCheckFail := false
	for _, c := range EvaluateBaseChecks(node, baseB, node.Modules, &lowSwapSnap) {
		if c.Name == "base_swap" && !c.OK {
			foundSwapCheckFail = true
		}
	}
	if !foundSwapCheckFail {
		t.Fatal("expected base_swap verify check to fail on undersized swap")
	}

	// Container mode: zero active swap is tolerated when sysctl + fstab are persisted.
	containerSnap := *cleanSnap
	containerSnap.IsContainer = true
	containerSnap.SwapTotalKB = 0
	containerSnap.SwapFileMode = ""
	containerRep := EvaluateDrift(node, []*render.ModuleBundle{baseB}, node.Modules, &containerSnap)
	if containerRep.Drifted {
		t.Fatalf("expected zero drift in container mode with sysctl+fstab persisted, got: %+v", containerRep.Items)
	}
	for _, c := range EvaluateBaseChecks(node, baseB, node.Modules, &containerSnap) {
		if !c.OK {
			t.Fatalf("expected base check %s OK in container mode, got detail=%q", c.Name, c.Detail)
		}
	}
}
