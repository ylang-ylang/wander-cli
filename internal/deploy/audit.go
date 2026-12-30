package deploy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/ylang-ylang/wander-cli/internal/config"
	"github.com/ylang-ylang/wander-cli/internal/module"
	"github.com/ylang-ylang/wander-cli/internal/probe"
	"github.com/ylang-ylang/wander-cli/internal/render"
)

// DriftItem describes a single mismatch between declared config and live remote state.
type DriftItem struct {
	Module   string `json:"module"`
	Resource string `json:"resource"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
}

// NodeDriftReport is the structured read-only drift audit output for one VPS node.
type NodeDriftReport struct {
	Node    string      `json:"node"`
	Host    string      `json:"host"`
	Modules []string    `json:"modules"`
	Drifted bool        `json:"drifted"`
	Items   []DriftItem `json:"items"`
}

// hostSnapshot is the read-only JSON payload emitted by the remote inspection script.
type hostSnapshot struct {
	ManifestExists    bool                       `json:"manifest_exists"`
	ManifestMode      string                     `json:"manifest_mode"`
	ManifestModules   map[string]manifestModSnap `json:"manifest_modules"`
	DirModes          map[string]string          `json:"dir_modes"`
	FileModes         map[string]string          `json:"file_modes"`
	FileHashes        map[string]string          `json:"file_hashes"`
	NFTTableExists    bool                       `json:"nft_table_exists"`
	NFTRuleset        string                     `json:"nft_ruleset"`
	NFTablesConfClean bool                       `json:"nftables_conf_clean"`
	DockerUserRules   string                     `json:"docker_user_rules"`
	FWConfirmed       string                     `json:"fw_confirmed"`
	FWStateStatus     string                     `json:"fw_state_status"`
	FWServiceEnabled  bool                       `json:"fw_service_enabled"`
	FWServiceActive   bool                       `json:"fw_service_active"`
	WatchdogActive    bool                       `json:"watchdog_active"`
	ActiveConflicts   []string                   `json:"active_conflicts"`
	OrphanContainers  []string                   `json:"orphan_containers"`
	RunningContainers []string                   `json:"running_containers"`
}

type manifestModSnap struct {
	Fingerprint string            `json:"fingerprint"`
	Files       map[string]string `json:"files"`
}

type inspectSpec struct {
	Modules          []string `json:"modules"`
	ConflictServices []string `json:"conflict_services"`
	OrphanContainers []string `json:"orphan_containers"`
	FilesToCheck     []string `json:"files_to_check"`
	DirsToCheck      []string `json:"dirs_to_check"`
}

const remoteReadOnlyAuditScriptTmpl = `python3 - %s <<'PYEOF'
import base64, hashlib, json, os, stat, subprocess, sys

spec = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))

def run_cmd(cmd):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15)
        return p.returncode, p.stdout, p.stderr
    except Exception as e:
        return 127, "", str(e)

def file_mode(path):
    try:
        return format(stat.S_IMODE(os.stat(path).st_mode), "04o")
    except OSError:
        return ""

def file_sha256(path):
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""

snap = {
    "manifest_exists": False,
    "manifest_mode": "",
    "manifest_modules": {},
    "dir_modes": {},
    "file_modes": {},
    "file_hashes": {},
    "nft_table_exists": False,
    "nft_ruleset": "",
    "nftables_conf_clean": True,
    "docker_user_rules": "",
    "fw_confirmed": "",
    "fw_state_status": "",
    "fw_service_enabled": False,
    "fw_service_active": False,
    "watchdog_active": False,
    "active_conflicts": [],
    "orphan_containers": [],
    "running_containers": [],
}

manifest_path = "/opt/wander/state/manifest.json"
if os.path.exists(manifest_path):
    snap["manifest_exists"] = True
    snap["manifest_mode"] = file_mode(manifest_path)
    try:
        with open(manifest_path, "r", encoding="utf-8") as f:
            m = json.load(f)
        mods = m.get("modules", {})
        if isinstance(mods, dict):
            for k, v in mods.items():
                if isinstance(v, dict):
                    snap["manifest_modules"][k] = {
                        "fingerprint": str(v.get("fingerprint", "")),
                        "files": v.get("files", {}) if isinstance(v.get("files"), dict) else {},
                    }
    except Exception:
        pass

for d in (spec.get("dirs_to_check") or []):
    snap["dir_modes"][d] = file_mode(d)

for fp in (spec.get("files_to_check") or []):
    snap["file_modes"][fp] = file_mode(fp)
    snap["file_hashes"][fp] = file_sha256(fp)

mods = set(spec.get("modules") or [])

if "base" in mods:
    rc, out, _ = run_cmd(["nft", "-n", "list", "table", "inet", "wander_fw"])
    if rc == 0:
        snap["nft_table_exists"] = True
        snap["nft_ruleset"] = out

    if os.path.exists("/etc/nftables.conf"):
        try:
            with open("/etc/nftables.conf", "r", encoding="utf-8", errors="ignore") as f:
                if "wander_fw" in f.read():
                    snap["nftables_conf_clean"] = False
        except OSError:
            pass

    rc, out, _ = run_cmd(["iptables", "-S", "DOCKER-USER"])
    if rc == 0:
        snap["docker_user_rules"] = out

    if os.path.exists("/etc/wander-fw/confirmed"):
        try:
            with open("/etc/wander-fw/confirmed", "r", encoding="utf-8") as f:
                snap["fw_confirmed"] = f.read().strip()
        except OSError:
            pass

    if os.path.exists("/etc/wander-fw/state.json"):
        try:
            with open("/etc/wander-fw/state.json", "r", encoding="utf-8") as f:
                st = json.load(f)
            snap["fw_state_status"] = str(st.get("status", ""))
        except Exception:
            pass

    rc, _, _ = run_cmd(["systemctl", "is-enabled", "--quiet", "wander-fw.service"])
    snap["fw_service_enabled"] = (rc == 0)
    rc, _, _ = run_cmd(["systemctl", "is-active", "--quiet", "wander-fw.service"])
    snap["fw_service_active"] = (rc == 0)
    rc, _, _ = run_cmd(["systemctl", "is-active", "--quiet", "wander-fw-watchdog.timer"])
    snap["watchdog_active"] = (rc == 0)

    conflicts = []
    for svc in (spec.get("conflict_services") or []):
        rc_a, _, _ = run_cmd(["systemctl", "is-active", "--quiet", svc])
        rc_e, _, _ = run_cmd(["systemctl", "is-enabled", "--quiet", svc])
        if rc_a == 0 or rc_e == 0:
            conflicts.append(svc)
    snap["active_conflicts"] = conflicts

    orphans = set()
    explicit = set(spec.get("orphan_containers") or [])
    rc, out, _ = run_cmd(["docker", "ps", "-a", "--format", "{{.Names}}\t{{.State}}\t{{.Label \"wander.orphan\"}}"])
    if rc == 0:
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) < 2:
                continue
            cname, state = parts[0].strip(), parts[1].strip().lower()
            label = parts[2].strip().lower() if len(parts) > 2 else ""
            if not cname:
                continue
            if cname in explicit or label == "true" or cname.startswith("wander-orphan-") or cname.startswith("wander-legacy-") or state in ("exited", "dead", "created"):
                orphans.add(cname)
    snap["orphan_containers"] = sorted(orphans)

if "monitor" in mods:
    rc, out, _ = run_cmd(["docker", "ps", "--filter", "status=running", "--format", "{{.Names}}"])
    if rc == 0:
        snap["running_containers"] = sorted([l.strip() for l in out.splitlines() if l.strip()])

print(json.dumps(snap))
PYEOF`

func buildInspectSpec(node *config.NodeConfig, bundles []*render.ModuleBundle) inspectSpec {
	baseCfg := node.EffectiveBaseConfig()
	spec := inspectSpec{
		DirsToCheck: []string{RemoteStateDir},
	}
	for _, mb := range bundles {
		spec.Modules = append(spec.Modules, mb.Module)
		switch mb.Module {
		case module.Base:
			spec.ConflictServices = append([]string(nil), baseCfg.ConflictServices...)
			spec.OrphanContainers = append([]string(nil), baseCfg.OrphanContainers...)
			spec.DirsToCheck = append(spec.DirsToCheck, RemoteFWDir)
			spec.FilesToCheck = append(spec.FilesToCheck,
				RemoteFWDir+"/wander-fw.nft",
				RemoteFWDir+"/apply-fw.sh",
				RemoteFWDir+"/rollback-fw.sh",
				RemoteFWService,
				RemoteJournalConf,
				RemoteLogrotate,
			)
		case module.Monitor:
			spec.DirsToCheck = append(spec.DirsToCheck, RemoteMonitorDir)
			for _, f := range mb.Files {
				spec.FilesToCheck = append(spec.FilesToCheck, RemoteMonitorDir+"/"+f.Name)
			}
		}
	}
	return spec
}

func fetchHostSnapshot(ctx context.Context, runner Runner, node *config.NodeConfig, bundles []*render.ModuleBundle) (*hostSnapshot, error) {
	if runner == nil {
		runner = ExecRunner{}
	}
	spec := buildInspectSpec(node, bundles)
	specBytes, err := json.Marshal(spec)
	if err != nil {
		return nil, fmt.Errorf("marshal inspect spec: %w", err)
	}
	specB64 := base64.StdEncoding.EncodeToString(specBytes)
	remoteCmd := fmt.Sprintf(remoteReadOnlyAuditScriptTmpl, specB64)
	args, err := SSHArgs(node, remoteCmd)
	if err != nil {
		return nil, err
	}
	stdout, stderr, err := runner.Run(ctx, args, nil)
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = strings.TrimSpace(stdout)
		}
		return nil, fmt.Errorf("ssh read-only audit on %s: %w (%s)", node.Host, err, msg)
	}
	var snap hostSnapshot
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &snap); err != nil {
		return nil, fmt.Errorf("parse remote audit JSON from %s: %w (output: %q)", node.Host, err, strings.TrimSpace(stdout))
	}
	return &snap, nil
}

// DriftAudit performs a strictly read-only SSH drift audit for the selected modules.
func DriftAudit(ctx context.Context, runner Runner, node *config.NodeConfig, bundles []*render.ModuleBundle, portContextModules []string) (*NodeDriftReport, error) {
	snap, err := fetchHostSnapshot(ctx, runner, node, bundles)
	if err != nil {
		return nil, err
	}
	return EvaluateDrift(node, bundles, portContextModules, snap), nil
}

// EvaluateDrift compares rendered module expectations against a hostSnapshot (pure, unit-testable).
func EvaluateDrift(node *config.NodeConfig, bundles []*render.ModuleBundle, portContextModules []string, snap *hostSnapshot) *NodeDriftReport {
	modNames := make([]string, len(bundles))
	for i, mb := range bundles {
		modNames[i] = mb.Module
	}
	rep := &NodeDriftReport{
		Node:    bundles[0].Node,
		Host:    node.Host,
		Modules: modNames,
		Items:   []DriftItem{},
	}
	addDrift := func(mod, resource, expected, actual string) {
		rep.Drifted = true
		rep.Items = append(rep.Items, DriftItem{
			Module:   mod,
			Resource: resource,
			Expected: expected,
			Actual:   actual,
		})
	}

	// Shared manifest checks across every audited module.
	if !snap.ManifestExists {
		addDrift("state", RemoteManifest, "exists (0600)", "missing")
	} else if snap.ManifestMode != "0600" {
		addDrift("state", RemoteManifest+" mode", "0600", dashOrValue(snap.ManifestMode))
	}
	if snap.DirModes[RemoteStateDir] != "0700" {
		addDrift("state", RemoteStateDir+" mode", "0700", dashOrValue(snap.DirModes[RemoteStateDir]))
	}

	baseCfg := node.EffectiveBaseConfig()
	fwEnabled := baseCfg.FirewallEnabled == nil || *baseCfg.FirewallEnabled
	cleanupOrphans := baseCfg.CleanupOrphans == nil || *baseCfg.CleanupOrphans
	tcpPorts, udpPorts := node.AggregateFirewallPorts(portContextModules)

	for _, mb := range bundles {
		if snap.ManifestExists {
			mSnap, ok := snap.ManifestModules[mb.Module]
			if !ok || mSnap.Fingerprint == "" {
				addDrift(mb.Module, "manifest fingerprint", shortHash(mb.Fingerprint), "missing")
			} else if mSnap.Fingerprint != mb.Fingerprint {
				addDrift(mb.Module, "manifest fingerprint", shortHash(mb.Fingerprint), shortHash(mSnap.Fingerprint))
			}
		}

		switch mb.Module {
		case module.Base:
			if snap.FileHashes[RemoteJournalConf] != mb.FileHashes["journald-limit.conf"] {
				addDrift(module.Base, RemoteJournalConf, shortHash(mb.FileHashes["journald-limit.conf"]), shortHash(snap.FileHashes[RemoteJournalConf]))
			}
			if snap.FileHashes[RemoteLogrotate] != mb.FileHashes["logrotate-wander"] {
				addDrift(module.Base, RemoteLogrotate, shortHash(mb.FileHashes["logrotate-wander"]), shortHash(snap.FileHashes[RemoteLogrotate]))
			}
			if len(snap.ActiveConflicts) > 0 {
				addDrift(module.Base, "conflict_services", "none active/enabled", strings.Join(snap.ActiveConflicts, ", "))
			}
			if cleanupOrphans && len(snap.OrphanContainers) > 0 {
				addDrift(module.Base, "orphan_containers", "none", strings.Join(snap.OrphanContainers, ", "))
			}
			if fwEnabled {
				if snap.DirModes[RemoteFWDir] != "0700" {
					addDrift(module.Base, RemoteFWDir+" mode", "0700", dashOrValue(snap.DirModes[RemoteFWDir]))
				}
				nftPath := RemoteFWDir + "/wander-fw.nft"
				if snap.FileModes[nftPath] != "0600" {
					addDrift(module.Base, nftPath+" mode", "0600", dashOrValue(snap.FileModes[nftPath]))
				}
				if snap.FileHashes[nftPath] != mb.FileHashes["wander-fw.nft"] {
					addDrift(module.Base, nftPath, shortHash(mb.FileHashes["wander-fw.nft"]), shortHash(snap.FileHashes[nftPath]))
				}
				if !snap.NFTTableExists {
					addDrift(module.Base, "nft table inet wander_fw", "present", "missing")
				} else {
					if !nftRulesetContainsPort(snap.NFTRuleset, "tcp", baseCfg.SSHDPort) {
						addDrift(module.Base, "nft sshd_port", fmt.Sprintf("tcp dport %d", baseCfg.SSHDPort), "missing in live ruleset")
					}
					for _, p := range tcpPorts {
						if !nftRulesetContainsPort(snap.NFTRuleset, "tcp", p) {
							addDrift(module.Base, fmt.Sprintf("nft tcp/%d", p), "allowed", "missing in live ruleset")
						}
					}
					for _, p := range udpPorts {
						if !nftRulesetContainsPort(snap.NFTRuleset, "udp", p) {
							addDrift(module.Base, fmt.Sprintf("nft udp/%d", p), "allowed", "missing in live ruleset")
						}
					}
				}
				if !snap.NFTablesConfClean {
					addDrift(module.Base, "/etc/nftables.conf", "untouched (no wander_fw)", "contains wander_fw")
				}
				if !strings.Contains(snap.DockerUserRules, "wander-fw-drop") {
					addDrift(module.Base, "iptables DOCKER-USER", "wander-fw-drop DROP rule", "missing")
				}
				if snap.WatchdogActive {
					addDrift(module.Base, "firewall watchdog", "confirmed (watchdog inactive)", "wander-fw-watchdog.timer active (run --confirm-fw)")
				}
				if snap.FWConfirmed != mb.FileHashes["wander-fw.nft"] || !snap.FWServiceEnabled || !snap.FWServiceActive {
					addDrift(module.Base, "wander-fw.service", "confirmed & enabled+active",
						fmt.Sprintf("status=%s enabled=%v active=%v", dashOrValue(snap.FWStateStatus), snap.FWServiceEnabled, snap.FWServiceActive))
				}
			}

		case module.Monitor:
			if snap.DirModes[RemoteMonitorDir] != "0700" {
				addDrift(module.Monitor, RemoteMonitorDir+" mode", "0700", dashOrValue(snap.DirModes[RemoteMonitorDir]))
			}
			for _, f := range mb.Files {
				remotePath := RemoteMonitorDir + "/" + f.Name
				if snap.FileHashes[remotePath] != mb.FileHashes[f.Name] {
					addDrift(module.Monitor, remotePath, shortHash(mb.FileHashes[f.Name]), shortHash(snap.FileHashes[remotePath]))
				}
				if f.Secret && snap.FileModes[remotePath] != "0600" {
					addDrift(module.Monitor, remotePath+" mode", "0600", dashOrValue(snap.FileModes[remotePath]))
				}
			}
			expectedContainers := []string{
				"wander-mon-vm",
				"wander-mon-node-exporter",
				"wander-mon-traffic-exporter",
				"wander-mon-gate",
				"wander-mon-dashboard",
			}
			if node.ReverseProxy == config.ReverseProxyCaddy {
				expectedContainers = append(expectedContainers, "wander-mon-caddy")
			}
			sort.Strings(expectedContainers)
			var missing []string
			for _, c := range expectedContainers {
				if !slices.Contains(snap.RunningContainers, c) {
					missing = append(missing, c)
				}
			}
			if len(missing) > 0 {
				addDrift(module.Monitor, "containers", "all running", "not running: "+strings.Join(missing, ", "))
			}
		}
	}

	return rep
}

// VerifyBaseModule runs read-only SSH verification checks for the `base` module
// and returns structured probe.CheckResult items.
func VerifyBaseModule(ctx context.Context, runner Runner, node *config.NodeConfig, baseBundle *render.ModuleBundle, portContextModules []string) ([]probe.CheckResult, error) {
	snap, err := fetchHostSnapshot(ctx, runner, node, []*render.ModuleBundle{baseBundle})
	if err != nil {
		return nil, err
	}
	return EvaluateBaseChecks(node, baseBundle, portContextModules, snap), nil
}

// EvaluateBaseChecks converts a hostSnapshot into structured verification checks for the `base` module.
func EvaluateBaseChecks(node *config.NodeConfig, baseBundle *render.ModuleBundle, portContextModules []string, snap *hostSnapshot) []probe.CheckResult {
	baseCfg := node.EffectiveBaseConfig()
	fwEnabled := baseCfg.FirewallEnabled == nil || *baseCfg.FirewallEnabled
	cleanupOrphans := baseCfg.CleanupOrphans == nil || *baseCfg.CleanupOrphans
	tcpPorts, udpPorts := node.AggregateFirewallPorts(portContextModules)

	var checks []probe.CheckResult
	add := func(name string, ok bool, detail string) {
		checks = append(checks, probe.CheckResult{Name: name, OK: ok, Detail: detail})
	}

	// 1. Firewall nftables + /etc/nftables.conf isolation
	if fwEnabled {
		var missingPorts []string
		if !snap.NFTTableExists {
			add("base_firewall_nft", false, "table inet wander_fw not loaded")
		} else {
			if !nftRulesetContainsPort(snap.NFTRuleset, "tcp", baseCfg.SSHDPort) {
				missingPorts = append(missingPorts, fmt.Sprintf("tcp/%d(ssh)", baseCfg.SSHDPort))
			}
			for _, p := range tcpPorts {
				if !nftRulesetContainsPort(snap.NFTRuleset, "tcp", p) {
					missingPorts = append(missingPorts, fmt.Sprintf("tcp/%d", p))
				}
			}
			for _, p := range udpPorts {
				if !nftRulesetContainsPort(snap.NFTRuleset, "udp", p) {
					missingPorts = append(missingPorts, fmt.Sprintf("udp/%d", p))
				}
			}
			if !snap.NFTablesConfClean {
				add("base_firewall_nft", false, "/etc/nftables.conf was modified with wander_fw")
			} else if len(missingPorts) > 0 {
				add("base_firewall_nft", false, "missing ports in table inet wander_fw: "+strings.Join(missingPorts, ", "))
			} else {
				add("base_firewall_nft", true, fmt.Sprintf("table inet wander_fw active (ssh=%d, tcp=%v, udp=%v; /etc/nftables.conf untouched)", baseCfg.SSHDPort, tcpPorts, udpPorts))
			}
		}

		// 2. DOCKER-USER catch-all DROP
		if strings.Contains(snap.DockerUserRules, "wander-fw-drop") {
			add("base_docker_user", true, "DOCKER-USER wander-fw-drop DROP rule active")
		} else {
			add("base_docker_user", false, "DOCKER-USER missing wander-fw-drop DROP rule")
		}

		// 3. Firewall confirmed & persistent service
		if snap.WatchdogActive {
			add("base_fw_confirmed", false, "watchdog timer still active; run --confirm-fw to persist")
		} else if snap.FWConfirmed == baseBundle.FileHashes["wander-fw.nft"] && snap.FWServiceEnabled && snap.FWServiceActive {
			add("base_fw_confirmed", true, "confirmed & wander-fw.service enabled+active")
		} else {
			add("base_fw_confirmed", false, fmt.Sprintf("not persisted (status=%s enabled=%v active=%v)", dashOrValue(snap.FWStateStatus), snap.FWServiceEnabled, snap.FWServiceActive))
		}
	}

	// 4. Strict directory & file permissions
	var permErrs []string
	if snap.DirModes[RemoteStateDir] != "0700" {
		permErrs = append(permErrs, fmt.Sprintf("%s=%s", RemoteStateDir, dashOrValue(snap.DirModes[RemoteStateDir])))
	}
	if !snap.ManifestExists || snap.ManifestMode != "0600" {
		permErrs = append(permErrs, fmt.Sprintf("%s=%s", RemoteManifest, dashOrValue(snap.ManifestMode)))
	}
	if fwEnabled {
		if snap.DirModes[RemoteFWDir] != "0700" {
			permErrs = append(permErrs, fmt.Sprintf("%s=%s", RemoteFWDir, dashOrValue(snap.DirModes[RemoteFWDir])))
		}
		if snap.FileModes[RemoteFWDir+"/wander-fw.nft"] != "0600" {
			permErrs = append(permErrs, fmt.Sprintf("wander-fw.nft=%s", dashOrValue(snap.FileModes[RemoteFWDir+"/wander-fw.nft"])))
		}
	}
	if len(permErrs) > 0 {
		add("base_permissions", false, "permission mismatch: "+strings.Join(permErrs, ", "))
	} else {
		add("base_permissions", true, "0700 state/fw dirs and 0600 manifest/rules verified")
	}

	// 5. Host log limits (journald + logrotate)
	jOK := snap.FileHashes[RemoteJournalConf] == baseBundle.FileHashes["journald-limit.conf"]
	lOK := snap.FileHashes[RemoteLogrotate] == baseBundle.FileHashes["logrotate-wander"]
	if jOK && lOK {
		add("base_logging", true, fmt.Sprintf("journald %s + logrotate configured", baseCfg.JournalMaxUse))
	} else {
		add("base_logging", false, fmt.Sprintf("journald_ok=%v logrotate_ok=%v", jOK, lOK))
	}

	// 6. Conflicting legacy host services
	if len(snap.ActiveConflicts) == 0 {
		add("base_conflicts", true, "no active/enabled conflicting host services")
	} else {
		add("base_conflicts", false, "conflicting services active/enabled: "+strings.Join(snap.ActiveConflicts, ", "))
	}

	// 7. Orphan containers
	if !cleanupOrphans || len(snap.OrphanContainers) == 0 {
		add("base_orphans", true, "no orphan containers detected")
	} else {
		add("base_orphans", false, "orphan containers present: "+strings.Join(snap.OrphanContainers, ", "))
	}

	// 8. State manifest fingerprint
	mSnap, hasMod := snap.ManifestModules[module.Base]
	if snap.ManifestExists && hasMod && mSnap.Fingerprint == baseBundle.Fingerprint {
		add("base_manifest", true, "fingerprint "+shortHash(baseBundle.Fingerprint)+" matches")
	} else {
		actual := "missing"
		if hasMod && mSnap.Fingerprint != "" {
			actual = shortHash(mSnap.Fingerprint)
		}
		add("base_manifest", false, fmt.Sprintf("expected %s, got %s", shortHash(baseBundle.Fingerprint), actual))
	}

	return checks
}

// nftRulesetContainsPort checks whether `nft list table inet wander_fw` output allows proto/port.
// Handles both single-port (`tcp dport 22 accept`) and set (`tcp dport { 80, 443 } accept`) forms.
func nftRulesetContainsPort(ruleset, proto string, port int) bool {
	target := strconv.Itoa(port)
	prefix := proto + " dport "
	for _, line := range strings.Split(ruleset, "\n") {
		idx := strings.Index(line, prefix)
		if idx < 0 || !strings.Contains(line, "accept") {
			continue
		}
		rest := strings.TrimSpace(line[idx+len(prefix):])
		if strings.HasPrefix(rest, "{") {
			end := strings.Index(rest, "}")
			if end < 0 {
				continue
			}
			inner := rest[1:end]
			for _, tok := range strings.Split(inner, ",") {
				tok = strings.TrimSpace(tok)
				if tok == target || matchesServiceName(tok, port) {
					return true
				}
			}
		} else {
			fields := strings.Fields(rest)
			if len(fields) > 0 && (fields[0] == target || matchesServiceName(fields[0], port)) {
				return true
			}
		}
	}
	return false
}

func matchesServiceName(tok string, port int) bool {
	// nft without -n may print well-known service names or numeric ports depending on version/flags.
	switch port {
	case 22:
		return tok == "ssh"
	case 80:
		return tok == "http"
	case 443:
		return tok == "https"
	default:
		return false
	}
}

func shortHash(h string) string {
	if len(h) == 0 {
		return "missing"
	}
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func dashOrValue(v string) string {
	if strings.TrimSpace(v) == "" {
		return "missing"
	}
	return v
}
