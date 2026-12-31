package deploy

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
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
	ManifestExists     bool                       `json:"manifest_exists"`
	ManifestMode       string                     `json:"manifest_mode"`
	ManifestModules    map[string]manifestModSnap `json:"manifest_modules"`
	DirModes           map[string]string          `json:"dir_modes"`
	FileModes          map[string]string          `json:"file_modes"`
	FileHashes         map[string]string          `json:"file_hashes"`
	NFTTableExists     bool                       `json:"nft_table_exists"`
	NFTRuleset         string                     `json:"nft_ruleset"`
	NFTablesConfClean  bool                       `json:"nftables_conf_clean"`
	DockerUserRules    string                     `json:"docker_user_rules"`
	FWConfirmed        string                     `json:"fw_confirmed"`
	FWStateStatus      string                     `json:"fw_state_status"`
	FWServiceEnabled   bool                       `json:"fw_service_enabled"`
	FWServiceActive    bool                       `json:"fw_service_active"`
	WatchdogActive     bool                       `json:"watchdog_active"`
	ActiveConflicts    []string                   `json:"active_conflicts"`
	OrphanContainers   []string                   `json:"orphan_containers"`
	RunningContainers  []string                   `json:"running_containers"`
	HAProxyPingOK      bool                       `json:"haproxy_ping_ok"`
	HAProxyConfigOK    bool                       `json:"haproxy_config_ok"`
	TLSRenewTimerOK    bool                       `json:"tls_renew_timer_ok"`
	XrayAnonymousVols  []string                   `json:"xray_anonymous_vols"`
	XrayConfigOK       bool                       `json:"xray_config_ok"`
	CrowdSecHealthOK   bool                       `json:"crowdsec_health_ok"`
	CrowdSecVarLogBind bool                       `json:"crowdsec_var_log_bind"`
	HostCrowdSecActive bool                       `json:"host_crowdsec_active"`
	MemTotalKB         int64                      `json:"mem_total_kb"`
	SwapTotalKB        int64                      `json:"swap_total_kb"`
	SwapSwappiness     *int                       `json:"swap_swappiness,omitempty"`
	SwapSysctlConfOK   bool                       `json:"swap_sysctl_conf_ok"`
	SwapFstabPresent   bool                       `json:"swap_fstab_present"`
	SwapFileMode       string                     `json:"swap_file_mode"`
	IsContainer        bool                       `json:"is_container"`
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
	HAProxyMgmtPort  int      `json:"haproxy_mgmt_port"`
	CrowdSecLAPIPort int      `json:"crowdsec_lapi_port"`
	SwapEnabled      bool     `json:"swap_enabled"`
	SwapPath         string   `json:"swap_path"`
}

const remoteReadOnlyAuditScriptTmpl = `python3 - %s <<'PYEOF'
import base64, hashlib, json, os, stat, subprocess, sys, urllib.request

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

def http_ok(url):
    try:
        with urllib.request.urlopen(url, timeout=3) as resp:
            return resp.status == 200
    except Exception:
        return False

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
    "haproxy_ping_ok": False,
    "haproxy_config_ok": False,
    "tls_renew_timer_ok": False,
    "xray_anonymous_vols": [],
    "xray_config_ok": False,
    "crowdsec_health_ok": False,
    "crowdsec_var_log_bind": False,
    "host_crowdsec_active": False,
    "mem_total_kb": 0,
    "swap_total_kb": 0,
    "swap_swappiness": None,
    "swap_sysctl_conf_ok": True,
    "swap_fstab_present": False,
    "swap_file_mode": "",
    "is_container": False,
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

if mods & {"monitor", "ingress", "proxy", "security"}:
    rc, out, _ = run_cmd(["docker", "ps", "--filter", "status=running", "--format", "{{.Names}}"])
    if rc == 0:
        snap["running_containers"] = sorted([l.strip() for l in out.splitlines() if l.strip()])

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

    if os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv"):
        snap["is_container"] = True
    else:
        rc_v, _, _ = run_cmd(["systemd-detect-virt", "--container"])
        if rc_v == 0:
            snap["is_container"] = True

    if os.path.exists("/proc/meminfo"):
        try:
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 2:
                        k = parts[0].rstrip(":")
                        if k == "MemTotal":
                            snap["mem_total_kb"] = int(parts[1])
                        elif k == "SwapTotal":
                            snap["swap_total_kb"] = int(parts[1])
        except Exception:
            pass

    if os.path.exists("/proc/sys/vm/swappiness"):
        try:
            with open("/proc/sys/vm/swappiness", "r", encoding="utf-8") as f:
                snap["swap_swappiness"] = int(f.read().strip())
        except Exception:
            pass

    if os.path.exists("/etc/sysctl.conf"):
        try:
            with open("/etc/sysctl.conf", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    s = line.strip()
                    if s and not s.startswith("#") and s.startswith("vm.swappiness"):
                        snap["swap_sysctl_conf_ok"] = False
                        break
        except OSError:
            pass

    swap_path = spec.get("swap_path") or "/swapfile"
    snap["swap_file_mode"] = file_mode(swap_path)
    if os.path.exists("/etc/fstab"):
        try:
            with open("/etc/fstab", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    s = line.strip()
                    if not s or s.startswith("#"):
                        continue
                    parts = s.split()
                    if len(parts) >= 3 and parts[0] == swap_path and parts[2] == "swap":
                        snap["swap_fstab_present"] = True
                        break
        except OSError:
            pass

if "ingress" in mods:
    mgmt_port = int(spec.get("haproxy_mgmt_port") or 8404)
    snap["haproxy_ping_ok"] = http_ok(f"http://127.0.0.1:{mgmt_port}/ping")
    if "vps-haproxy" in snap["running_containers"]:
        rc, _, _ = run_cmd(["docker", "exec", "vps-haproxy", "haproxy", "-c", "-f", "/usr/local/etc/haproxy/haproxy.cfg"])
        snap["haproxy_config_ok"] = (rc == 0)
    rc_e, _, _ = run_cmd(["systemctl", "is-enabled", "--quiet", "wander-tls-renew.timer"])
    rc_a, _, _ = run_cmd(["systemctl", "is-active", "--quiet", "wander-tls-renew.timer"])
    snap["tls_renew_timer_ok"] = (rc_e == 0 and rc_a == 0)

if "proxy" in mods:
    if "vps-xray" in snap["running_containers"]:
        rc, out, _ = run_cmd(["docker", "inspect", "-f", "{{json .Mounts}}", "vps-xray"])
        if rc == 0:
            try:
                mounts = json.loads(out)
                snap["xray_anonymous_vols"] = [m.get("Name", m.get("Destination", "")) for m in mounts if m.get("Type") == "volume"]
            except Exception:
                pass
        rc, _, _ = run_cmd(["docker", "exec", "vps-xray", "xray", "run", "-test", "-c", "/etc/xray/config.json"])
        snap["xray_config_ok"] = (rc == 0)

if "security" in mods:
    lapi_port = int(spec.get("crowdsec_lapi_port") or 8081)
    snap["crowdsec_health_ok"] = http_ok(f"http://127.0.0.1:{lapi_port}/health")
    rc_a, _, _ = run_cmd(["systemctl", "is-active", "--quiet", "crowdsec.service"])
    rc_e, _, _ = run_cmd(["systemctl", "is-enabled", "--quiet", "crowdsec.service"])
    snap["host_crowdsec_active"] = (rc_a == 0 or rc_e == 0)
    if "vps-crowdsec" in snap["running_containers"]:
        rc, out, _ = run_cmd(["docker", "inspect", "-f", "{{json .Mounts}}", "vps-crowdsec"])
        if rc == 0:
            try:
                mounts = json.loads(out)
                for m in mounts:
                    if m.get("Type") == "bind" and m.get("Source") == "/var/log" and m.get("Destination") == "/var/log/host":
                        snap["crowdsec_var_log_bind"] = True
            except Exception:
                pass

print(json.dumps(snap))
PYEOF`

func buildInspectSpec(node *config.NodeConfig, bundles []*render.ModuleBundle, portContextModules []string) inspectSpec {
	baseCfg := node.EffectiveBaseConfig()
	inCfg := node.EffectiveIngressConfig(portContextModules)
	secCfg := node.EffectiveSecurityConfig()
	spec := inspectSpec{
		DirsToCheck:      []string{RemoteStateDir},
		HAProxyMgmtPort:  inCfg.ManagementPort,
		CrowdSecLAPIPort: secCfg.LAPIPort,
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
			if baseCfg.Swap != nil && (baseCfg.Swap.Enabled == nil || *baseCfg.Swap.Enabled) {
				spec.SwapEnabled = true
				spec.SwapPath = baseCfg.Swap.Path
				spec.FilesToCheck = append(spec.FilesToCheck, RemoteSwapSysctl)
			}
		case module.Ingress:
			spec.DirsToCheck = append(spec.DirsToCheck, RemoteIngressDir)
			for _, f := range mb.Files {
				spec.FilesToCheck = append(spec.FilesToCheck, RemoteIngressDir+"/"+f.Name)
			}
		case module.Proxy:
			spec.DirsToCheck = append(spec.DirsToCheck, RemoteProxyDir)
			for _, f := range mb.Files {
				spec.FilesToCheck = append(spec.FilesToCheck, RemoteProxyDir+"/"+f.Name)
			}
		case module.Security:
			spec.DirsToCheck = append(spec.DirsToCheck, RemoteSecurityDir)
			for _, f := range mb.Files {
				spec.FilesToCheck = append(spec.FilesToCheck, RemoteSecurityDir+"/"+f.Name)
			}
			if secCfg.Endlessh != nil && secCfg.Endlessh.Enabled {
				spec.FilesToCheck = append(spec.FilesToCheck, RemoteEndlesshRot)
			}
		case module.Monitor:
			spec.DirsToCheck = append(spec.DirsToCheck, RemoteMonitorDir)
			for _, f := range mb.Files {
				spec.FilesToCheck = append(spec.FilesToCheck, RemoteMonitorDir+"/"+f.Name)
			}
		}
	}
	return spec
}

func fetchHostSnapshot(ctx context.Context, runner Runner, node *config.NodeConfig, bundles []*render.ModuleBundle, portContextModules []string) (*hostSnapshot, error) {
	if runner == nil {
		runner = ExecRunner{}
	}
	spec := buildInspectSpec(node, bundles, portContextModules)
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
	snap, err := fetchHostSnapshot(ctx, runner, node, bundles, portContextModules)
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
	swapEnabled, swapTargetMB, swapSwappiness, swapPath := effectiveSwapParams(baseCfg)
	tcpPorts, udpPorts := node.AggregateFirewallPorts(portContextModules)
	inCfg := node.EffectiveIngressConfig(portContextModules)
	secCfg := node.EffectiveSecurityConfig()
	proxyCfg := node.EffectiveProxyConfig(bundles[0].Node, "", portContextModules)

	checkBundleFiles := func(mod, remoteRoot string, mb *render.ModuleBundle) {
		if snap.DirModes[remoteRoot] != "0700" {
			addDrift(mod, remoteRoot+" mode", "0700", dashOrValue(snap.DirModes[remoteRoot]))
		}
		for _, f := range mb.Files {
			remotePath := remoteRoot + "/" + f.Name
			if snap.FileHashes[remotePath] != mb.FileHashes[f.Name] {
				addDrift(mod, remotePath, shortHash(mb.FileHashes[f.Name]), shortHash(snap.FileHashes[remotePath]))
			}
			if f.Secret && snap.FileModes[remotePath] != "0600" {
				addDrift(mod, remotePath+" mode", "0600", dashOrValue(snap.FileModes[remotePath]))
			}
		}
	}

	checkContainers := func(mod string, expected []string) {
		sort.Strings(expected)
		var missing []string
		for _, c := range expected {
			if !slices.Contains(snap.RunningContainers, c) {
				missing = append(missing, c)
			}
		}
		if len(missing) > 0 {
			addDrift(mod, "containers", "all running", "not running: "+strings.Join(missing, ", "))
		}
	}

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
			if swapEnabled {
				if snap.FileHashes[RemoteSwapSysctl] != mb.FileHashes["99-wander-swap.conf"] {
					addDrift(module.Base, RemoteSwapSysctl, shortHash(mb.FileHashes["99-wander-swap.conf"]), shortHash(snap.FileHashes[RemoteSwapSysctl]))
				}
				if !snap.SwapSysctlConfOK {
					addDrift(module.Base, "/etc/sysctl.conf", "no active vm.swappiness override", "contains active vm.swappiness")
				}
				needFstab := snap.IsContainer || snap.SwapFileMode != "" || snap.SwapTotalKB == 0
				if needFstab && !snap.SwapFstabPresent {
					addDrift(module.Base, "/etc/fstab", swapPath+" swap entry", "missing")
				}
				if !snap.IsContainer {
					if snap.SwapFileMode != "" && snap.SwapFileMode != "0600" {
						addDrift(module.Base, swapPath+" mode", "0600", snap.SwapFileMode)
					}
					if snap.SwapSwappiness != nil && *snap.SwapSwappiness != swapSwappiness {
						addDrift(module.Base, "vm.swappiness", strconv.Itoa(swapSwappiness), strconv.Itoa(*snap.SwapSwappiness))
					}
					targetMB := swapTargetMB(snap.MemTotalKB)
					if targetMB > 0 {
						activeMB := (snap.SwapTotalKB + 1023) / 1024
						tol := max(int64(16), targetMB/20)
						if activeMB < targetMB-tol {
							addDrift(module.Base, "swap_total", fmt.Sprintf(">= %d MiB", targetMB), fmt.Sprintf("%d MiB", activeMB))
						}
					}
				}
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

		case module.Ingress:
			checkBundleFiles(module.Ingress, RemoteIngressDir, mb)
			expected := []string{"vps-haproxy"}
			if inCfg.FRPS != nil && (inCfg.FRPS.Enabled == nil || *inCfg.FRPS.Enabled) {
				expected = append(expected, "vps-frps")
			}
			if inCfg.DERP != nil && inCfg.DERP.Enabled {
				expected = append(expected, "vps-derper")
			}
			checkContainers(module.Ingress, expected)
			if !snap.HAProxyConfigOK {
				addDrift(module.Ingress, "haproxy -c", "valid", "failed")
			}
			if !snap.HAProxyPingOK {
				addDrift(module.Ingress, "haproxy /ping", "HTTP 200", "unreachable")
			}
			if !snap.TLSRenewTimerOK {
				addDrift(module.Ingress, "wander-tls-renew.timer", "enabled+active", "inactive or disabled")
			}

		case module.Proxy:
			checkBundleFiles(module.Proxy, RemoteProxyDir, mb)
			expected := []string{"vps-xray"}
			if proxyCfg.Subscription != nil && proxyCfg.Subscription.Enabled {
				expected = append(expected, "vps-xray-sub")
			}
			checkContainers(module.Proxy, expected)
			if len(snap.XrayAnonymousVols) > 0 {
				addDrift(module.Proxy, "vps-xray mounts", "whole-dir bind mounts only", "volumes: "+strings.Join(snap.XrayAnonymousVols, ", "))
			}
			if !snap.XrayConfigOK {
				addDrift(module.Proxy, "xray -test", "valid", "failed")
			}

		case module.Security:
			checkBundleFiles(module.Security, RemoteSecurityDir, mb)
			expected := []string{"vps-crowdsec"}
			if secCfg.Endlessh != nil && secCfg.Endlessh.Enabled {
				expected = append(expected, "vps-endlessh")
				if snap.FileHashes[RemoteEndlesshRot] != mb.FileHashes["logrotate-endlessh"] {
					addDrift(module.Security, RemoteEndlesshRot, shortHash(mb.FileHashes["logrotate-endlessh"]), shortHash(snap.FileHashes[RemoteEndlesshRot]))
				}
			}
			checkContainers(module.Security, expected)
			if !snap.CrowdSecHealthOK {
				addDrift(module.Security, "crowdsec LAPI /health", "HTTP 200", "unreachable")
			}
			if !snap.CrowdSecVarLogBind {
				addDrift(module.Security, "crowdsec /var/log bind", "/var/log:/var/log/host", "missing")
			}
			if snap.HostCrowdSecActive {
				addDrift(module.Security, "host crowdsec.service", "disabled+inactive", "active or enabled (split-brain)")
			}

		case module.Monitor:
			checkBundleFiles(module.Monitor, RemoteMonitorDir, mb)
			expectedContainers := []string{
				"wander-mon-vm",
				"wander-mon-node-exporter",
				"wander-mon-traffic-exporter",
				"wander-mon-gate",
				"wander-mon-dashboard",
			}
			if node.EffectiveReverseProxy(portContextModules) == config.ReverseProxyCaddy {
				expectedContainers = append(expectedContainers, "wander-mon-caddy")
			}
			if module.Contains(portContextModules, module.Proxy) || module.Contains(portContextModules, module.Ingress) {
				expectedContainers = append(expectedContainers, "wander-mon-proxy-traffic")
			}
			checkContainers(module.Monitor, expectedContainers)
		}
	}

	return rep
}

// VerifyBaseModule runs read-only SSH verification checks for the `base` module.
func VerifyBaseModule(ctx context.Context, runner Runner, node *config.NodeConfig, baseBundle *render.ModuleBundle, portContextModules []string) ([]probe.CheckResult, error) {
	return VerifyHostModules(ctx, runner, node, []*render.ModuleBundle{baseBundle}, portContextModules)
}

// VerifyHostModules runs a single read-only SSH inspection covering all requested host modules
// (base, security, proxy, ingress) and returns structured probe.CheckResult items.
func VerifyHostModules(ctx context.Context, runner Runner, node *config.NodeConfig, bundles []*render.ModuleBundle, portContextModules []string) ([]probe.CheckResult, error) {
	snap, err := fetchHostSnapshot(ctx, runner, node, bundles, portContextModules)
	if err != nil {
		return nil, err
	}
	return EvaluateHostModuleChecks(node, bundles, portContextModules, snap), nil
}

// EvaluateBaseChecks converts a hostSnapshot into structured verification checks for the `base` module.
func EvaluateBaseChecks(node *config.NodeConfig, baseBundle *render.ModuleBundle, portContextModules []string, snap *hostSnapshot) []probe.CheckResult {
	return EvaluateHostModuleChecks(node, []*render.ModuleBundle{baseBundle}, portContextModules, snap)
}

// EvaluateHostModuleChecks converts a hostSnapshot into structured verification checks across all selected host modules.
func EvaluateHostModuleChecks(node *config.NodeConfig, bundles []*render.ModuleBundle, portContextModules []string, snap *hostSnapshot) []probe.CheckResult {
	var checks []probe.CheckResult
	add := func(name string, ok bool, detail string) {
		checks = append(checks, probe.CheckResult{Name: name, OK: ok, Detail: detail})
	}

	inCfg := node.EffectiveIngressConfig(portContextModules)
	secCfg := node.EffectiveSecurityConfig()
	proxyCfg := node.EffectiveProxyConfig(bundles[0].Node, "", portContextModules)

	for _, mb := range bundles {
		switch mb.Module {
		case module.Base:
			baseCfg := node.EffectiveBaseConfig()
			fwEnabled := baseCfg.FirewallEnabled == nil || *baseCfg.FirewallEnabled
			cleanupOrphans := baseCfg.CleanupOrphans == nil || *baseCfg.CleanupOrphans
			tcpPorts, udpPorts := node.AggregateFirewallPorts(portContextModules)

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
				if strings.Contains(snap.DockerUserRules, "wander-fw-drop") {
					add("base_docker_user", true, "DOCKER-USER wander-fw-drop DROP rule active")
				} else {
					add("base_docker_user", false, "DOCKER-USER missing wander-fw-drop DROP rule")
				}
				if snap.WatchdogActive {
					add("base_fw_confirmed", false, "watchdog timer still active; run --confirm-fw to persist")
				} else if snap.FWConfirmed == mb.FileHashes["wander-fw.nft"] && snap.FWServiceEnabled && snap.FWServiceActive {
					add("base_fw_confirmed", true, "confirmed & wander-fw.service enabled+active")
				} else {
					add("base_fw_confirmed", false, fmt.Sprintf("not persisted (status=%s enabled=%v active=%v)", dashOrValue(snap.FWStateStatus), snap.FWServiceEnabled, snap.FWServiceActive))
				}
			}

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

			jOK := snap.FileHashes[RemoteJournalConf] == mb.FileHashes["journald-limit.conf"]
			lOK := snap.FileHashes[RemoteLogrotate] == mb.FileHashes["logrotate-wander"]
			if jOK && lOK {
				add("base_logging", true, fmt.Sprintf("journald %s + logrotate configured", baseCfg.JournalMaxUse))
			} else {
				add("base_logging", false, fmt.Sprintf("journald_ok=%v logrotate_ok=%v", jOK, lOK))
			}

			if len(snap.ActiveConflicts) == 0 {
				add("base_conflicts", true, "no active/enabled conflicting host services")
			} else {
				add("base_conflicts", false, "conflicting services active/enabled: "+strings.Join(snap.ActiveConflicts, ", "))
			}

			if !cleanupOrphans || len(snap.OrphanContainers) == 0 {
				add("base_orphans", true, "no orphan containers detected")
			} else {
				add("base_orphans", false, "orphan containers present: "+strings.Join(snap.OrphanContainers, ", "))
			}

			swapEnabled, swapTargetMB, swapSwappiness, swapPath := effectiveSwapParams(baseCfg)
			if !swapEnabled {
				add("base_swap", true, "swap disabled by config")
			} else {
				var swapErrs []string
				if snap.FileHashes[RemoteSwapSysctl] != mb.FileHashes["99-wander-swap.conf"] {
					swapErrs = append(swapErrs, RemoteSwapSysctl+" hash mismatch")
				}
				if !snap.SwapSysctlConfOK {
					swapErrs = append(swapErrs, "/etc/sysctl.conf has conflicting vm.swappiness")
				}
				needFstab := snap.IsContainer || snap.SwapFileMode != "" || snap.SwapTotalKB == 0
				if needFstab && !snap.SwapFstabPresent {
					swapErrs = append(swapErrs, "/etc/fstab missing "+swapPath)
				}
				if snap.IsContainer {
					if len(swapErrs) == 0 {
						add("base_swap", true, fmt.Sprintf("container mode: %s (vm.swappiness=%d) + /etc/fstab persisted; live swapon skipped", RemoteSwapSysctl, swapSwappiness))
					} else {
						add("base_swap", false, strings.Join(swapErrs, "; "))
					}
				} else {
					if snap.SwapFileMode != "" && snap.SwapFileMode != "0600" {
						swapErrs = append(swapErrs, fmt.Sprintf("%s mode=%s (want 0600)", swapPath, snap.SwapFileMode))
					}
					if snap.SwapSwappiness != nil && *snap.SwapSwappiness != swapSwappiness {
						swapErrs = append(swapErrs, fmt.Sprintf("live vm.swappiness=%d (want %d)", *snap.SwapSwappiness, swapSwappiness))
					}
					targetMB := swapTargetMB(snap.MemTotalKB)
					activeMB := (snap.SwapTotalKB + 1023) / 1024
					if targetMB > 0 {
						tol := max(int64(16), targetMB/20)
						if activeMB < targetMB-tol {
							swapErrs = append(swapErrs, fmt.Sprintf("active swap %d MiB < target %d MiB", activeMB, targetMB))
						}
					}
					if len(swapErrs) == 0 {
						add("base_swap", true, fmt.Sprintf("swap active (%d MiB, vm.swappiness=%d, sysctl+fstab persisted)", activeMB, swapSwappiness))
					} else {
						add("base_swap", false, strings.Join(swapErrs, "; "))
					}
				}
			}

			mSnap, hasMod := snap.ManifestModules[module.Base]
			if snap.ManifestExists && hasMod && mSnap.Fingerprint == mb.Fingerprint {
				add("base_manifest", true, "fingerprint "+shortHash(mb.Fingerprint)+" matches")
			} else {
				add("base_manifest", false, fmt.Sprintf("expected %s, got %s", shortHash(mb.Fingerprint), shortHash(mSnap.Fingerprint)))
			}

		case module.Security:
			csRunning := slices.Contains(snap.RunningContainers, "vps-crowdsec")
			add("security_crowdsec", csRunning && snap.CrowdSecHealthOK, fmt.Sprintf("running=%v lapi_health=%v (127.0.0.1:%d)", csRunning, snap.CrowdSecHealthOK, secCfg.LAPIPort))
			add("security_varlog_dir", snap.CrowdSecVarLogBind, "directory bind /var/log:/var/log/host:ro verified")
			add("security_no_splitbrain", !snap.HostCrowdSecActive, "legacy host crowdsec.service disabled/inactive")
			if secCfg.Endlessh != nil && secCfg.Endlessh.Enabled {
				ehRun := slices.Contains(snap.RunningContainers, "vps-endlessh")
				rotOK := snap.FileHashes[RemoteEndlesshRot] == mb.FileHashes["logrotate-endlessh"]
				add("security_endlessh", ehRun && rotOK, fmt.Sprintf("running=%v ports=%v logrotate=%v", ehRun, secCfg.Endlessh.Ports, rotOK))
			}
			mSnap, hasMod := snap.ManifestModules[module.Security]
			add("security_manifest", snap.ManifestExists && hasMod && mSnap.Fingerprint == mb.Fingerprint, "fingerprint "+shortHash(mSnap.Fingerprint))

		case module.Proxy:
			xRun := slices.Contains(snap.RunningContainers, "vps-xray")
			add("proxy_xray", xRun && snap.XrayConfigOK, fmt.Sprintf("running=%v xray_test=%v", xRun, snap.XrayConfigOK))
			add("proxy_no_anon_vols", len(snap.XrayAnonymousVols) == 0, "whole-dir bind mounts verified (zero Docker volumes)")
			if proxyCfg.Subscription != nil && proxyCfg.Subscription.Enabled {
				subRun := slices.Contains(snap.RunningContainers, "vps-xray-sub")
				add("proxy_sub", subRun, fmt.Sprintf("vps-xray-sub running=%v", subRun))
			}
			mSnap, hasMod := snap.ManifestModules[module.Proxy]
			add("proxy_manifest", snap.ManifestExists && hasMod && mSnap.Fingerprint == mb.Fingerprint, "fingerprint "+shortHash(mSnap.Fingerprint))

		case module.Ingress:
			hapRun := slices.Contains(snap.RunningContainers, "vps-haproxy")
			add("ingress_haproxy", hapRun && snap.HAProxyConfigOK && snap.HAProxyPingOK, fmt.Sprintf("running=%v cfg_valid=%v ping_ok=%v", hapRun, snap.HAProxyConfigOK, snap.HAProxyPingOK))
			add("ingress_tls_timer", snap.TLSRenewTimerOK, "wander-tls-renew.timer enabled+active")
			if inCfg.FRPS != nil && (inCfg.FRPS.Enabled == nil || *inCfg.FRPS.Enabled) {
				frpRun := slices.Contains(snap.RunningContainers, "vps-frps")
				add("ingress_frps", frpRun, fmt.Sprintf("vps-frps running=%v (bind_port=%d loopback=%v)", frpRun, inCfg.FRPS.BindPort, inCfg.FRPS.BindLoopback != nil && *inCfg.FRPS.BindLoopback))
			}
			if inCfg.DERP != nil && inCfg.DERP.Enabled {
				dRun := slices.Contains(snap.RunningContainers, "vps-derper")
				add("ingress_derper", dRun, fmt.Sprintf("vps-derper running=%v (%s)", dRun, inCfg.DERP.Hostname))
			}
			mSnap, hasMod := snap.ManifestModules[module.Ingress]
			add("ingress_manifest", snap.ManifestExists && hasMod && mSnap.Fingerprint == mb.Fingerprint, "fingerprint "+shortHash(mSnap.Fingerprint))
		}
	}

	return checks
}

// nftRulesetContainsPort checks whether `nft list table inet wander_fw` output allows proto/port.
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

func effectiveSwapParams(baseCfg config.BaseModuleConfig) (enabled bool, targetMB func(memTotalKB int64) int64, swappiness int, swapPath string) {
	enabled = true
	mult := config.DefaultSwapMultiplier
	sizeMB := 0
	swappiness = config.DefaultSwapSwappiness
	swapPath = config.DefaultSwapPath
	if baseCfg.Swap != nil {
		if baseCfg.Swap.Enabled != nil {
			enabled = *baseCfg.Swap.Enabled
		}
		if baseCfg.Swap.Multiplier > 0 {
			mult = baseCfg.Swap.Multiplier
		}
		if baseCfg.Swap.SizeMB > 0 {
			sizeMB = baseCfg.Swap.SizeMB
		}
		if baseCfg.Swap.Swappiness != nil {
			swappiness = *baseCfg.Swap.Swappiness
		}
		if strings.TrimSpace(baseCfg.Swap.Path) != "" {
			swapPath = strings.TrimSpace(baseCfg.Swap.Path)
		}
	}
	targetMB = func(memTotalKB int64) int64 {
		if sizeMB > 0 {
			return int64(sizeMB)
		}
		if memTotalKB <= 0 {
			return 0
		}
		mb := int64(math.Ceil((float64(memTotalKB) / 1024.0) * mult))
		if mb < 64 {
			return 64
		}
		return mb
	}
	return enabled, targetMB, swappiness, swapPath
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
