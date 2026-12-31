package deploy

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/ylang-ylang/wander-cli/internal/config"
	"github.com/ylang-ylang/wander-cli/internal/module"
	"github.com/ylang-ylang/wander-cli/internal/render"
)

const (
	RemoteStateDir     = "/opt/wander/state"
	RemoteRunsDir      = "/opt/wander/state/runs"
	RemoteLogsDir      = "/opt/wander/state/logs"
	RemoteManifest     = "/opt/wander/state/manifest.json"
	RemoteBaseModDir   = "/opt/wander/base"
	RemoteIngressDir   = "/opt/wander/ingress"
	RemoteProxyDir     = "/opt/wander/proxy"
	RemoteSecurityDir  = "/opt/wander/security"
	RemoteMonitorDir   = RemoteBaseDir // /opt/wander/mon
	RemoteFWDir        = "/etc/wander-fw"
	RemoteFWService    = "/etc/systemd/system/wander-fw.service"
	RemoteJournalConf  = "/etc/systemd/journald.conf.d/wander-limit.conf"
	RemoteLogrotate    = "/etc/logrotate.d/wander"
	RemoteSwapSysctl   = "/etc/sysctl.d/99-wander-swap.conf"
	RemoteEndlesshRot  = "/etc/logrotate.d/wander-endlessh"
)

// ModuleUpOptions controls modular deployment execution over SSH.
type ModuleUpOptions struct {
	DryRun     bool
	Foreground bool
	ConfirmFW  bool
	RunID      string // Optional deterministic override for tests.
}

// ModuleUpResult summarizes a node's modular deployment without ever including secrets.
type ModuleUpResult struct {
	Node               string              `json:"node"`
	Host               string              `json:"host"`
	Domain             string              `json:"domain,omitempty"`
	Modules            []string            `json:"modules"`
	RunID              string              `json:"run_id"`
	Unit               string              `json:"unit,omitempty"`
	Detached           bool                `json:"detached"`
	DryRun             bool                `json:"dry_run"`
	ConfirmFW          bool                `json:"confirm_fw"`
	FirewallStatus     string              `json:"firewall_status,omitempty"`
	SwapStatus         string              `json:"swap_status,omitempty"`
	ModuleFiles        map[string][]string `json:"module_files"`
	ModuleFingerprints map[string]string   `json:"module_fingerprints"`
	RemoteLogPath      string              `json:"remote_log_path,omitempty"`
	InitialCredsPath   string              `json:"initial_creds_path,omitempty"`
	Output             string              `json:"output,omitempty"`
}

type moduleMetaPayload struct {
	Node        string            `json:"node"`
	Module      string            `json:"module"`
	Fingerprint string            `json:"fingerprint"`
	Files       map[string]string `json:"files"`
}

func generateRunID() string {
	buf := make([]byte, 4)
	_, _ = rand.Read(buf)
	return fmt.Sprintf("%s-%s", time.Now().UTC().Format("20060102T150405Z"), hex.EncodeToString(buf))
}

func sanitizeUnitToken(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "node"
	}
	return b.String()
}

// BuildModuleDeployTar packs rendered module bundles, per-module manifest metadata,
// and an idempotent run.sh orchestrator into a single tar archive preserving exact permissions.
func BuildModuleDeployTar(nodeName, runID, unitName string, bundles []*render.ModuleBundle, confirmFW bool) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	now := time.Now().UTC()

	writeEntry := func(name string, mode int64, content []byte) error {
		hdr := &tar.Header{
			Name:    name,
			Mode:    mode,
			Size:    int64(len(content)),
			ModTime: now,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return fmt.Errorf("write tar header %s: %w", name, err)
		}
		if _, err := tw.Write(content); err != nil {
			return fmt.Errorf("write tar body %s: %w", name, err)
		}
		return nil
	}

	useCaddy := false
	useProxyTraffic := false
	modNames := make([]string, 0, len(bundles))

	for _, mb := range bundles {
		modNames = append(modNames, mb.Module)
		for _, f := range mb.Files {
			if mb.Module == module.Monitor && f.Name == "Caddyfile" {
				useCaddy = true
			}
			if mb.Module == module.Monitor && f.Name == "proxy-traffic-exporter.py" {
				useProxyTraffic = true
			}
			if err := writeEntry(path.Join(mb.Module, f.Name), int64(f.Mode.Perm()), f.Content); err != nil {
				return nil, err
			}
		}
		metaBytes, err := json.Marshal(moduleMetaPayload{
			Node:        nodeName,
			Module:      mb.Module,
			Fingerprint: mb.Fingerprint,
			Files:       mb.FileHashes,
		})
		if err != nil {
			return nil, fmt.Errorf("marshal module meta %s: %w", mb.Module, err)
		}
		if err := writeEntry(path.Join("meta", mb.Module+".json"), 0o600, metaBytes); err != nil {
			return nil, err
		}
	}

	runScript := buildRemoteRunScript(nodeName, runID, unitName, modNames, useCaddy, useProxyTraffic, confirmFW)
	if err := writeEntry("run.sh", 0o700, []byte(runScript)); err != nil {
		return nil, err
	}

	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("close tar writer: %w", err)
	}
	return buf.Bytes(), nil
}

func buildRemoteRunScript(nodeName, runID, unitName string, modNames []string, useCaddy, useProxyTraffic, confirmFW bool) string {
	confirmFlag := "0"
	if confirmFW {
		confirmFlag = "1"
	}
	caddyCleanup := ""
	if !useCaddy {
		caddyCleanup = fmt.Sprintf("  rm -f %s/Caddyfile\n", RemoteMonitorDir)
	}
	proxyTrafficPrep := fmt.Sprintf("rm -f %s/proxy-traffic-exporter.py\n", RemoteMonitorDir)
	if useProxyTraffic {
		proxyTrafficPrep = fmt.Sprintf("mkdir -p %s/logs\nchmod 0755 %s/proxy-traffic-exporter.py\n", RemoteProxyDir, RemoteMonitorDir)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, `#!/usr/bin/env bash
set -euo pipefail
umask 077

RUN_ID=%q
UNIT_NAME=%q
NODE_NAME=%q
MODULES_CSV=%q
RUN_DIR="%s/${RUN_ID}"
LOG_FILE="%s/${RUN_ID}.log"
STARTED_AT="$(date -u +%%Y-%%m-%%dT%%H:%%M:%%SZ)"

mkdir -p %s %s %s "${RUN_DIR}"
chmod 0700 /opt/wander %s %s %s "${RUN_DIR}"
printf 'running\n' > "${RUN_DIR}/status"
printf '%%s\n' "${UNIT_NAME}" > "${RUN_DIR}/unit"

on_exit() {
  local rc=$?
  local finished_at
  finished_at="$(date -u +%%Y-%%m-%%dT%%H:%%M:%%SZ)"
  if [ "$rc" -eq 0 ]; then
    printf 'done\n' > "${RUN_DIR}/status"
  else
    printf 'failed\n' > "${RUN_DIR}/status"
  fi
  printf '%%d\n' "$rc" > "${RUN_DIR}/exit_code.tmp"
  chmod 0600 "${RUN_DIR}/exit_code.tmp"
  mv -f "${RUN_DIR}/exit_code.tmp" "${RUN_DIR}/exit_code"
  python3 - "$NODE_NAME" "$RUN_ID" "$UNIT_NAME" "$MODULES_CSV" "$STARTED_AT" "$finished_at" "$rc" "$LOG_FILE" "%s/latest-deploy.json" <<'PYEOF' || true
import json, os, sys
node, run_id, unit, mods, started, finished, rc, log_file, out_path = sys.argv[1:]
payload = {
    "node": node,
    "run_id": run_id,
    "unit": unit,
    "modules": [m for m in mods.split(",") if m],
    "started_at": started,
    "finished_at": finished,
    "exit_code": int(rc),
    "log_path": log_file,
}
tmp = out_path + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(payload, f, indent=2)
    f.write("\n")
os.chmod(tmp, 0o600)
os.replace(tmp, out_path)
PYEOF
  exit "$rc"
}
trap on_exit EXIT

update_manifest() {
  local meta_file="$1"
  python3 - "$meta_file" "$RUN_ID" "%s" <<'PYEOF'
import datetime, json, os, sys
meta_path, run_id, manifest_path = sys.argv[1:]
with open(meta_path, "r", encoding="utf-8") as f:
    meta = json.load(f)
manifest = {"schema_version": 1, "node": meta["node"], "modules": {}}
if os.path.exists(manifest_path):
    try:
        with open(manifest_path, "r", encoding="utf-8") as f:
            existing = json.load(f)
        if isinstance(existing, dict):
            manifest.update(existing)
    except Exception:
        pass
if not isinstance(manifest.get("modules"), dict):
    manifest["modules"] = {}
now = datetime.datetime.now(datetime.timezone.utc).strftime("%%Y-%%m-%%dT%%H:%%M:%%SZ")
manifest["node"] = meta["node"]
manifest["updated_at"] = now
manifest["last_run_id"] = run_id
manifest["modules"][meta["module"]] = {
    "fingerprint": meta["fingerprint"],
    "applied_at": now,
    "files": meta["files"],
}
tmp = manifest_path + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2, sort_keys=True)
    f.write("\n")
os.chmod(tmp, 0o600)
os.replace(tmp, manifest_path)
PYEOF
}

echo "[wander] starting deploy run=${RUN_ID} unit=${UNIT_NAME} node=${NODE_NAME} modules=${MODULES_CSV}"
`, runID, unitName, nodeName, strings.Join(modNames, ","),
		RemoteRunsDir, RemoteLogsDir,
		RemoteStateDir, RemoteRunsDir, RemoteLogsDir,
		RemoteStateDir, RemoteRunsDir, RemoteLogsDir,
		RemoteStateDir, RemoteManifest)

	for _, mod := range modNames {
		switch mod {
		case module.Base:
			fmt.Fprintf(&sb, `
echo "[wander] applying module: base"
mkdir -p %[1]s
chmod 0700 %[1]s
cp -a "${RUN_DIR}/base/." %[1]s/
chmod 0700 %[1]s/apply-base.sh %[1]s/apply-fw.sh %[1]s/rollback-fw.sh
chmod 0600 %[1]s/wander-fw.nft
WANDER_BASE_DIR=%[1]s WANDER_CONFIRM_FW=%[2]s /bin/bash %[1]s/apply-base.sh
update_manifest "${RUN_DIR}/meta/base.json"
echo "[wander] module base applied"
`, RemoteBaseModDir, confirmFlag)

		case module.Security:
			fmt.Fprintf(&sb, `
echo "[wander] applying module: security"
mkdir -p %[1]s
chmod 0700 %[1]s
cp -a "${RUN_DIR}/security/." %[1]s/
chmod 0700 %[1]s/apply-security.sh
/bin/bash %[1]s/apply-security.sh
update_manifest "${RUN_DIR}/meta/security.json"
echo "[wander] module security applied"
`, RemoteSecurityDir)

		case module.Proxy:
			fmt.Fprintf(&sb, `
echo "[wander] applying module: proxy"
mkdir -p %[1]s
chmod 0700 %[1]s
cp -a "${RUN_DIR}/proxy/." %[1]s/
chmod 0700 %[1]s/apply-proxy.sh
chmod 0600 %[1]s/xray/config.json
/bin/bash %[1]s/apply-proxy.sh
update_manifest "${RUN_DIR}/meta/proxy.json"
echo "[wander] module proxy applied"
`, RemoteProxyDir)

		case module.Monitor:
			fmt.Fprintf(&sb, `
echo "[wander] applying module: monitor"
mkdir -p %[1]s %[1]s/data/vm %[1]s/data/vm-gate %[1]s/data/traffic-exporter %[1]s/data/caddy/data %[1]s/data/caddy/config
chmod 0700 %[1]s %[1]s/data %[1]s/data/vm %[1]s/data/vm-gate %[1]s/data/traffic-exporter
cp -a "${RUN_DIR}/monitor/." %[1]s/
%[2]schmod 0600 %[1]s/vm.env %[1]s/dashboard.env
chmod 0755 %[1]s/gate.py %[1]s/traffic-exporter.py
%[3]scd %[1]s
docker compose -f %[1]s/compose.yaml up -d --remove-orphans
docker compose -f %[1]s/compose.yaml ps
update_manifest "${RUN_DIR}/meta/monitor.json"
echo "[wander] module monitor applied"
`, RemoteMonitorDir, caddyCleanup, proxyTrafficPrep)

		case module.Ingress:
			fmt.Fprintf(&sb, `
echo "[wander] applying module: ingress"
mkdir -p %[1]s
chmod 0700 %[1]s
cp -a "${RUN_DIR}/ingress/." %[1]s/
chmod 0700 %[1]s/apply-ingress.sh %[1]s/renew-tls.sh
/bin/bash %[1]s/apply-ingress.sh
update_manifest "${RUN_DIR}/meta/ingress.json"
echo "[wander] module ingress applied"
`, RemoteIngressDir)
		}
	}

	sb.WriteString(`echo "[wander] deploy complete"` + "\n")
	return sb.String()
}

// RemoteModuleLauncherScript builds the SSH remote command that unpacks the tar bundle
// and runs run.sh either detached in system.slice via systemd-run (default) or in foreground.
func RemoteModuleLauncherScript(runID, unitName string, foreground bool) string {
	if foreground {
		return strings.TrimSpace(fmt.Sprintf(`
set -euo pipefail
umask 077
RUN_DIR=%[1]q
LOG_FILE=%[2]q
mkdir -p /opt/wander %[3]s %[4]s %[5]s "${RUN_DIR}"
chmod 0700 /opt/wander %[3]s %[4]s %[5]s "${RUN_DIR}"
tar -xpf - -C "${RUN_DIR}"
chmod 0700 "${RUN_DIR}/run.sh"
/bin/bash "${RUN_DIR}/run.sh" 2>&1 | tee -a "${LOG_FILE}"
`, RemoteRunsDir+"/"+runID, RemoteLogsDir+"/"+runID+".log", RemoteStateDir, RemoteRunsDir, RemoteLogsDir))
	}

	return strings.TrimSpace(fmt.Sprintf(`
set -euo pipefail
umask 077
RUN_DIR=%[1]q
LOG_FILE=%[2]q
UNIT=%[3]q
mkdir -p /opt/wander %[4]s %[5]s %[6]s "${RUN_DIR}"
chmod 0700 /opt/wander %[4]s %[5]s %[6]s "${RUN_DIR}"
tar -xpf - -C "${RUN_DIR}"
chmod 0700 "${RUN_DIR}/run.sh"
: > "${LOG_FILE}"
chmod 0600 "${LOG_FILE}"

if ! command -v systemd-run >/dev/null 2>&1; then
  echo "systemd-run not found on target host (pass --foreground to run directly in SSH session)" >&2
  exit 1
fi

systemd-run \
  --unit="${UNIT}" \
  --collect \
  --property=Slice=system.slice \
  --property="StandardOutput=append:${LOG_FILE}" \
  --property="StandardError=append:${LOG_FILE}" \
  /bin/bash "${RUN_DIR}/run.sh" >/dev/null 2>&1

# Wait for detached system.slice unit to write its atomic exit_code file.
# If this SSH session is terminated mid-flight, the systemd-run unit keeps running undisturbed.
while [ ! -f "${RUN_DIR}/exit_code" ]; do
  sleep 0.25
done
RC="$(cat "${RUN_DIR}/exit_code")"
cat "${LOG_FILE}"
exit "${RC}"
`, RemoteRunsDir+"/"+runID, RemoteLogsDir+"/"+runID+".log", unitName, RemoteStateDir, RemoteRunsDir, RemoteLogsDir))
}

// UpModules deploys any independent combination of rendered modules to a VPS node over SSH.
func UpModules(ctx context.Context, runner Runner, node *config.NodeConfig, bundles []*render.ModuleBundle, opts ModuleUpOptions) (*ModuleUpResult, error) {
	if runner == nil {
		runner = ExecRunner{}
	}
	if len(bundles) == 0 {
		return nil, fmt.Errorf("no modules selected for deployment")
	}

	runID := strings.TrimSpace(opts.RunID)
	if runID == "" {
		runID = generateRunID()
	}
	nodeName := bundles[0].Node
	unitName := fmt.Sprintf("wander-deploy-%s-%s", sanitizeUnitToken(nodeName), runID)

	modNames := make([]string, 0, len(bundles))
	modFiles := make(map[string][]string, len(bundles))
	modFingerprints := make(map[string]string, len(bundles))
	hasMonitor := false
	for _, mb := range bundles {
		modNames = append(modNames, mb.Module)
		modFingerprints[mb.Module] = mb.Fingerprint
		names := make([]string, len(mb.Files))
		for i, f := range mb.Files {
			names[i] = f.Name
		}
		modFiles[mb.Module] = names
		if mb.Module == module.Monitor {
			hasMonitor = true
		}
	}

	res := &ModuleUpResult{
		Node:               nodeName,
		Host:               node.Host,
		Domain:             node.Domain,
		Modules:            modNames,
		RunID:              runID,
		Unit:               unitName,
		Detached:           !opts.Foreground,
		DryRun:             opts.DryRun,
		ConfirmFW:          opts.ConfirmFW,
		ModuleFiles:        modFiles,
		ModuleFingerprints: modFingerprints,
		RemoteLogPath:      fmt.Sprintf("%s/%s.log", RemoteLogsDir, runID),
	}
	if hasMonitor {
		res.InitialCredsPath = RemoteHostCreds
	}
	if opts.DryRun {
		return res, nil
	}

	archive, err := BuildModuleDeployTar(nodeName, runID, unitName, bundles, opts.ConfirmFW)
	if err != nil {
		return nil, err
	}
	remoteCmd := RemoteModuleLauncherScript(runID, unitName, opts.Foreground)
	args, err := SSHArgs(node, remoteCmd)
	if err != nil {
		return nil, err
	}

	stdout, stderr, err := runner.Run(ctx, args, bytes.NewReader(archive))
	res.Output = strings.TrimSpace(stdout)
	res.FirewallStatus = extractStatusLine(stdout, "WANDER_FW_STATUS=")
	res.SwapStatus = extractStatusLine(stdout, "WANDER_SWAP_STATUS=")
	if err != nil {
		outStr := strings.TrimSpace(stdout)
		errStr := strings.TrimSpace(stderr)
		var msg string
		switch {
		case outStr != "" && errStr != "":
			msg = errStr + "\n" + outStr
		case outStr != "":
			msg = outStr
		default:
			msg = errStr
		}
		return res, fmt.Errorf("ssh deploy %s (%s) [run=%s unit=%s]: %w (%s)", nodeName, node.Host, runID, unitName, err, msg)
	}
	return res, nil
}

func extractStatusLine(output, prefix string) string {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, prefix) {
			return strings.TrimPrefix(line, prefix)
		}
	}
	return ""
}

// TLSRenewResult holds the structured output of `wander vps tls renew`.
type TLSRenewResult struct {
	Node     string            `json:"node"`
	Host     string            `json:"host"`
	TLSMode  string            `json:"tls_mode"`
	Certs    map[string]string `json:"certs"`
	Reloaded []string          `json:"reloaded"`
}

// RenewTLS invokes `/opt/wander/ingress/renew-tls.sh` on a node with ingress enabled.
func RenewTLS(ctx context.Context, runner Runner, node *config.NodeConfig, nodeName string, force bool) (*TLSRenewResult, error) {
	if runner == nil {
		runner = ExecRunner{}
	}
	remoteCmd := RemoteIngressDir + "/renew-tls.sh"
	if force {
		remoteCmd += " --force"
	}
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
		return nil, fmt.Errorf("tls renew on %s (%s): %w (%s)", nodeName, node.Host, err, msg)
	}
	var parsed struct {
		TLSMode  string            `json:"tls_mode"`
		Certs    map[string]string `json:"certs"`
		Reloaded []string          `json:"reloaded"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &parsed); err != nil {
		return nil, fmt.Errorf("parse tls renew output on %s: %w (output: %q)", nodeName, err, strings.TrimSpace(stdout))
	}
	return &TLSRenewResult{
		Node:     nodeName,
		Host:     node.Host,
		TLSMode:  parsed.TLSMode,
		Certs:    parsed.Certs,
		Reloaded: parsed.Reloaded,
	}, nil
}
