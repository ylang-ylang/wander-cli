package render

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/template"

	"github.com/ylang-ylang/wander-cli/internal/config"
	"github.com/ylang-ylang/wander-cli/internal/module"
)

// ModuleBundle represents one independently rendered capability module for a node.
type ModuleBundle struct {
	Module      string            `json:"module"`
	Node        string            `json:"node"`
	Domain      string            `json:"domain,omitempty"`
	Fingerprint string            `json:"fingerprint"`
	FileHashes  map[string]string `json:"file_hashes"`
	Files       []BundleFile      `json:"files"`
}

type baseTemplateData struct {
	NodeName         string
	FirewallEnabled  bool
	SSHDPort         int
	AllowedTCPPorts  []int
	AllowedUDPPorts  []int
	AllowedTCPExpr   string
	AllowedUDPExpr   string
	WatchdogSeconds  int
	JournalMaxUse    string
	ConflictServices []string
	OrphanContainers []string
	CleanupOrphans   bool
	SwapEnabled      bool
	SwapMultiplier   string
	SwapSizeMB       int
	SwapSwappiness   int
	SwapPath         string
}

func formatNFTPortExpr(ports []int) string {
	if len(ports) == 0 {
		return ""
	}
	if len(ports) == 1 {
		return strconv.Itoa(ports[0])
	}
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

func execBaseTemplate(name string, data baseTemplateData) ([]byte, error) {
	raw, err := templateFS.ReadFile("templates/base/" + name)
	if err != nil {
		return nil, fmt.Errorf("read embedded base template %s: %w", name, err)
	}
	tmpl, err := template.New(name).Option("missingkey=error").Parse(string(raw))
	if err != nil {
		return nil, fmt.Errorf("parse base template %s: %w", name, err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("execute base template %s: %w", name, err)
	}
	return buf.Bytes(), nil
}

// ComputeFingerprint computes a deterministic SHA-256 fingerprint over a bundle's files
// and returns per-file SHA-256 hex hashes.
func ComputeFingerprint(files []BundleFile) (string, map[string]string) {
	sorted := make([]BundleFile, len(files))
	copy(sorted, files)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Name < sorted[j].Name
	})

	hashes := make(map[string]string, len(sorted))
	h := sha256.New()
	for _, f := range sorted {
		sum := sha256.Sum256(f.Content)
		hexSum := hex.EncodeToString(sum[:])
		hashes[f.Name] = hexSum
		fmt.Fprintf(h, "%s %04o %s\n", f.Name, f.Mode.Perm(), hexSum)
	}
	return hex.EncodeToString(h.Sum(nil)), hashes
}

// RenderBaseModule renders the independent `base` host-baseline module for one VPS node.
// Public ports from other enabled modules in enabledModules are aggregated automatically
// (optional synergy); when only `base` is enabled, only sshd_port and explicit base ports are opened.
func RenderBaseModule(cfg *config.Config, nodeName string, enabledModules []string) (*ModuleBundle, error) {
	node, ok := cfg.Nodes[nodeName]
	if !ok || node == nil {
		return nil, fmt.Errorf("unknown node %q", nodeName)
	}
	if node.Type != config.NodeTypeVPS {
		return nil, fmt.Errorf("node %q has type %q, expected %q", nodeName, node.Type, config.NodeTypeVPS)
	}

	baseCfg := node.EffectiveBaseConfig()
	tcpPorts, udpPorts := node.AggregateFirewallPorts(enabledModules)

	fwEnabled := true
	if baseCfg.FirewallEnabled != nil {
		fwEnabled = *baseCfg.FirewallEnabled
	}
	cleanupOrphans := true
	if baseCfg.CleanupOrphans != nil {
		cleanupOrphans = *baseCfg.CleanupOrphans
	}
	swapEnabled := true
	swapMultiplier := config.DefaultSwapMultiplier
	swapSizeMB := 0
	swapSwappiness := config.DefaultSwapSwappiness
	swapPath := config.DefaultSwapPath
	if baseCfg.Swap != nil {
		if baseCfg.Swap.Enabled != nil {
			swapEnabled = *baseCfg.Swap.Enabled
		}
		if baseCfg.Swap.Multiplier > 0 {
			swapMultiplier = baseCfg.Swap.Multiplier
		}
		if baseCfg.Swap.SizeMB > 0 {
			swapSizeMB = baseCfg.Swap.SizeMB
		}
		if baseCfg.Swap.Swappiness != nil {
			swapSwappiness = *baseCfg.Swap.Swappiness
		}
		if strings.TrimSpace(baseCfg.Swap.Path) != "" {
			swapPath = strings.TrimSpace(baseCfg.Swap.Path)
		}
	}

	data := baseTemplateData{
		NodeName:         nodeName,
		FirewallEnabled:  fwEnabled,
		SSHDPort:         baseCfg.SSHDPort,
		AllowedTCPPorts:  tcpPorts,
		AllowedUDPPorts:  udpPorts,
		AllowedTCPExpr:   formatNFTPortExpr(tcpPorts),
		AllowedUDPExpr:   formatNFTPortExpr(udpPorts),
		WatchdogSeconds:  baseCfg.WatchdogSeconds,
		JournalMaxUse:    baseCfg.JournalMaxUse,
		ConflictServices: baseCfg.ConflictServices,
		OrphanContainers: baseCfg.OrphanContainers,
		CleanupOrphans:   cleanupOrphans,
		SwapEnabled:      swapEnabled,
		SwapMultiplier:   strconv.FormatFloat(swapMultiplier, 'f', -1, 64),
		SwapSizeMB:       swapSizeMB,
		SwapSwappiness:   swapSwappiness,
		SwapPath:         swapPath,
	}

	specs := []struct {
		tmpl string
		name string
		mode fs.FileMode
		only bool
	}{
		{"wander-fw.nft.tmpl", "wander-fw.nft", 0o600, true},
		{"apply-fw.sh.tmpl", "apply-fw.sh", 0o700, true},
		{"rollback-fw.sh.tmpl", "rollback-fw.sh", 0o700, true},
		{"wander-fw.service.tmpl", "wander-fw.service", 0o644, true},
		{"journald-limit.conf.tmpl", "journald-limit.conf", 0o644, true},
		{"logrotate-wander.tmpl", "logrotate-wander", 0o644, true},
		{"99-wander-swap.conf.tmpl", "99-wander-swap.conf", 0o644, swapEnabled},
		{"apply-base.sh.tmpl", "apply-base.sh", 0o700, true},
	}

	files := make([]BundleFile, 0, len(specs))
	for _, sp := range specs {
		if !sp.only {
			continue
		}
		rendered, err := execBaseTemplate(sp.tmpl, data)
		if err != nil {
			return nil, err
		}
		files = append(files, BundleFile{
			Name:    sp.name,
			Mode:    sp.mode,
			Secret:  false,
			Content: rendered,
		})
	}
	fp, hashes := ComputeFingerprint(files)
	return &ModuleBundle{
		Module:      module.Base,
		Node:        nodeName,
		Domain:      node.Domain,
		Fingerprint: fp,
		FileHashes:  hashes,
		Files:       files,
	}, nil
}

// RenderModule renders one specified module for a node.
// enabledModules is the full set of modules enabled on the node (used for optional cross-module synergy
// such as base port aggregation, proxy/ingress loopback routing, and monitor HAProxy fronting).
func RenderModule(cfg *config.Config, configDir, nodeName, modName string, enabledModules []string) (*ModuleBundle, error) {
	norm, err := module.Normalize(modName)
	if err != nil {
		return nil, err
	}
	switch norm {
	case module.Base:
		return RenderBaseModule(cfg, nodeName, enabledModules)
	case module.Ingress:
		return RenderIngressModule(cfg, configDir, nodeName, enabledModules)
	case module.Proxy:
		return RenderProxyModule(cfg, configDir, nodeName, enabledModules)
	case module.Security:
		return RenderSecurityModule(cfg, nodeName)
	case module.Monitor:
		b, err := renderMonitorBundle(cfg, configDir, nodeName, enabledModules)
		if err != nil {
			return nil, err
		}
		fp, hashes := ComputeFingerprint(b.Files)
		return &ModuleBundle{
			Module:      module.Monitor,
			Node:        b.Node,
			Domain:      b.Domain,
			Fingerprint: fp,
			FileHashes:  hashes,
			Files:       b.Files,
		}, nil
	default:
		return nil, fmt.Errorf("unknown module %q", norm)
	}
}

// RenderModules renders all requested independent modules for a node in canonical apply order.
// portContextModules determines which modules contribute public ports when rendering `base`
// (typically the union of node's declared modules and the currently requested modules).
func RenderModules(cfg *config.Config, configDir, nodeName string, requestedModules, portContextModules []string) ([]*ModuleBundle, error) {
	ordered, err := module.SortAndValidate(requestedModules)
	if err != nil {
		return nil, err
	}
	bundles := make([]*ModuleBundle, 0, len(ordered))
	for _, mod := range ordered {
		mb, err := RenderModule(cfg, configDir, nodeName, mod, portContextModules)
		if err != nil {
			return nil, err
		}
		bundles = append(bundles, mb)
	}
	return bundles, nil
}

// WriteModuleBundle writes a single rendered module into outDir with strict permissions.
func WriteModuleBundle(mb *ModuleBundle, outDir string) ([]string, error) {
	if mb.Module == module.Monitor {
		return WriteBundle(&Bundle{
			Node:   mb.Node,
			Domain: mb.Domain,
			Files:  mb.Files,
		}, outDir)
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return nil, fmt.Errorf("create output dir %s: %w", outDir, err)
	}
	if err := os.Chmod(outDir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod 0700 %s: %w", outDir, err)
	}
	written := make([]string, 0, len(mb.Files))
	for _, f := range mb.Files {
		target := filepath.Join(outDir, filepath.FromSlash(f.Name))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return nil, fmt.Errorf("create parent dir for %s: %w", target, err)
		}
		if f.Secret {
			if err := config.WritePrivateFile(target, f.Content); err != nil {
				return nil, err
			}
			written = append(written, target)
			continue
		}
		tmp := target + ".tmp"
		if err := os.WriteFile(tmp, f.Content, f.Mode); err != nil {
			return nil, fmt.Errorf("write %s: %w", target, err)
		}
		if err := os.Chmod(tmp, f.Mode); err != nil {
			_ = os.Remove(tmp)
			return nil, fmt.Errorf("chmod %s: %w", target, err)
		}
		if err := os.Rename(tmp, target); err != nil {
			_ = os.Remove(tmp)
			return nil, fmt.Errorf("replace %s: %w", target, err)
		}
		written = append(written, target)
	}
	return written, nil
}
