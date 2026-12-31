package render

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"text/template"

	"github.com/ylang-ylang/wander-cli/internal/config"
	"github.com/ylang-ylang/wander-cli/internal/module"
)

//go:embed templates
var templateFS embed.FS

const (
	DefaultVMPort                  = 8428
	DefaultNodeExporterPort        = 9100
	DefaultExporterPort            = 8490
	DefaultProxyTrafficSyslogPort  = 8491
	DefaultProxyTrafficMetricsPort = 8492
	DefaultGatePort                = 8481
	DefaultDashboardPort           = 8400
)

// BundleFile is one rendered artifact inside a node deployment bundle.
type BundleFile struct {
	Name    string      `json:"name"`
	Mode    fs.FileMode `json:"mode"`
	Secret  bool        `json:"secret"`
	Content []byte      `json:"-"`
}

// Bundle is the complete rendered deployment directory for one VPS node.
type Bundle struct {
	Node   string       `json:"node"`
	Domain string       `json:"domain"`
	Files  []BundleFile `json:"files"`
}

type dashSource struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type templateData struct {
	NodeName         string
	Title            string
	Domain           string
	Provider         string
	Location         string
	QuotaBytes       int64
	ResetDay         int
	UseCaddy         bool
	DashboardImage   string
	VMPort                  int
	NodeExporterPort        int
	ExporterPort            int
	EnableProxyTraffic      bool
	ProxyTrafficMetricsPort int
	ProxyTrafficSyslogPort  int
	GatePort                int
	DashboardPort           int
	VMAuthUser       string
	VMAuthPass       string
	GateSecret       string
	DashSourcesJSON  string
}

func compactTitle(domain, fallback string) string {
	parts := strings.Split(strings.TrimSpace(domain), ".")
	if len(parts) >= 2 {
		return parts[0] + "." + parts[1]
	}
	if domain != "" {
		return domain
	}
	return fallback
}

func execTemplate(name string, data templateData) ([]byte, error) {
	raw, err := templateFS.ReadFile("templates/" + name)
	if err != nil {
		return nil, fmt.Errorf("read embedded template %s: %w", name, err)
	}
	t := template.New(name).Option("missingkey=error")
	if strings.HasSuffix(name, ".py.tmpl") {
		t = t.Delims("<<<", ">>>")
	}
	tmpl, err := t.Parse(string(raw))
	if err != nil {
		return nil, fmt.Errorf("parse template %s: %w", name, err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("execute template %s: %w", name, err)
	}
	return buf.Bytes(), nil
}

// RenderNode renders the full self-contained monitoring bundle for one VPS node.
func RenderNode(cfg *config.Config, configDir, nodeName string) (*Bundle, error) {
	return renderMonitorBundle(cfg, configDir, nodeName, nil)
}

func renderMonitorBundle(cfg *config.Config, configDir, nodeName string, enabledModules []string) (*Bundle, error) {
	node, ok := cfg.Nodes[nodeName]
	if !ok || node == nil {
		return nil, fmt.Errorf("unknown node %q", nodeName)
	}
	if node.Type != config.NodeTypeVPS {
		return nil, fmt.Errorf("node %q has type %q, expected %q", nodeName, node.Type, config.NodeTypeVPS)
	}

	selfSec, err := config.LoadNodeSecrets(configDir, nodeName)
	if err != nil {
		return nil, fmt.Errorf("load secrets for node %q: %w", nodeName, err)
	}

	peers, err := cfg.ResolvePeers(nodeName)
	if err != nil {
		return nil, err
	}

	// Symmetric DASH_SOURCES order across all nodes: self queries local loopback VM
	// (zero external dependency if peers are unreachable); peers are queried over HTTPS
	// using each peer's own 0600 Basic Auth credentials.
	allNames := append([]string{nodeName}, peers...)
	sort.Strings(allNames)
	sources := make([]dashSource, 0, len(allNames))
	for _, name := range allNames {
		if name == nodeName {
			sources = append(sources, dashSource{
				Name:     name,
				URL:      fmt.Sprintf("http://127.0.0.1:%d", DefaultVMPort),
				Username: selfSec.Username,
				Password: selfSec.Password,
			})
			continue
		}
		peerNode := cfg.Nodes[name]
		peerSec, err := config.LoadNodeSecrets(configDir, name)
		if err != nil {
			return nil, fmt.Errorf("load secrets for peer %q: %w", name, err)
		}
		sources = append(sources, dashSource{
			Name:     name,
			URL:      peerNode.BaseURL("https"),
			Username: peerSec.Username,
			Password: peerSec.Password,
		})
	}
	sourcesJSON, err := json.Marshal(sources)
	if err != nil {
		return nil, fmt.Errorf("marshal DASH_SOURCES: %w", err)
	}

	useCaddy := node.EffectiveReverseProxy(enabledModules) == config.ReverseProxyCaddy
	enableProxyTraffic := module.Contains(enabledModules, module.Proxy) || module.Contains(enabledModules, module.Ingress)
	quotaBytes := int64(math.Round(node.QuotaGiB * 1024 * 1024 * 1024))
	data := templateData{
		NodeName:                nodeName,
		Title:                   compactTitle(node.Domain, nodeName),
		Domain:                  node.Domain,
		Provider:                node.Provider,
		Location:                node.Location,
		QuotaBytes:              quotaBytes,
		ResetDay:                node.ResetDay,
		UseCaddy:                useCaddy,
		DashboardImage:          node.DashboardImage,
		VMPort:                  DefaultVMPort,
		NodeExporterPort:        DefaultNodeExporterPort,
		ExporterPort:            DefaultExporterPort,
		EnableProxyTraffic:      enableProxyTraffic,
		ProxyTrafficMetricsPort: DefaultProxyTrafficMetricsPort,
		ProxyTrafficSyslogPort:  DefaultProxyTrafficSyslogPort,
		GatePort:                DefaultGatePort,
		DashboardPort:           DefaultDashboardPort,
		VMAuthUser:              selfSec.Username,
		VMAuthPass:              selfSec.Password,
		GateSecret:              selfSec.GateSecret,
		DashSourcesJSON:         string(sourcesJSON),
	}

	specs := []struct {
		tmpl   string
		name   string
		mode   fs.FileMode
		secret bool
		only   bool
	}{
		{"compose.yaml.tmpl", "compose.yaml", 0o644, false, true},
		{"gate.py.tmpl", "gate.py", 0o755, false, true},
		{"traffic-exporter.py.tmpl", "traffic-exporter.py", 0o755, false, true},
		{"proxy-traffic-exporter.py.tmpl", "proxy-traffic-exporter.py", 0o755, false, data.EnableProxyTraffic},
		{"vm-scrape.yml.tmpl", "vm-scrape.yml", 0o644, false, true},
		{"vm.env.tmpl", "vm.env", 0o600, true, true},
		{"dashboard.env.tmpl", "dashboard.env", 0o600, true, true},
		{"Caddyfile.tmpl", "Caddyfile", 0o644, false, data.UseCaddy},
	}

	bundle := &Bundle{
		Node:   nodeName,
		Domain: node.Domain,
	}
	for _, spec := range specs {
		if !spec.only {
			continue
		}
		rendered, err := execTemplate(spec.tmpl, data)
		if err != nil {
			return nil, err
		}
		bundle.Files = append(bundle.Files, BundleFile{
			Name:    spec.name,
			Mode:    spec.mode,
			Secret:  spec.secret,
			Content: rendered,
		})
	}
	return bundle, nil
}

// WriteBundle writes a rendered bundle to outDir with strict permissions (0700 dir, 0600 secret files).
func WriteBundle(bundle *Bundle, outDir string) ([]string, error) {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return nil, fmt.Errorf("create output dir %s: %w", outDir, err)
	}
	if err := os.Chmod(outDir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod 0700 %s: %w", outDir, err)
	}

	hasCaddy := false
	hasProxyTraffic := false
	written := make([]string, 0, len(bundle.Files))
	for _, f := range bundle.Files {
		if f.Name == "Caddyfile" {
			hasCaddy = true
		}
		if f.Name == "proxy-traffic-exporter.py" {
			hasProxyTraffic = true
		}
		target := filepath.Join(outDir, f.Name)
		if f.Secret {
			if err := config.WritePrivateFile(target, f.Content); err != nil {
				return nil, err
			}
		} else {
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
		}
		written = append(written, target)
	}

	if !hasCaddy {
		_ = os.Remove(filepath.Join(outDir, "Caddyfile"))
	}
	if !hasProxyTraffic {
		_ = os.Remove(filepath.Join(outDir, "proxy-traffic-exporter.py"))
	}
	return written, nil
}
