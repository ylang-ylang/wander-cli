package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/ylang-ylang/wander-cli/internal/module"
)

const (
	DefaultConfigFileName = "wander.toml"
	DefaultSecretsDirName = "secrets"
	DefaultCFTokenRelPath = "secrets/cloudflare.token"

	DefaultDashboardImage = "ghcr.io/ylang-ylang/wander-dashboard:latest"
	DefaultDNSProvider    = "cloudflare"
	DefaultReverseProxy   = "caddy"
	DefaultSSHUser        = "root"
	DefaultSSHPort        = 22
	DefaultQuotaGiB       = 500
	DefaultResetDay       = 1
	DefaultWatchdogSec    = 180
	DefaultJournalMaxUse  = "100M"
	DefaultSwapMultiplier = 2.0
	DefaultSwapSwappiness = 15
	DefaultSwapPath       = "/swapfile"

	NodeTypeVPS       = "vps"
	ReverseProxyCaddy = "caddy"
	ReverseProxyNone  = "none"
)

var (
	nodeNameRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	domainRe       = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	journalSizeRe  = regexp.MustCompile(`^[1-9][0-9]*[KMG]?$`)
	serviceNameRe  = regexp.MustCompile(`^[a-zA-Z0-9@._-]+$`)
	containerRe    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	swapPathRe     = regexp.MustCompile(`^/[a-zA-Z0-9._/-]+$`)
	defaultConflicts = []string{"crowdsec.service", "crowdsec-firewall-bouncer.service"}
)

// Paths holds resolved configuration and secrets filesystem locations.
type Paths struct {
	ConfigDir  string
	ConfigFile string
	SecretsDir string
}

// ResolvePaths determines config locations from --config, WANDER_CONFIG, or ~/.config/wander.
func ResolvePaths(override string) (Paths, error) {
	raw := strings.TrimSpace(override)
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("WANDER_CONFIG"))
	}
	if raw == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return Paths{}, fmt.Errorf("resolve home directory: %w", err)
		}
		dir := filepath.Join(home, ".config", "wander")
		return Paths{
			ConfigDir:  dir,
			ConfigFile: filepath.Join(dir, DefaultConfigFileName),
			SecretsDir: filepath.Join(dir, DefaultSecretsDirName),
		}, nil
	}
	expanded, err := ExpandHome(raw)
	if err != nil {
		return Paths{}, err
	}
	abs, err := filepath.Abs(expanded)
	if err != nil {
		return Paths{}, fmt.Errorf("resolve config path %q: %w", raw, err)
	}
	if strings.HasSuffix(strings.ToLower(abs), ".toml") {
		dir := filepath.Dir(abs)
		return Paths{
			ConfigDir:  dir,
			ConfigFile: abs,
			SecretsDir: filepath.Join(dir, DefaultSecretsDirName),
		}, nil
	}
	return Paths{
		ConfigDir:  abs,
		ConfigFile: filepath.Join(abs, DefaultConfigFileName),
		SecretsDir: filepath.Join(abs, DefaultSecretsDirName),
	}, nil
}

// ExpandHome replaces a leading "~/" with the current user's home directory.
func ExpandHome(path string) (string, error) {
	if path == "~" {
		return os.UserHomeDir()
	}
	if strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory: %w", err)
		}
		return filepath.Join(home, path[2:]), nil
	}
	return path, nil
}

// Config is the declarative, secret-free ~/.config/wander/wander.toml schema.
type Config struct {
	BaseDomain string                 `toml:"base_domain" json:"base_domain"`
	DNS        DNSConfig              `toml:"dns" json:"dns"`
	Nodes      map[string]*NodeConfig `toml:"nodes" json:"nodes"`
}

// DNSConfig holds declarative DNS provider metadata (never the raw token).
type DNSConfig struct {
	Provider  string `toml:"provider" json:"provider"`
	ZoneID    string `toml:"zone_id" json:"zone_id"`
	TokenFile string `toml:"token_file" json:"token_file"`
	Resolvers string `toml:"resolvers" json:"resolvers,omitempty"`
}

// Validate checks optional DNS resolver metadata.
func (d DNSConfig) Validate() error {
	if r := strings.TrimSpace(d.Resolvers); r != "" {
		if strings.ContainsAny(r, " \t\r\n") {
			return errors.New("dns.resolvers must not contain whitespace")
		}
		for _, part := range strings.Split(r, ",") {
			if !strings.HasPrefix(part, "https://") {
				return fmt.Errorf("dns.resolvers entry %q must start with https://", part)
			}
		}
	}
	return nil
}

// PeerSpec supports either peers = "auto" (all other vps nodes) or peers = ["a", "b"].
type PeerSpec struct {
	Auto  bool     `json:"auto"`
	Nodes []string `json:"nodes,omitempty"`
}

func AutoPeers() PeerSpec {
	return PeerSpec{Auto: true}
}

func (p *PeerSpec) UnmarshalTOML(data any) error {
	switch v := data.(type) {
	case string:
		trimmed := strings.TrimSpace(strings.ToLower(v))
		switch trimmed {
		case "", "auto":
			p.Auto = true
			p.Nodes = nil
			return nil
		case "none":
			p.Auto = false
			p.Nodes = nil
			return nil
		default:
			p.Auto = false
			p.Nodes = []string{trimmed}
			return nil
		}
	case []any:
		var out []string
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return fmt.Errorf("peers list elements must be strings")
			}
			trimmed := strings.TrimSpace(strings.ToLower(s))
			if trimmed == "" {
				continue
			}
			if trimmed == "auto" {
				p.Auto = true
				p.Nodes = nil
				return nil
			}
			out = append(out, trimmed)
		}
		p.Auto = false
		p.Nodes = out
		return nil
	default:
		return fmt.Errorf("peers must be \"auto\" or a list of node names")
	}
}

// SwapConfig holds declarative host swapfile configuration under [nodes.<name>.base.swap].
// Defaults to enabled with 2x host physical RAM, vm.swappiness = 15, and path = "/swapfile".
type SwapConfig struct {
	Enabled    *bool   `toml:"enabled" json:"enabled,omitempty"`
	Multiplier float64 `toml:"multiplier" json:"multiplier,omitempty"`
	SizeMB     int     `toml:"size_mb" json:"size_mb,omitempty"`
	Swappiness *int    `toml:"swappiness" json:"swappiness,omitempty"`
	Path       string  `toml:"path" json:"path,omitempty"`
}

// BaseModuleConfig holds declarative host baseline configuration under [nodes.<name>.base].
type BaseModuleConfig struct {
	FirewallEnabled  *bool       `toml:"firewall_enabled" json:"firewall_enabled,omitempty"`
	SSHDPort         int         `toml:"sshd_port" json:"sshd_port,omitempty"`
	AllowedTCPPorts  []int       `toml:"allowed_tcp_ports" json:"allowed_tcp_ports,omitempty"`
	AllowedUDPPorts  []int       `toml:"allowed_udp_ports" json:"allowed_udp_ports,omitempty"`
	WatchdogSeconds  int         `toml:"watchdog_seconds" json:"watchdog_seconds,omitempty"`
	JournalMaxUse    string      `toml:"journal_max_use" json:"journal_max_use,omitempty"`
	ConflictServices []string    `toml:"conflict_services" json:"conflict_services,omitempty"`
	OrphanContainers []string    `toml:"orphan_containers" json:"orphan_containers,omitempty"`
	CleanupOrphans   *bool       `toml:"cleanup_orphans" json:"cleanup_orphans,omitempty"`
	Swap             *SwapConfig `toml:"swap" json:"swap,omitempty"`
}

// EffectiveBaseConfig returns a resolved BaseModuleConfig with defaults populated.
// Note: public ports for other modules (e.g. monitor/caddy 80,443) are NOT hardcoded here;
// they are aggregated dynamically by AggregateFirewallPorts only when those modules are enabled.
func (n *NodeConfig) EffectiveBaseConfig() BaseModuleConfig {
	fwEnabled := true
	cleanupOrphans := true
	swapEnabled := true
	swapSwappiness := DefaultSwapSwappiness
	res := BaseModuleConfig{
		FirewallEnabled:  &fwEnabled,
		SSHDPort:         n.SSHPort,
		WatchdogSeconds:  DefaultWatchdogSec,
		JournalMaxUse:    DefaultJournalMaxUse,
		ConflictServices: append([]string(nil), defaultConflicts...),
		CleanupOrphans:   &cleanupOrphans,
		Swap: &SwapConfig{
			Enabled:    &swapEnabled,
			Multiplier: DefaultSwapMultiplier,
			SizeMB:     0,
			Swappiness: &swapSwappiness,
			Path:       DefaultSwapPath,
		},
	}
	if n.Base == nil {
		return res
	}
	if n.Base.FirewallEnabled != nil {
		v := *n.Base.FirewallEnabled
		res.FirewallEnabled = &v
	}
	if n.Base.SSHDPort > 0 {
		res.SSHDPort = n.Base.SSHDPort
	}
	if n.Base.AllowedTCPPorts != nil {
		res.AllowedTCPPorts = append([]int(nil), n.Base.AllowedTCPPorts...)
	}
	if n.Base.AllowedUDPPorts != nil {
		res.AllowedUDPPorts = append([]int(nil), n.Base.AllowedUDPPorts...)
	}
	if n.Base.WatchdogSeconds > 0 {
		res.WatchdogSeconds = n.Base.WatchdogSeconds
	}
	if strings.TrimSpace(n.Base.JournalMaxUse) != "" {
		res.JournalMaxUse = strings.TrimSpace(n.Base.JournalMaxUse)
	}
	if n.Base.ConflictServices != nil {
		res.ConflictServices = append([]string(nil), n.Base.ConflictServices...)
	}
	if n.Base.OrphanContainers != nil {
		res.OrphanContainers = append([]string(nil), n.Base.OrphanContainers...)
	}
	if n.Base.CleanupOrphans != nil {
		v := *n.Base.CleanupOrphans
		res.CleanupOrphans = &v
	}
	if n.Base.Swap != nil {
		sw := n.Base.Swap
		if sw.Enabled != nil {
			v := *sw.Enabled
			res.Swap.Enabled = &v
		}
		if sw.Multiplier > 0 {
			res.Swap.Multiplier = sw.Multiplier
		}
		if sw.SizeMB > 0 {
			res.Swap.SizeMB = sw.SizeMB
		}
		if sw.Swappiness != nil {
			v := *sw.Swappiness
			res.Swap.Swappiness = &v
		}
		if strings.TrimSpace(sw.Path) != "" {
			res.Swap.Path = filepath.Clean(strings.TrimSpace(sw.Path))
		}
	}
	return res
}

// DeclaredModulePorts returns the public TCP and UDP ports required by a single enabled module
// in the context of all enabled modules on the node.
// Modules remain independent: a module contributes ports to base firewall only when enabled alongside base.
func (n *NodeConfig) DeclaredModulePorts(modName string, enabledModules []string) (tcp []int, udp []int) {
	switch modName {
	case module.Ingress:
		in := n.EffectiveIngressConfig(enabledModules)
		if in.PublicHTTPPort != nil && *in.PublicHTTPPort > 0 {
			tcp = append(tcp, *in.PublicHTTPPort)
		}
		if in.PublicHTTPSPort > 0 {
			tcp = append(tcp, in.PublicHTTPSPort)
		}
		if in.FRPS != nil && (in.FRPS.Enabled == nil || *in.FRPS.Enabled) {
			// Only open FRPS bind_port publicly when NOT loopback-only (frp-over-xray).
			if in.FRPS.BindLoopback == nil || !*in.FRPS.BindLoopback {
				tcp = append(tcp, in.FRPS.BindPort)
			}
		}
		if in.DERP != nil && in.DERP.Enabled && (in.DERP.STUN == nil || *in.DERP.STUN) {
			udp = append(udp, in.DERP.STUNPort)
		}
	case module.Proxy:
		// Standalone proxy (without ingress) listens directly on public_port (default 443).
		// When ingress is enabled, HAProxy owns 443 and forwards SNI to loopback proxy.
		if !module.Contains(enabledModules, module.Ingress) {
			p := n.EffectiveProxyConfig("", "", enabledModules)
			if p.PublicPort > 0 {
				tcp = append(tcp, p.PublicPort)
			}
		}
	case module.Security:
		sec := n.EffectiveSecurityConfig()
		if sec.Endlessh != nil && sec.Endlessh.Enabled {
			tcp = append(tcp, sec.Endlessh.Ports...)
		}
	case module.Monitor:
		// Only standalone Caddy needs public 80/443; HAProxy/none modes bind loopback.
		if n.EffectiveReverseProxy(enabledModules) == ReverseProxyCaddy {
			tcp = append(tcp, 80, 443)
		}
	}
	return tcp, udp
}

// AggregateFirewallPorts returns deduplicated, sorted public TCP and UDP ports
// (excluding sshd_port which gets its own dedicated nft rule) aggregated across
// base.allowed_*_ports and every enabled module in enabledModules.
func (n *NodeConfig) AggregateFirewallPorts(enabledModules []string) (tcpPorts []int, udpPorts []int) {
	baseCfg := n.EffectiveBaseConfig()
	tcpSet := make(map[int]bool)
	udpSet := make(map[int]bool)

	for _, p := range baseCfg.AllowedTCPPorts {
		if p > 0 && p != baseCfg.SSHDPort {
			tcpSet[p] = true
		}
	}
	for _, p := range baseCfg.AllowedUDPPorts {
		if p > 0 {
			udpSet[p] = true
		}
	}
	for _, mod := range enabledModules {
		t, u := n.DeclaredModulePorts(mod, enabledModules)
		for _, p := range t {
			if p > 0 && p != baseCfg.SSHDPort {
				tcpSet[p] = true
			}
		}
		for _, p := range u {
			if p > 0 {
				udpSet[p] = true
			}
		}
	}

	for p := range tcpSet {
		tcpPorts = append(tcpPorts, p)
	}
	for p := range udpSet {
		udpPorts = append(udpPorts, p)
	}
	sort.Ints(tcpPorts)
	sort.Ints(udpPorts)
	return tcpPorts, udpPorts
}

// NodeConfig represents one managed node in wander.toml.
type NodeConfig struct {
	Type           string                `toml:"type" json:"type"`
	Host           string                `toml:"host" json:"host"`
	SSHUser        string                `toml:"ssh_user" json:"ssh_user"`
	SSHPort        int                   `toml:"ssh_port" json:"ssh_port"`
	SSHKey         string                `toml:"ssh_key" json:"ssh_key,omitempty"`
	PublicIP       string                `toml:"public_ip" json:"public_ip"`
	Domain         string                `toml:"domain" json:"domain"`
	Provider       string                `toml:"provider" json:"provider,omitempty"`
	Location       string                `toml:"location" json:"location,omitempty"`
	QuotaGiB       float64               `toml:"quota_gib" json:"quota_gib"`
	ResetDay       int                   `toml:"reset_day" json:"reset_day"`
	ReverseProxy   string                `toml:"reverse_proxy" json:"reverse_proxy"`
	DashboardImage string                `toml:"dashboard_image" json:"dashboard_image"`
	Peers          PeerSpec              `toml:"peers" json:"peers"`
	EndpointURL    string                `toml:"endpoint_url" json:"endpoint_url,omitempty"`
	Modules        []string              `toml:"modules" json:"modules,omitempty"`
	Base           *BaseModuleConfig     `toml:"base" json:"base,omitempty"`
	Ingress        *IngressModuleConfig  `toml:"ingress" json:"ingress,omitempty"`
	Proxy          *ProxyModuleConfig    `toml:"proxy" json:"proxy,omitempty"`
	Security       *SecurityModuleConfig `toml:"security" json:"security,omitempty"`

	peersPresent bool
}

// ValidateNodeName ensures a node name is safe for domains, filenames, and PromQL labels.
func ValidateNodeName(name string) error {
	if name == "" {
		return errors.New("node name is required")
	}
	if name == "all" {
		return errors.New("node name \"all\" is reserved")
	}
	if !nodeNameRe.MatchString(name) {
		return fmt.Errorf("invalid node name %q: must match %s", name, nodeNameRe.String())
	}
	return nil
}

// ValidateDomain checks a lowercase FQDN without scheme or path.
func ValidateDomain(domain string) error {
	d := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(domain, ".")))
	if d == "" || len(d) > 253 || !domainRe.MatchString(d) {
		return fmt.Errorf("invalid domain %q", domain)
	}
	return nil
}

// ValidateIP validates an IPv4 or IPv6 literal.
func ValidateIP(ip string) error {
	if net.ParseIP(strings.TrimSpace(ip)) == nil {
		return fmt.Errorf("invalid IP address %q", ip)
	}
	return nil
}

// DeriveMonitorDomain builds mon.<name>.<base_domain>.
func DeriveMonitorDomain(nodeName, baseDomain string) (string, error) {
	if err := ValidateNodeName(nodeName); err != nil {
		return "", err
	}
	base := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(baseDomain, ".")))
	if base == "" {
		return "", errors.New("base_domain is empty; set base_domain in wander.toml or pass --domain")
	}
	domain := fmt.Sprintf("mon.%s.%s", nodeName, base)
	if err := ValidateDomain(domain); err != nil {
		return "", err
	}
	return domain, nil
}

// ApplyDefaults fills missing optional fields on a node config.
func (n *NodeConfig) ApplyDefaults(name, baseDomain string) error {
	if n.Type == "" {
		n.Type = NodeTypeVPS
	}
	if n.SSHUser == "" {
		n.SSHUser = DefaultSSHUser
	}
	if n.SSHPort == 0 {
		n.SSHPort = DefaultSSHPort
	}
	if n.PublicIP == "" && net.ParseIP(strings.TrimSpace(n.Host)) != nil {
		n.PublicIP = strings.TrimSpace(n.Host)
	}
	if n.Domain == "" && baseDomain != "" {
		d, err := DeriveMonitorDomain(name, baseDomain)
		if err != nil {
			return err
		}
		n.Domain = d
	}
	if n.ResetDay == 0 {
		n.ResetDay = DefaultResetDay
	}
	if n.ReverseProxy == "" {
		n.ReverseProxy = DefaultReverseProxy
	}
	if n.DashboardImage == "" {
		n.DashboardImage = DefaultDashboardImage
	}
	if !n.peersPresent && !n.Peers.Auto && len(n.Peers.Nodes) == 0 {
		n.Peers = AutoPeers()
	}
	return nil
}

// Validate checks a NodeConfig for structural validity.
func (n *NodeConfig) Validate(name string) error {
	if err := ValidateNodeName(name); err != nil {
		return err
	}
	if n.Type != NodeTypeVPS {
		return fmt.Errorf("node %q: unsupported type %q (supported: %q)", name, n.Type, NodeTypeVPS)
	}
	if strings.TrimSpace(n.Host) == "" {
		return fmt.Errorf("node %q: host is required", name)
	}
	if strings.TrimSpace(n.SSHUser) == "" {
		return fmt.Errorf("node %q: ssh_user is required", name)
	}
	if n.SSHPort < 1 || n.SSHPort > 65535 {
		return fmt.Errorf("node %q: ssh_port %d must be between 1 and 65535", name, n.SSHPort)
	}
	if n.PublicIP != "" {
		if err := ValidateIP(n.PublicIP); err != nil {
			return fmt.Errorf("node %q: %w", name, err)
		}
	}
	needsMonitorDomain := len(n.Modules) == 0 || module.Contains(n.Modules, module.Monitor)
	if n.Domain == "" {
		if needsMonitorDomain {
			return fmt.Errorf("node %q: domain is required (set base_domain or --domain)", name)
		}
	} else {
		if err := ValidateDomain(n.Domain); err != nil {
			return fmt.Errorf("node %q: %w", name, err)
		}
	}
	if n.QuotaGiB < 0 {
		return fmt.Errorf("node %q: quota_gib must be >= 0", name)
	}
	if n.ResetDay < 1 || n.ResetDay > 28 {
		return fmt.Errorf("node %q: reset_day %d must be between 1 and 28 (UTC)", name, n.ResetDay)
	}
	if n.ReverseProxy != ReverseProxyCaddy && n.ReverseProxy != ReverseProxyNone && n.ReverseProxy != ReverseProxyHAProxy {
		return fmt.Errorf("node %q: reverse_proxy %q must be %q, %q, or %q", name, n.ReverseProxy, ReverseProxyCaddy, ReverseProxyHAProxy, ReverseProxyNone)
	}
	if len(n.Modules) > 0 {
		canonical, err := module.SortAndValidate(n.Modules)
		if err != nil {
			return fmt.Errorf("node %q: %w", name, err)
		}
		n.Modules = canonical
	}
	if n.Base != nil {
		if n.Base.SSHDPort < 0 || n.Base.SSHDPort > 65535 {
			return fmt.Errorf("node %q: base.sshd_port %d must be between 1 and 65535", name, n.Base.SSHDPort)
		}
		for _, p := range n.Base.AllowedTCPPorts {
			if p < 1 || p > 65535 {
				return fmt.Errorf("node %q: base.allowed_tcp_ports invalid port %d", name, p)
			}
		}
		for _, p := range n.Base.AllowedUDPPorts {
			if p < 1 || p > 65535 {
				return fmt.Errorf("node %q: base.allowed_udp_ports invalid port %d", name, p)
			}
		}
		if n.Base.WatchdogSeconds < 0 || n.Base.WatchdogSeconds > 3600 {
			return fmt.Errorf("node %q: base.watchdog_seconds %d must be between 1 and 3600", name, n.Base.WatchdogSeconds)
		}
		if strings.TrimSpace(n.Base.JournalMaxUse) != "" && !journalSizeRe.MatchString(strings.TrimSpace(n.Base.JournalMaxUse)) {
			return fmt.Errorf("node %q: invalid base.journal_max_use %q (e.g. 100M)", name, n.Base.JournalMaxUse)
		}
		for _, svc := range n.Base.ConflictServices {
			if !serviceNameRe.MatchString(svc) {
				return fmt.Errorf("node %q: invalid base.conflict_services entry %q", name, svc)
			}
		}
		for _, c := range n.Base.OrphanContainers {
			if !containerRe.MatchString(c) {
				return fmt.Errorf("node %q: invalid base.orphan_containers entry %q", name, c)
			}
		}
		if n.Base.Swap != nil {
			sw := n.Base.Swap
			if sw.Multiplier < 0 || sw.Multiplier > 16 {
				return fmt.Errorf("node %q: base.swap.multiplier %g must be between 0 and 16", name, sw.Multiplier)
			}
			if sw.SizeMB < 0 || sw.SizeMB > 1048576 {
				return fmt.Errorf("node %q: base.swap.size_mb %d must be between 0 and 1048576", name, sw.SizeMB)
			}
			if sw.Swappiness != nil && (*sw.Swappiness < 0 || *sw.Swappiness > 100) {
				return fmt.Errorf("node %q: base.swap.swappiness %d must be between 0 and 100", name, *sw.Swappiness)
			}
			if p := strings.TrimSpace(sw.Path); p != "" {
				cleaned := filepath.Clean(p)
				if cleaned == "/" || strings.Contains(p, "..") || !swapPathRe.MatchString(cleaned) {
					return fmt.Errorf("node %q: invalid base.swap.path %q", name, sw.Path)
				}
			}
		}
	}
	if err := validateModuleConfigs(name, n); err != nil {
		return err
	}
	return nil
}

// BaseURL returns the monitor HTTPS URL (or EndpointURL override if configured).
func (n *NodeConfig) BaseURL(defaultScheme string) string {
	if strings.TrimSpace(n.EndpointURL) != "" {
		return strings.TrimRight(strings.TrimSpace(n.EndpointURL), "/")
	}
	scheme := strings.TrimSpace(defaultScheme)
	if scheme == "" {
		scheme = "https"
	}
	return fmt.Sprintf("%s://%s", scheme, n.Domain)
}

// Load reads and validates wander.toml from disk.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	md, err := toml.Decode(string(data), &cfg)
	if err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if cfg.Nodes == nil {
		cfg.Nodes = make(map[string]*NodeConfig)
	}
	if cfg.DNS.Provider == "" {
		cfg.DNS.Provider = DefaultDNSProvider
	}
	if cfg.DNS.TokenFile == "" {
		cfg.DNS.TokenFile = DefaultCFTokenRelPath
	}
	if err := cfg.DNS.Validate(); err != nil {
		return nil, err
	}
	for name, node := range cfg.Nodes {
		if node == nil {
			return nil, fmt.Errorf("node %q is empty", name)
		}
		if md.IsDefined("nodes", name, "peers") {
			node.peersPresent = true
		}
		if err := node.ApplyDefaults(name, cfg.BaseDomain); err != nil {
			return nil, fmt.Errorf("node %q: %w", name, err)
		}
		if err := node.Validate(name); err != nil {
			return nil, err
		}
	}
	return &cfg, nil
}

// Init creates a fresh wander.toml and 0700 secrets/ directory.
func Init(paths Paths, baseDomain, cfZoneID, cfTokenFile string, force bool) (*Config, error) {
	if !force {
		if _, err := os.Stat(paths.ConfigFile); err == nil {
			return nil, fmt.Errorf("config already exists at %s (pass --force to overwrite)", paths.ConfigFile)
		}
	}
	if err := os.MkdirAll(paths.ConfigDir, 0o755); err != nil {
		return nil, fmt.Errorf("create config directory %s: %w", paths.ConfigDir, err)
	}
	if _, err := EnsureSecretsDir(paths.ConfigDir); err != nil {
		return nil, err
	}
	domain := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(baseDomain, ".")))
	if domain != "" {
		if err := ValidateDomain(domain); err != nil {
			return nil, fmt.Errorf("invalid base domain: %w", err)
		}
	}
	tokenFile := strings.TrimSpace(cfTokenFile)
	if tokenFile == "" {
		tokenFile = DefaultCFTokenRelPath
	}
	cfg := &Config{
		BaseDomain: domain,
		DNS: DNSConfig{
			Provider:  DefaultDNSProvider,
			ZoneID:    strings.TrimSpace(cfZoneID),
			TokenFile: tokenFile,
		},
		Nodes: map[string]*NodeConfig{},
	}
	if err := cfg.Save(paths.ConfigFile); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Save writes wander.toml cleanly and atomically without any secrets.
func (c *Config) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}
	content := c.MarshalTOML()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace config %s: %w", path, err)
	}
	return nil
}

// MarshalTOML renders a deterministic, human-readable wander.toml.
func (c *Config) MarshalTOML() string {
	var buf bytes.Buffer
	buf.WriteString("# WANDer declarative node configuration (secrets live in 0600 files under secrets/)\n")
	fmt.Fprintf(&buf, "base_domain = %s\n\n", strconv.Quote(c.BaseDomain))

	buf.WriteString("[dns]\n")
	provider := c.DNS.Provider
	if provider == "" {
		provider = DefaultDNSProvider
	}
	tokenFile := c.DNS.TokenFile
	if tokenFile == "" {
		tokenFile = DefaultCFTokenRelPath
	}
	fmt.Fprintf(&buf, "provider = %s\n", strconv.Quote(provider))
	fmt.Fprintf(&buf, "zone_id = %s\n", strconv.Quote(c.DNS.ZoneID))
	fmt.Fprintf(&buf, "token_file = %s\n", strconv.Quote(tokenFile))
	if strings.TrimSpace(c.DNS.Resolvers) != "" {
		fmt.Fprintf(&buf, "resolvers = %s\n", strconv.Quote(strings.TrimSpace(c.DNS.Resolvers)))
	}

	names := c.SortedNodeNames()
	for _, name := range names {
		n := c.Nodes[name]
		fmt.Fprintf(&buf, "\n[nodes.%s]\n", name)
		fmt.Fprintf(&buf, "type = %s\n", strconv.Quote(n.Type))
		fmt.Fprintf(&buf, "host = %s\n", strconv.Quote(n.Host))
		fmt.Fprintf(&buf, "ssh_user = %s\n", strconv.Quote(n.SSHUser))
		fmt.Fprintf(&buf, "ssh_port = %d\n", n.SSHPort)
		if n.SSHKey != "" {
			fmt.Fprintf(&buf, "ssh_key = %s\n", strconv.Quote(n.SSHKey))
		}
		if n.PublicIP != "" {
			fmt.Fprintf(&buf, "public_ip = %s\n", strconv.Quote(n.PublicIP))
		}
		if n.Domain != "" {
			fmt.Fprintf(&buf, "domain = %s\n", strconv.Quote(n.Domain))
		}
		if n.Provider != "" {
			fmt.Fprintf(&buf, "provider = %s\n", strconv.Quote(n.Provider))
		}
		if n.Location != "" {
			fmt.Fprintf(&buf, "location = %s\n", strconv.Quote(n.Location))
		}
		if n.QuotaGiB == float64(int64(n.QuotaGiB)) {
			fmt.Fprintf(&buf, "quota_gib = %d\n", int64(n.QuotaGiB))
		} else {
			fmt.Fprintf(&buf, "quota_gib = %g\n", n.QuotaGiB)
		}
		fmt.Fprintf(&buf, "reset_day = %d\n", n.ResetDay)
		fmt.Fprintf(&buf, "reverse_proxy = %s\n", strconv.Quote(n.ReverseProxy))
		fmt.Fprintf(&buf, "dashboard_image = %s\n", strconv.Quote(n.DashboardImage))
		if n.Peers.Auto {
			buf.WriteString("peers = \"auto\"\n")
		} else if len(n.Peers.Nodes) == 0 {
			buf.WriteString("peers = []\n")
		} else {
			quoted := make([]string, len(n.Peers.Nodes))
			for i, peer := range n.Peers.Nodes {
				quoted[i] = strconv.Quote(peer)
			}
			fmt.Fprintf(&buf, "peers = [%s]\n", strings.Join(quoted, ", "))
		}
		if n.EndpointURL != "" {
			fmt.Fprintf(&buf, "endpoint_url = %s\n", strconv.Quote(n.EndpointURL))
		}
		if len(n.Modules) > 0 {
			quoted := make([]string, len(n.Modules))
			for i, m := range n.Modules {
				quoted[i] = strconv.Quote(m)
			}
			fmt.Fprintf(&buf, "modules = [%s]\n", strings.Join(quoted, ", "))
		}
		if n.Base != nil {
			fmt.Fprintf(&buf, "\n[nodes.%s.base]\n", name)
			if n.Base.FirewallEnabled != nil {
				fmt.Fprintf(&buf, "firewall_enabled = %v\n", *n.Base.FirewallEnabled)
			}
			if n.Base.SSHDPort > 0 {
				fmt.Fprintf(&buf, "sshd_port = %d\n", n.Base.SSHDPort)
			}
			if n.Base.AllowedTCPPorts != nil {
				parts := make([]string, len(n.Base.AllowedTCPPorts))
				for i, p := range n.Base.AllowedTCPPorts {
					parts[i] = strconv.Itoa(p)
				}
				fmt.Fprintf(&buf, "allowed_tcp_ports = [%s]\n", strings.Join(parts, ", "))
			}
			if n.Base.AllowedUDPPorts != nil {
				parts := make([]string, len(n.Base.AllowedUDPPorts))
				for i, p := range n.Base.AllowedUDPPorts {
					parts[i] = strconv.Itoa(p)
				}
				fmt.Fprintf(&buf, "allowed_udp_ports = [%s]\n", strings.Join(parts, ", "))
			}
			if n.Base.WatchdogSeconds > 0 {
				fmt.Fprintf(&buf, "watchdog_seconds = %d\n", n.Base.WatchdogSeconds)
			}
			if strings.TrimSpace(n.Base.JournalMaxUse) != "" {
				fmt.Fprintf(&buf, "journal_max_use = %s\n", strconv.Quote(strings.TrimSpace(n.Base.JournalMaxUse)))
			}
			if n.Base.ConflictServices != nil {
				quoted := make([]string, len(n.Base.ConflictServices))
				for i, s := range n.Base.ConflictServices {
					quoted[i] = strconv.Quote(s)
				}
				fmt.Fprintf(&buf, "conflict_services = [%s]\n", strings.Join(quoted, ", "))
			}
			if n.Base.OrphanContainers != nil {
				quoted := make([]string, len(n.Base.OrphanContainers))
				for i, c := range n.Base.OrphanContainers {
					quoted[i] = strconv.Quote(c)
				}
				fmt.Fprintf(&buf, "orphan_containers = [%s]\n", strings.Join(quoted, ", "))
			}
			if n.Base.CleanupOrphans != nil {
				fmt.Fprintf(&buf, "cleanup_orphans = %v\n", *n.Base.CleanupOrphans)
			}
			if n.Base.Swap != nil {
				sw := n.Base.Swap
				fmt.Fprintf(&buf, "\n[nodes.%s.base.swap]\n", name)
				if sw.Enabled != nil {
					fmt.Fprintf(&buf, "enabled = %v\n", *sw.Enabled)
				}
				if sw.Multiplier > 0 {
					if sw.Multiplier == float64(int64(sw.Multiplier)) {
						fmt.Fprintf(&buf, "multiplier = %d\n", int64(sw.Multiplier))
					} else {
						fmt.Fprintf(&buf, "multiplier = %g\n", sw.Multiplier)
					}
				}
				if sw.SizeMB > 0 {
					fmt.Fprintf(&buf, "size_mb = %d\n", sw.SizeMB)
				}
				if sw.Swappiness != nil {
					fmt.Fprintf(&buf, "swappiness = %d\n", *sw.Swappiness)
				}
				if strings.TrimSpace(sw.Path) != "" {
					fmt.Fprintf(&buf, "path = %s\n", strconv.Quote(strings.TrimSpace(sw.Path)))
				}
			}
		}
		marshalExtendedModulesTOML(&buf, name, n)
	}
	return buf.String()
}

// SortedNodeNames returns all configured node names in ascending order.
func (c *Config) SortedNodeNames() []string {
	names := make([]string, 0, len(c.Nodes))
	for name := range c.Nodes {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// VPSNodeNames returns sorted names of all nodes with type == "vps".
func (c *Config) VPSNodeNames() []string {
	var names []string
	for name, node := range c.Nodes {
		if node != nil && node.Type == NodeTypeVPS {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// ResolveVPSNodes resolves a single node name or "all" to sorted VPS node names.
func (c *Config) ResolveVPSNodes(target string) ([]string, error) {
	if target == "all" {
		names := c.VPSNodeNames()
		if len(names) == 0 {
			return nil, errors.New("no vps nodes configured; add one with `wander node add --type vps ...`")
		}
		return names, nil
	}
	node, ok := c.Nodes[target]
	if !ok || node == nil {
		return nil, fmt.Errorf("unknown node %q", target)
	}
	if node.Type != NodeTypeVPS {
		return nil, fmt.Errorf("node %q has type %q, expected %q", target, node.Type, NodeTypeVPS)
	}
	return []string{target}, nil
}

// ResolvePeers returns the peer VPS node names for a given node (excluding self).
func (c *Config) ResolvePeers(nodeName string) ([]string, error) {
	node, ok := c.Nodes[nodeName]
	if !ok || node == nil {
		return nil, fmt.Errorf("unknown node %q", nodeName)
	}
	if node.Peers.Auto {
		all := c.VPSNodeNames()
		peers := make([]string, 0, len(all))
		for _, candidate := range all {
			if candidate != nodeName {
				peers = append(peers, candidate)
			}
		}
		return peers, nil
	}
	seen := make(map[string]bool)
	peers := make([]string, 0, len(node.Peers.Nodes))
	for _, peer := range node.Peers.Nodes {
		if peer == nodeName || seen[peer] {
			continue
		}
		pNode, exists := c.Nodes[peer]
		if !exists || pNode == nil {
			return nil, fmt.Errorf("node %q references unknown peer %q", nodeName, peer)
		}
		if pNode.Type != NodeTypeVPS {
			return nil, fmt.Errorf("node %q peer %q has unsupported type %q", nodeName, peer, pNode.Type)
		}
		seen[peer] = true
		peers = append(peers, peer)
	}
	return peers, nil
}
