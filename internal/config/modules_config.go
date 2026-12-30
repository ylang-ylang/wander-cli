package config

import (
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/ylang-ylang/wander-cli/internal/module"
)

const (
	ReverseProxyHAProxy = "haproxy"

	TLSModeLego       = "lego"
	TLSModeSelfSigned = "selfsigned"

	DefaultHAProxyImage      = "haproxy:3.1-alpine"
	DefaultFRPSImage         = "fatedier/frps:v0.72.1"
	DefaultDERPImage         = "ghcr.io/tailscale/derper:latest"
	DefaultXrayImage         = "ghcr.io/xtls/xray-core:latest"
	DefaultCrowdSecImage     = "crowdsecurity/crowdsec:v1.6.8"
	DefaultEndlesshImage     = "python:3.12-alpine"
	DefaultPublicHTTPPort    = 80
	DefaultPublicHTTPSPort   = 443
	DefaultHAProxyMgmtPort   = 8404
	DefaultFRPSPort          = 7000
	DefaultDERPLocalPort     = 8445
	DefaultDERPSTUNPort      = 3478
	DefaultXrayInternalPort  = 10443
	DefaultXrayFallbackPort  = 18443
	DefaultSubBackendPort    = 18482
	DefaultSubVHostPort      = 18483
	DefaultMonVHostPort      = 18480
	DefaultCrowdSecLAPIPort  = 8081
	DefaultRenewDays         = 30
	DefaultXrayMaxConns      = 256
	DefaultXrayMinClientVer  = "1.8.2"
	DefaultEndlesshDelayMS   = 10000
	DefaultEndlesshMaxClient = 64
)

var (
	safeIdentRe      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)
	collectionNameRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$`)

	defaultCrowdSecCollections = []string{
		"crowdsecurity/linux",
		"crowdsecurity/sshd",
	}
	defaultRetiredHTTPCollections = []string{
		"crowdsecurity/haproxy",
		"crowdsecurity/traefik",
		"crowdsecurity/base-http-scenarios",
		"crowdsecurity/http-cve",
	}
)

// --- Ingress Module Config ---

type IngressModuleConfig struct {
	PublicHTTPPort     *int               `toml:"public_http_port" json:"public_http_port,omitempty"`
	PublicHTTPSPort    int                `toml:"public_https_port" json:"public_https_port,omitempty"`
	ManagementPort     int                `toml:"management_port" json:"management_port,omitempty"`
	TLSMode            string             `toml:"tls_mode" json:"tls_mode,omitempty"`
	ACMEEmail          string             `toml:"acme_email" json:"acme_email,omitempty"`
	RenewDays          int                `toml:"renew_days" json:"renew_days,omitempty"`
	EnableHTTPRedirect *bool              `toml:"enable_http_redirect" json:"enable_http_redirect,omitempty"`
	HAProxyImage       string             `toml:"haproxy_image" json:"haproxy_image,omitempty"`
	XrayMaxConns       int                `toml:"xray_max_conns" json:"xray_max_conns,omitempty"`
	XrayUploadBps      int64              `toml:"xray_upload_bps" json:"xray_upload_bps,omitempty"`
	XrayDownloadBps    int64              `toml:"xray_download_bps" json:"xray_download_bps,omitempty"`
	FRPS               *FRPSConfig        `toml:"frps" json:"frps,omitempty"`
	DERP               *DERPConfig        `toml:"derp" json:"derp,omitempty"`
	StaticSites        []StaticSiteConfig `toml:"static_sites" json:"static_sites,omitempty"`
}

type FRPSConfig struct {
	Enabled      *bool              `toml:"enabled" json:"enabled,omitempty"`
	Image        string             `toml:"image" json:"image,omitempty"`
	BindPort     int                `toml:"bind_port" json:"bind_port,omitempty"`
	BindLoopback *bool              `toml:"bind_loopback" json:"bind_loopback,omitempty"`
	Services     []FRPServiceConfig `toml:"services" json:"services,omitempty"`
}

type FRPServiceConfig struct {
	Name          string   `toml:"name" json:"name"`
	SNI           []string `toml:"sni" json:"sni"`
	RemotePort    int      `toml:"remote_port" json:"remote_port"`
	MaxConns      int      `toml:"max_conns" json:"max_conns,omitempty"`
	ProxyProtocol bool     `toml:"proxy_protocol" json:"proxy_protocol,omitempty"`
	Fallback      bool     `toml:"fallback" json:"fallback,omitempty"`
}

type DERPConfig struct {
	Enabled       bool   `toml:"enabled" json:"enabled"`
	Image         string `toml:"image" json:"image,omitempty"`
	Hostname      string `toml:"hostname" json:"hostname"`
	LocalPort     int    `toml:"local_port" json:"local_port,omitempty"`
	STUN          *bool  `toml:"stun" json:"stun,omitempty"`
	STUNPort      int    `toml:"stun_port" json:"stun_port,omitempty"`
	VerifyClients bool   `toml:"verify_clients" json:"verify_clients,omitempty"`
}

type StaticSiteConfig struct {
	Name      string   `toml:"name" json:"name"`
	Hostnames []string `toml:"hostnames" json:"hostnames"`
	VHostPort int      `toml:"vhost_port" json:"vhost_port,omitempty"`
	HTML      string   `toml:"html" json:"html,omitempty"`
	HTMLFile  string   `toml:"html_file" json:"html_file,omitempty"`
}

// EffectiveIngressConfig returns resolved defaults for the ingress module.
func (n *NodeConfig) EffectiveIngressConfig(enabledModules []string) IngressModuleConfig {
	httpPort := DefaultPublicHTTPPort
	enableRedirect := true
	res := IngressModuleConfig{
		PublicHTTPPort:     &httpPort,
		PublicHTTPSPort:    DefaultPublicHTTPSPort,
		ManagementPort:     DefaultHAProxyMgmtPort,
		TLSMode:            TLSModeLego,
		RenewDays:          DefaultRenewDays,
		EnableHTTPRedirect: &enableRedirect,
		HAProxyImage:       DefaultHAProxyImage,
		XrayMaxConns:       DefaultXrayMaxConns,
	}
	if n.Ingress == nil {
		return res
	}
	in := n.Ingress
	if in.PublicHTTPPort != nil {
		v := *in.PublicHTTPPort
		res.PublicHTTPPort = &v
	}
	if in.PublicHTTPSPort > 0 {
		res.PublicHTTPSPort = in.PublicHTTPSPort
	}
	if in.ManagementPort > 0 {
		res.ManagementPort = in.ManagementPort
	}
	if strings.TrimSpace(in.TLSMode) != "" {
		res.TLSMode = strings.ToLower(strings.TrimSpace(in.TLSMode))
	}
	res.ACMEEmail = strings.TrimSpace(in.ACMEEmail)
	if in.RenewDays > 0 {
		res.RenewDays = in.RenewDays
	}
	if in.EnableHTTPRedirect != nil {
		v := *in.EnableHTTPRedirect
		res.EnableHTTPRedirect = &v
	}
	if strings.TrimSpace(in.HAProxyImage) != "" {
		res.HAProxyImage = strings.TrimSpace(in.HAProxyImage)
	}
	if in.XrayMaxConns > 0 {
		res.XrayMaxConns = in.XrayMaxConns
	}
	if in.XrayUploadBps > 0 {
		res.XrayUploadBps = in.XrayUploadBps
	}
	if in.XrayDownloadBps > 0 {
		res.XrayDownloadBps = in.XrayDownloadBps
	}
	if in.FRPS != nil {
		enabled := true
		if in.FRPS.Enabled != nil {
			enabled = *in.FRPS.Enabled
		}
		// Auto-bind FRPS to 127.0.0.1 when proxy module is also enabled (frp-over-xray),
		// unless explicitly overridden in config.
		loopback := module.Contains(enabledModules, module.Proxy)
		if in.FRPS.BindLoopback != nil {
			loopback = *in.FRPS.BindLoopback
		}
		img := strings.TrimSpace(in.FRPS.Image)
		if img == "" {
			img = DefaultFRPSImage
		}
		bindPort := in.FRPS.BindPort
		if bindPort <= 0 {
			bindPort = DefaultFRPSPort
		}
		svcs := make([]FRPServiceConfig, len(in.FRPS.Services))
		for i, s := range in.FRPS.Services {
			cp := s
			if cp.MaxConns <= 0 {
				cp.MaxConns = 128
			}
			svcs[i] = cp
		}
		res.FRPS = &FRPSConfig{
			Enabled:      &enabled,
			Image:        img,
			BindPort:     bindPort,
			BindLoopback: &loopback,
			Services:     svcs,
		}
	}
	if in.DERP != nil && in.DERP.Enabled {
		img := strings.TrimSpace(in.DERP.Image)
		if img == "" {
			img = DefaultDERPImage
		}
		localPort := in.DERP.LocalPort
		if localPort <= 0 {
			localPort = DefaultDERPLocalPort
		}
		stun := true
		if in.DERP.STUN != nil {
			stun = *in.DERP.STUN
		}
		stunPort := in.DERP.STUNPort
		if stunPort <= 0 {
			stunPort = DefaultDERPSTUNPort
		}
		res.DERP = &DERPConfig{
			Enabled:       true,
			Image:         img,
			Hostname:      strings.ToLower(strings.TrimSpace(in.DERP.Hostname)),
			LocalPort:     localPort,
			STUN:          &stun,
			STUNPort:      stunPort,
			VerifyClients: in.DERP.VerifyClients,
		}
	}
	if len(in.StaticSites) > 0 {
		sites := make([]StaticSiteConfig, len(in.StaticSites))
		for i, s := range in.StaticSites {
			cp := s
			if cp.VHostPort <= 0 {
				cp.VHostPort = 18200 + i
			}
			sites[i] = cp
		}
		res.StaticSites = sites
	}
	return res
}

// --- Proxy Module Config ---

type ProxyModuleConfig struct {
	Image        string              `toml:"image" json:"image,omitempty"`
	ServerName   string              `toml:"server_name" json:"server_name,omitempty"`
	Dest         string              `toml:"dest" json:"dest,omitempty"`
	PublicPort   int                 `toml:"public_port" json:"public_port,omitempty"`
	InternalPort int                 `toml:"internal_port" json:"internal_port,omitempty"`
	FallbackPort int                 `toml:"fallback_port" json:"fallback_port,omitempty"`
	ClientSlots  int                 `toml:"client_slots" json:"client_slots,omitempty"`
	MinClientVer string              `toml:"min_client_ver" json:"min_client_ver,omitempty"`
	Subscription *SubscriptionConfig `toml:"subscription" json:"subscription,omitempty"`
}

type SubscriptionConfig struct {
	Enabled        bool     `toml:"enabled" json:"enabled"`
	Domain         string   `toml:"domain" json:"domain,omitempty"`
	BackendPort    int      `toml:"backend_port" json:"backend_port,omitempty"`
	VHostPort      int      `toml:"vhost_port" json:"vhost_port,omitempty"`
	ClashRulesFile string   `toml:"clash_rules_file" json:"clash_rules_file,omitempty"`
	ClashRules     []string `toml:"clash_rules" json:"clash_rules,omitempty"`
}

// EffectiveProxyConfig returns resolved defaults for the proxy module.
// When ingress is enabled alongside proxy, Xray automatically listens on 127.0.0.1:<internal_port>
// with REALITY dest pointing to HAProxy's loopback decoy vhost (127.0.0.1:<fallback_port>).
// When ingress is NOT enabled, Xray listens directly on 0.0.0.0:<public_port> (default 443).
func (n *NodeConfig) EffectiveProxyConfig(nodeName, baseDomain string, enabledModules []string) ProxyModuleConfig {
	hasIngress := module.Contains(enabledModules, module.Ingress)
	res := ProxyModuleConfig{
		Image:        DefaultXrayImage,
		PublicPort:   DefaultPublicHTTPSPort,
		InternalPort: DefaultXrayInternalPort,
		FallbackPort: DefaultXrayFallbackPort,
		MinClientVer: DefaultXrayMinClientVer,
	}
	if n.Proxy != nil {
		p := n.Proxy
		if strings.TrimSpace(p.Image) != "" {
			res.Image = strings.TrimSpace(p.Image)
		}
		res.ServerName = strings.ToLower(strings.TrimSpace(p.ServerName))
		res.Dest = strings.TrimSpace(p.Dest)
		if p.PublicPort > 0 {
			res.PublicPort = p.PublicPort
		}
		if p.InternalPort > 0 {
			res.InternalPort = p.InternalPort
		}
		if p.FallbackPort > 0 {
			res.FallbackPort = p.FallbackPort
		}
		if p.ClientSlots > 0 {
			res.ClientSlots = p.ClientSlots
		}
		if strings.TrimSpace(p.MinClientVer) != "" {
			res.MinClientVer = strings.TrimSpace(p.MinClientVer)
		}
		if p.Subscription != nil && p.Subscription.Enabled {
			sub := *p.Subscription
			sub.Domain = strings.ToLower(strings.TrimSpace(sub.Domain))
			if sub.Domain == "" && baseDomain != "" {
				sub.Domain = fmt.Sprintf("sub.%s.%s", nodeName, strings.TrimSuffix(strings.ToLower(baseDomain), "."))
			}
			if sub.BackendPort <= 0 {
				sub.BackendPort = DefaultSubBackendPort
			}
			if sub.VHostPort <= 0 {
				sub.VHostPort = DefaultSubVHostPort
			}
			res.Subscription = &sub
		}
	}
	if res.ServerName == "" {
		if baseDomain != "" {
			res.ServerName = fmt.Sprintf("relay.%s.%s", nodeName, strings.TrimSuffix(strings.ToLower(baseDomain), "."))
		} else {
			res.ServerName = "www.example.com"
		}
	}
	if res.Dest == "" {
		if hasIngress {
			res.Dest = fmt.Sprintf("127.0.0.1:%d", res.FallbackPort)
		} else {
			res.Dest = fmt.Sprintf("%s:443", res.ServerName)
		}
	}
	return res
}

// --- Security Module Config ---

type SecurityModuleConfig struct {
	CrowdSecImage      string          `toml:"crowdsec_image" json:"crowdsec_image,omitempty"`
	LAPIPort           int             `toml:"lapi_port" json:"lapi_port,omitempty"`
	Collections        []string        `toml:"collections" json:"collections,omitempty"`
	DisableCollections []string        `toml:"disable_collections" json:"disable_collections,omitempty"`
	Bouncer            *BouncerConfig  `toml:"bouncer" json:"bouncer,omitempty"`
	Endlessh           *EndlesshConfig `toml:"endlessh" json:"endlessh,omitempty"`
}

type BouncerConfig struct {
	Enabled bool   `toml:"enabled" json:"enabled"`
	Mode    string `toml:"mode" json:"mode,omitempty"` // "nftables" (default) or "iptables"
}

type EndlesshConfig struct {
	Enabled    bool   `toml:"enabled" json:"enabled"`
	Image      string `toml:"image" json:"image,omitempty"`
	Ports      []int  `toml:"ports" json:"ports,omitempty"`
	DelayMS    int    `toml:"delay_ms" json:"delay_ms,omitempty"`
	MaxClients int    `toml:"max_clients" json:"max_clients,omitempty"`
}

// EffectiveSecurityConfig returns resolved defaults for the security module,
// automatically filtering Endlessh honeypot ports so they NEVER collide with host sshd_port.
func (n *NodeConfig) EffectiveSecurityConfig() SecurityModuleConfig {
	res := SecurityModuleConfig{
		CrowdSecImage: DefaultCrowdSecImage,
		LAPIPort:      DefaultCrowdSecLAPIPort,
		Collections:   append([]string(nil), defaultCrowdSecCollections...),
	}
	if n.Security != nil {
		s := n.Security
		if strings.TrimSpace(s.CrowdSecImage) != "" {
			res.CrowdSecImage = strings.TrimSpace(s.CrowdSecImage)
		}
		if s.LAPIPort > 0 {
			res.LAPIPort = s.LAPIPort
		}
		if len(s.Collections) > 0 {
			res.Collections = append([]string(nil), s.Collections...)
		}
		if s.DisableCollections != nil {
			res.DisableCollections = append([]string(nil), s.DisableCollections...)
		}
		if s.Bouncer != nil && s.Bouncer.Enabled {
			mode := strings.ToLower(strings.TrimSpace(s.Bouncer.Mode))
			if mode == "" {
				mode = "nftables"
			}
			res.Bouncer = &BouncerConfig{Enabled: true, Mode: mode}
		}
		if s.Endlessh != nil && s.Endlessh.Enabled {
			img := strings.TrimSpace(s.Endlessh.Image)
			if img == "" {
				img = DefaultEndlesshImage
			}
			delay := s.Endlessh.DelayMS
			if delay <= 0 {
				delay = DefaultEndlesshDelayMS
			}
			maxC := s.Endlessh.MaxClients
			if maxC <= 0 {
				maxC = DefaultEndlesshMaxClient
			}
			rawPorts := s.Endlessh.Ports
			if len(rawPorts) == 0 {
				rawPorts = []int{2222}
			}
			// Auto-avoid host sshd_port!
			sshdPort := n.EffectiveBaseConfig().SSHDPort
			seen := make(map[int]bool)
			var safePorts []int
			for _, p := range rawPorts {
				if p < 1 || p > 65535 || p == sshdPort || seen[p] {
					continue
				}
				seen[p] = true
				safePorts = append(safePorts, p)
			}
			if len(safePorts) == 0 {
				// Pick a clean non-colliding fallback port.
				fallback := 2222
				if fallback == sshdPort {
					fallback = 2200
				}
				safePorts = []int{fallback}
			}
			sort.Ints(safePorts)
			res.Endlessh = &EndlesshConfig{
				Enabled:    true,
				Image:      img,
				Ports:      safePorts,
				DelayMS:    delay,
				MaxClients: maxC,
			}
			// Automatically add crowdsecurity/endlessh collection when Endlessh is enabled.
			hasEndlesshCol := false
			for _, c := range res.Collections {
				if c == "crowdsecurity/endlessh" {
					hasEndlesshCol = true
					break
				}
			}
			if !hasEndlesshCol {
				res.Collections = append(res.Collections, "crowdsecurity/endlessh")
			}
		}
	}

	// Default DISABLE_COLLECTIONS drops retired HTTP collections not explicitly requested.
	if res.DisableCollections == nil {
		colSet := make(map[string]bool, len(res.Collections))
		for _, c := range res.Collections {
			colSet[c] = true
		}
		for _, retired := range defaultRetiredHTTPCollections {
			if !colSet[retired] {
				res.DisableCollections = append(res.DisableCollections, retired)
			}
		}
	}
	return res
}

// EffectiveReverseProxy determines how monitor is fronted given the enabled modules:
// - If reverse_proxy == "none": always "none" (loopback-only 127.0.0.1:8481).
// - If reverse_proxy == "haproxy": "haproxy".
// - If reverse_proxy == "caddy" and `ingress` is enabled: automatically upgrades to "haproxy"
//   so Caddy and HAProxy do not collide on port 443.
// - Otherwise (standalone monitor without ingress): "caddy" (100% v0.1.0 compatible).
func (n *NodeConfig) EffectiveReverseProxy(enabledModules []string) string {
	switch n.ReverseProxy {
	case ReverseProxyNone:
		return ReverseProxyNone
	case ReverseProxyHAProxy:
		return ReverseProxyHAProxy
	default:
		if module.Contains(enabledModules, module.Ingress) {
			return ReverseProxyHAProxy
		}
		return ReverseProxyCaddy
	}
}

func validateModuleConfigs(name string, n *NodeConfig) error {
	if n.Ingress != nil {
		in := n.Ingress
		if in.PublicHTTPPort != nil && (*in.PublicHTTPPort < 0 || *in.PublicHTTPPort > 65535) {
			return fmt.Errorf("node %q: ingress.public_http_port %d invalid", name, *in.PublicHTTPPort)
		}
		if in.PublicHTTPSPort < 0 || in.PublicHTTPSPort > 65535 {
			return fmt.Errorf("node %q: ingress.public_https_port %d invalid", name, in.PublicHTTPSPort)
		}
		if in.ManagementPort < 0 || in.ManagementPort > 65535 {
			return fmt.Errorf("node %q: ingress.management_port %d invalid", name, in.ManagementPort)
		}
		if tm := strings.ToLower(strings.TrimSpace(in.TLSMode)); tm != "" && tm != TLSModeLego && tm != TLSModeSelfSigned {
			return fmt.Errorf("node %q: ingress.tls_mode %q must be %q or %q", name, in.TLSMode, TLSModeLego, TLSModeSelfSigned)
		}
		if in.FRPS != nil {
			if in.FRPS.BindPort < 0 || in.FRPS.BindPort > 65535 {
				return fmt.Errorf("node %q: ingress.frps.bind_port %d invalid", name, in.FRPS.BindPort)
			}
			for _, svc := range in.FRPS.Services {
				if !safeIdentRe.MatchString(svc.Name) {
					return fmt.Errorf("node %q: invalid ingress.frps service name %q", name, svc.Name)
				}
				if svc.RemotePort < 1 || svc.RemotePort > 65535 {
					return fmt.Errorf("node %q: ingress.frps service %q remote_port %d invalid", name, svc.Name, svc.RemotePort)
				}
				for _, sni := range svc.SNI {
					if err := ValidateDomain(sni); err != nil {
						return fmt.Errorf("node %q: ingress.frps service %q: %w", name, svc.Name, err)
					}
				}
			}
		}
		if in.DERP != nil && in.DERP.Enabled {
			if err := ValidateDomain(in.DERP.Hostname); err != nil {
				return fmt.Errorf("node %q: ingress.derp.hostname: %w", name, err)
			}
			if in.DERP.LocalPort < 0 || in.DERP.LocalPort > 65535 {
				return fmt.Errorf("node %q: ingress.derp.local_port invalid", name)
			}
			if in.DERP.STUNPort < 0 || in.DERP.STUNPort > 65535 {
				return fmt.Errorf("node %q: ingress.derp.stun_port invalid", name)
			}
		}
		for _, site := range in.StaticSites {
			if !safeIdentRe.MatchString(site.Name) {
				return fmt.Errorf("node %q: invalid ingress.static_sites name %q", name, site.Name)
			}
			if len(site.Hostnames) == 0 {
				return fmt.Errorf("node %q: ingress.static_sites %q requires at least one hostname", name, site.Name)
			}
			for _, h := range site.Hostnames {
				if err := ValidateDomain(h); err != nil {
					return fmt.Errorf("node %q: ingress.static_sites %q: %w", name, site.Name, err)
				}
			}
		}
	}

	if n.Proxy != nil {
		p := n.Proxy
		if p.ServerName != "" {
			if err := ValidateDomain(p.ServerName); err != nil {
				return fmt.Errorf("node %q: proxy.server_name: %w", name, err)
			}
		}
		if p.PublicPort < 0 || p.PublicPort > 65535 || p.InternalPort < 0 || p.InternalPort > 65535 || p.FallbackPort < 0 || p.FallbackPort > 65535 {
			return fmt.Errorf("node %q: invalid proxy port", name)
		}
		if p.ClientSlots < 0 || p.ClientSlots > 64 {
			return fmt.Errorf("node %q: proxy.client_slots %d must be between 0 and 64", name, p.ClientSlots)
		}
		if p.Subscription != nil && p.Subscription.Enabled && p.Subscription.Domain != "" {
			if err := ValidateDomain(p.Subscription.Domain); err != nil {
				return fmt.Errorf("node %q: proxy.subscription.domain: %w", name, err)
			}
		}
	}

	if n.Security != nil {
		s := n.Security
		if s.LAPIPort < 0 || s.LAPIPort > 65535 {
			return fmt.Errorf("node %q: security.lapi_port %d invalid", name, s.LAPIPort)
		}
		for _, c := range s.Collections {
			if !collectionNameRe.MatchString(c) {
				return fmt.Errorf("node %q: invalid security.collections entry %q", name, c)
			}
		}
		for _, c := range s.DisableCollections {
			if !collectionNameRe.MatchString(c) {
				return fmt.Errorf("node %q: invalid security.disable_collections entry %q", name, c)
			}
		}
		if s.Bouncer != nil && s.Bouncer.Enabled {
			m := strings.ToLower(strings.TrimSpace(s.Bouncer.Mode))
			if m != "" && m != "nftables" && m != "iptables" {
				return fmt.Errorf("node %q: security.bouncer.mode %q must be nftables or iptables", name, s.Bouncer.Mode)
			}
		}
		if s.Endlessh != nil && s.Endlessh.Enabled {
			for _, p := range s.Endlessh.Ports {
				if p < 1 || p > 65535 {
					return fmt.Errorf("node %q: security.endlessh invalid port %d", name, p)
				}
			}
		}
	}
	return nil
}

func marshalExtendedModulesTOML(buf *bytes.Buffer, name string, n *NodeConfig) {
	if n.Ingress != nil {
		in := n.Ingress
		fmt.Fprintf(buf, "\n[nodes.%s.ingress]\n", name)
		if in.PublicHTTPPort != nil {
			fmt.Fprintf(buf, "public_http_port = %d\n", *in.PublicHTTPPort)
		}
		if in.PublicHTTPSPort > 0 {
			fmt.Fprintf(buf, "public_https_port = %d\n", in.PublicHTTPSPort)
		}
		if in.ManagementPort > 0 {
			fmt.Fprintf(buf, "management_port = %d\n", in.ManagementPort)
		}
		if in.TLSMode != "" {
			fmt.Fprintf(buf, "tls_mode = %s\n", strconv.Quote(in.TLSMode))
		}
		if in.ACMEEmail != "" {
			fmt.Fprintf(buf, "acme_email = %s\n", strconv.Quote(in.ACMEEmail))
		}
		if in.RenewDays > 0 {
			fmt.Fprintf(buf, "renew_days = %d\n", in.RenewDays)
		}
		if in.EnableHTTPRedirect != nil {
			fmt.Fprintf(buf, "enable_http_redirect = %v\n", *in.EnableHTTPRedirect)
		}
		if in.HAProxyImage != "" {
			fmt.Fprintf(buf, "haproxy_image = %s\n", strconv.Quote(in.HAProxyImage))
		}
		if in.XrayMaxConns > 0 {
			fmt.Fprintf(buf, "xray_max_conns = %d\n", in.XrayMaxConns)
		}
		if in.XrayUploadBps > 0 {
			fmt.Fprintf(buf, "xray_upload_bps = %d\n", in.XrayUploadBps)
		}
		if in.XrayDownloadBps > 0 {
			fmt.Fprintf(buf, "xray_download_bps = %d\n", in.XrayDownloadBps)
		}
		if in.FRPS != nil {
			fmt.Fprintf(buf, "\n[nodes.%s.ingress.frps]\n", name)
			if in.FRPS.Enabled != nil {
				fmt.Fprintf(buf, "enabled = %v\n", *in.FRPS.Enabled)
			}
			if in.FRPS.Image != "" {
				fmt.Fprintf(buf, "image = %s\n", strconv.Quote(in.FRPS.Image))
			}
			if in.FRPS.BindPort > 0 {
				fmt.Fprintf(buf, "bind_port = %d\n", in.FRPS.BindPort)
			}
			if in.FRPS.BindLoopback != nil {
				fmt.Fprintf(buf, "bind_loopback = %v\n", *in.FRPS.BindLoopback)
			}
			for _, svc := range in.FRPS.Services {
				fmt.Fprintf(buf, "\n[[nodes.%s.ingress.frps.services]]\n", name)
				fmt.Fprintf(buf, "name = %s\n", strconv.Quote(svc.Name))
				qSNI := make([]string, len(svc.SNI))
				for i, s := range svc.SNI {
					qSNI[i] = strconv.Quote(s)
				}
				fmt.Fprintf(buf, "sni = [%s]\n", strings.Join(qSNI, ", "))
				fmt.Fprintf(buf, "remote_port = %d\n", svc.RemotePort)
				if svc.MaxConns > 0 {
					fmt.Fprintf(buf, "max_conns = %d\n", svc.MaxConns)
				}
				if svc.ProxyProtocol {
					buf.WriteString("proxy_protocol = true\n")
				}
				if svc.Fallback {
					buf.WriteString("fallback = true\n")
				}
			}
		}
		if in.DERP != nil {
			fmt.Fprintf(buf, "\n[nodes.%s.ingress.derp]\n", name)
			fmt.Fprintf(buf, "enabled = %v\n", in.DERP.Enabled)
			if in.DERP.Image != "" {
				fmt.Fprintf(buf, "image = %s\n", strconv.Quote(in.DERP.Image))
			}
			if in.DERP.Hostname != "" {
				fmt.Fprintf(buf, "hostname = %s\n", strconv.Quote(in.DERP.Hostname))
			}
			if in.DERP.LocalPort > 0 {
				fmt.Fprintf(buf, "local_port = %d\n", in.DERP.LocalPort)
			}
			if in.DERP.STUN != nil {
				fmt.Fprintf(buf, "stun = %v\n", *in.DERP.STUN)
			}
			if in.DERP.STUNPort > 0 {
				fmt.Fprintf(buf, "stun_port = %d\n", in.DERP.STUNPort)
			}
			if in.DERP.VerifyClients {
				buf.WriteString("verify_clients = true\n")
			}
		}
		for _, site := range in.StaticSites {
			fmt.Fprintf(buf, "\n[[nodes.%s.ingress.static_sites]]\n", name)
			fmt.Fprintf(buf, "name = %s\n", strconv.Quote(site.Name))
			qH := make([]string, len(site.Hostnames))
			for i, h := range site.Hostnames {
				qH[i] = strconv.Quote(h)
			}
			fmt.Fprintf(buf, "hostnames = [%s]\n", strings.Join(qH, ", "))
			if site.VHostPort > 0 {
				fmt.Fprintf(buf, "vhost_port = %d\n", site.VHostPort)
			}
			if site.HTML != "" {
				fmt.Fprintf(buf, "html = %s\n", strconv.Quote(site.HTML))
			}
			if site.HTMLFile != "" {
				fmt.Fprintf(buf, "html_file = %s\n", strconv.Quote(site.HTMLFile))
			}
		}
	}

	if n.Proxy != nil {
		p := n.Proxy
		fmt.Fprintf(buf, "\n[nodes.%s.proxy]\n", name)
		if p.Image != "" {
			fmt.Fprintf(buf, "image = %s\n", strconv.Quote(p.Image))
		}
		if p.ServerName != "" {
			fmt.Fprintf(buf, "server_name = %s\n", strconv.Quote(p.ServerName))
		}
		if p.Dest != "" {
			fmt.Fprintf(buf, "dest = %s\n", strconv.Quote(p.Dest))
		}
		if p.PublicPort > 0 {
			fmt.Fprintf(buf, "public_port = %d\n", p.PublicPort)
		}
		if p.InternalPort > 0 {
			fmt.Fprintf(buf, "internal_port = %d\n", p.InternalPort)
		}
		if p.FallbackPort > 0 {
			fmt.Fprintf(buf, "fallback_port = %d\n", p.FallbackPort)
		}
		if p.ClientSlots > 0 {
			fmt.Fprintf(buf, "client_slots = %d\n", p.ClientSlots)
		}
		if p.MinClientVer != "" {
			fmt.Fprintf(buf, "min_client_ver = %s\n", strconv.Quote(p.MinClientVer))
		}
		if p.Subscription != nil {
			fmt.Fprintf(buf, "\n[nodes.%s.proxy.subscription]\n", name)
			fmt.Fprintf(buf, "enabled = %v\n", p.Subscription.Enabled)
			if p.Subscription.Domain != "" {
				fmt.Fprintf(buf, "domain = %s\n", strconv.Quote(p.Subscription.Domain))
			}
			if p.Subscription.BackendPort > 0 {
				fmt.Fprintf(buf, "backend_port = %d\n", p.Subscription.BackendPort)
			}
			if p.Subscription.VHostPort > 0 {
				fmt.Fprintf(buf, "vhost_port = %d\n", p.Subscription.VHostPort)
			}
			if p.Subscription.ClashRulesFile != "" {
				fmt.Fprintf(buf, "clash_rules_file = %s\n", strconv.Quote(p.Subscription.ClashRulesFile))
			}
			if len(p.Subscription.ClashRules) > 0 {
				q := make([]string, len(p.Subscription.ClashRules))
				for i, r := range p.Subscription.ClashRules {
					q[i] = strconv.Quote(r)
				}
				fmt.Fprintf(buf, "clash_rules = [%s]\n", strings.Join(q, ", "))
			}
		}
	}

	if n.Security != nil {
		s := n.Security
		fmt.Fprintf(buf, "\n[nodes.%s.security]\n", name)
		if s.CrowdSecImage != "" {
			fmt.Fprintf(buf, "crowdsec_image = %s\n", strconv.Quote(s.CrowdSecImage))
		}
		if s.LAPIPort > 0 {
			fmt.Fprintf(buf, "lapi_port = %d\n", s.LAPIPort)
		}
		if len(s.Collections) > 0 {
			q := make([]string, len(s.Collections))
			for i, c := range s.Collections {
				q[i] = strconv.Quote(c)
			}
			fmt.Fprintf(buf, "collections = [%s]\n", strings.Join(q, ", "))
		}
		if s.DisableCollections != nil {
			q := make([]string, len(s.DisableCollections))
			for i, c := range s.DisableCollections {
				q[i] = strconv.Quote(c)
			}
			fmt.Fprintf(buf, "disable_collections = [%s]\n", strings.Join(q, ", "))
		}
		if s.Bouncer != nil {
			fmt.Fprintf(buf, "\n[nodes.%s.security.bouncer]\n", name)
			fmt.Fprintf(buf, "enabled = %v\n", s.Bouncer.Enabled)
			if s.Bouncer.Mode != "" {
				fmt.Fprintf(buf, "mode = %s\n", strconv.Quote(s.Bouncer.Mode))
			}
		}
		if s.Endlessh != nil {
			fmt.Fprintf(buf, "\n[nodes.%s.security.endlessh]\n", name)
			fmt.Fprintf(buf, "enabled = %v\n", s.Endlessh.Enabled)
			if s.Endlessh.Image != "" {
				fmt.Fprintf(buf, "image = %s\n", strconv.Quote(s.Endlessh.Image))
			}
			if len(s.Endlessh.Ports) > 0 {
				parts := make([]string, len(s.Endlessh.Ports))
				for i, p := range s.Endlessh.Ports {
					parts[i] = strconv.Itoa(p)
				}
				fmt.Fprintf(buf, "ports = [%s]\n", strings.Join(parts, ", "))
			}
			if s.Endlessh.DelayMS > 0 {
				fmt.Fprintf(buf, "delay_ms = %d\n", s.Endlessh.DelayMS)
			}
			if s.Endlessh.MaxClients > 0 {
				fmt.Fprintf(buf, "max_clients = %d\n", s.Endlessh.MaxClients)
			}
		}
	}
}
