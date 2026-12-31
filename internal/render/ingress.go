package render

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ylang-ylang/wander-cli/internal/config"
	"github.com/ylang-ylang/wander-cli/internal/module"
)

type managedCertSpec struct {
	Name         string   `json:"name"`
	Domain       string   `json:"domain"`
	SANDomains   []string `json:"san_domains,omitempty"`
	Kind         string   `json:"kind"` // "pem" or "split"
	PEMPath      string   `json:"pem_path,omitempty"`
	CertPath     string   `json:"cert_path,omitempty"`
	KeyPath      string   `json:"key_path,omitempty"`
	ReloadTarget string   `json:"reload_target"` // "haproxy" or "derper"
}

type ingressCertManifest struct {
	TLSMode   string            `json:"tls_mode"`
	ACMEEmail string            `json:"acme_email,omitempty"`
	RenewDays int               `json:"renew_days"`
	Certs     []managedCertSpec `json:"certs"`
}

func safeACLName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// RenderIngressModule renders the independent `ingress` module (HAProxy 443 SNI router,
// TLS management + systemd renew timer, optional TLS-enforced FRPS, DERPer, and static HTML sites).
func RenderIngressModule(cfg *config.Config, configDir, nodeName string, enabledModules []string) (*ModuleBundle, error) {
	node, ok := cfg.Nodes[nodeName]
	if !ok || node == nil {
		return nil, fmt.Errorf("unknown node %q", nodeName)
	}
	if node.Type != config.NodeTypeVPS {
		return nil, fmt.Errorf("node %q has type %q, expected %q", nodeName, node.Type, config.NodeTypeVPS)
	}

	inCfg := node.EffectiveIngressConfig(enabledModules)
	hasProxy := module.Contains(enabledModules, module.Proxy)
	hasMonitor := module.Contains(enabledModules, module.Monitor)
	monViaHAProxy := hasMonitor && node.EffectiveReverseProxy(enabledModules) == config.ReverseProxyHAProxy

	var proxyCfg config.ProxyModuleConfig
	if hasProxy {
		proxyCfg = node.EffectiveProxyConfig(nodeName, cfg.BaseDomain, enabledModules)
	}

	frpsEnabled := inCfg.FRPS != nil && (inCfg.FRPS.Enabled == nil || *inCfg.FRPS.Enabled)
	derpEnabled := inCfg.DERP != nil && inCfg.DERP.Enabled

	var files []BundleFile
	var certs []managedCertSpec

	// 1. Collect managed TLS certs derived strictly from enabled modules (SSOT).
	if hasProxy {
		certs = append(certs, managedCertSpec{
			Name:         "relay",
			Domain:       proxyCfg.ServerName,
			Kind:         "pem",
			PEMPath:      "/opt/wander/ingress/certs/relay.pem",
			ReloadTarget: "haproxy",
		})
	}
	if monViaHAProxy && node.Domain != "" {
		certs = append(certs, managedCertSpec{
			Name:         "monitor",
			Domain:       node.Domain,
			Kind:         "pem",
			PEMPath:      fmt.Sprintf("/opt/wander/ingress/certs/%s.pem", node.Domain),
			ReloadTarget: "haproxy",
		})
	}
	if hasProxy && proxyCfg.Subscription != nil && proxyCfg.Subscription.Enabled && proxyCfg.Subscription.Domain != "" {
		certs = append(certs, managedCertSpec{
			Name:         "sub",
			Domain:       proxyCfg.Subscription.Domain,
			Kind:         "pem",
			PEMPath:      fmt.Sprintf("/opt/wander/ingress/certs/%s.pem", proxyCfg.Subscription.Domain),
			ReloadTarget: "haproxy",
		})
	}
	for _, site := range inCfg.StaticSites {
		primary := site.Hostnames[0]
		certs = append(certs, managedCertSpec{
			Name:         "static-" + site.Name,
			Domain:       primary,
			SANDomains:   site.Hostnames[1:],
			Kind:         "pem",
			PEMPath:      fmt.Sprintf("/opt/wander/ingress/certs/%s.pem", primary),
			ReloadTarget: "haproxy",
		})
	}
	if derpEnabled {
		host := inCfg.DERP.Hostname
		certs = append(certs, managedCertSpec{
			Name:         "derp",
			Domain:       host,
			Kind:         "split",
			CertPath:     fmt.Sprintf("/opt/wander/ingress/derp/%s.crt", host),
			KeyPath:      fmt.Sprintf("/opt/wander/ingress/derp/%s.key", host),
			ReloadTarget: "derper",
		})
	}

	// 2. Render haproxy.cfg.
	haproxyCfg := renderHAProxyConfig(nodeName, node, inCfg, hasProxy, proxyCfg, hasMonitor, monViaHAProxy, frpsEnabled, derpEnabled)
	files = append(files, BundleFile{
		Name:    "haproxy.cfg",
		Mode:    0o644,
		Content: []byte(haproxyCfg),
	})

	// 3. Render static HTML site files if declared.
	for _, site := range inCfg.StaticSites {
		htmlContent := site.HTML
		if htmlContent == "" && strings.TrimSpace(site.HTMLFile) != "" {
			src := site.HTMLFile
			if !filepath.IsAbs(src) {
				src = filepath.Join(configDir, src)
			}
			raw, err := os.ReadFile(src)
			if err != nil {
				return nil, fmt.Errorf("read static site %q html_file %s: %w", site.Name, src, err)
			}
			htmlContent = string(raw)
		}
		if htmlContent == "" {
			htmlContent = fmt.Sprintf("<!doctype html><html><head><meta charset=\"utf-8\"><title>%s</title></head><body><h1>%s</h1></body></html>\n", site.Name, site.Name)
		}
		files = append(files, BundleFile{
			Name:    fmt.Sprintf("static-%s.html", site.Name),
			Mode:    0o644,
			Content: []byte(htmlContent),
		})
	}

	// 4. Render FRPS config + 0600 token if enabled.
	if frpsEnabled {
		_, ingSec, _, err := config.EnsureIngressSecrets(configDir, nodeName)
		if err != nil {
			return nil, fmt.Errorf("ensure ingress secrets for %q: %w", nodeName, err)
		}
		frpsTOML := renderFRPSTOML(inCfg.FRPS)
		files = append(files,
			BundleFile{
				Name:    "frps.toml",
				Mode:    0o644,
				Content: []byte(frpsTOML),
			},
			BundleFile{
				Name:    "secrets/frp-token",
				Mode:    0o600,
				Secret:  true,
				Content: []byte(ingSec.FRPToken + "\n"),
			},
		)
	}

	// 5. Render certs.json + renew-tls.sh + systemd unit & timer.
	certManifestBytes, err := json.MarshalIndent(ingressCertManifest{
		TLSMode:   inCfg.TLSMode,
		ACMEEmail: inCfg.ACMEEmail,
		RenewDays: inCfg.RenewDays,
		Certs:     certs,
	}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal certs.json: %w", err)
	}
	certManifestBytes = append(certManifestBytes, '\n')

	// Optional Cloudflare DNS token file for lego mode (never fail if selfsigned or token absent during render).
	if inCfg.TLSMode == config.TLSModeLego {
		if cfToken, err := config.LoadCloudflareToken(configDir, cfg.DNS); err == nil && cfToken != "" {
			files = append(files, BundleFile{
				Name:    "secrets/cf-dns-token",
				Mode:    0o600,
				Secret:  true,
				Content: []byte(cfToken + "\n"),
			})
		}
	}

	files = append(files,
		BundleFile{
			Name:    "certs.json",
			Mode:    0o600,
			Content: certManifestBytes,
		},
		BundleFile{
			Name:    "renew-tls.sh",
			Mode:    0o700,
			Content: []byte(renderRenewTLSScript()),
		},
		BundleFile{
			Name:    "wander-tls-renew.service",
			Mode:    0o644,
			Content: []byte(renderTLSRenewService()),
		},
		BundleFile{
			Name:    "wander-tls-renew.timer",
			Mode:    0o644,
			Content: []byte(renderTLSRenewTimer()),
		},
		BundleFile{
			Name:    "compose.yaml",
			Mode:    0o644,
			Content: []byte(renderIngressCompose(nodeName, inCfg, frpsEnabled, derpEnabled)),
		},
		BundleFile{
			Name:    "apply-ingress.sh",
			Mode:    0o700,
			Content: []byte(renderApplyIngressScript(inCfg, frpsEnabled)),
		},
	)

	fp, hashes := ComputeFingerprint(files)
	return &ModuleBundle{
		Module:      module.Ingress,
		Node:        nodeName,
		Domain:      node.Domain,
		Fingerprint: fp,
		FileHashes:  hashes,
		Files:       files,
	}, nil
}

func renderHAProxyConfig(
	nodeName string,
	node *config.NodeConfig,
	in config.IngressModuleConfig,
	hasProxy bool,
	proxyCfg config.ProxyModuleConfig,
	hasMonitor bool,
	monViaHAProxy bool,
	frpsEnabled bool,
	derpEnabled bool,
) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# Managed by wander CLI (module: ingress) for %s\n", nodeName)
	b.WriteString("global\n")
	if hasMonitor {
		fmt.Fprintf(&b, "    log 127.0.0.1:%d local0 info\n", DefaultProxyTrafficSyslogPort)
	}
	b.WriteString(`    stats socket /run/haproxy-admin.sock mode 660 level admin
    stats timeout 30s
    user haproxy
    group haproxy
    maxconn 4096

defaults
    mode tcp
    timeout connect 10s
    timeout client 1h
    timeout server 1h
    timeout client-fin 30s
    timeout server-fin 30s
    timeout tunnel 1h

`)

	// Optional HTTP :80 -> HTTPS 301 redirect frontend.
	if in.PublicHTTPPort != nil && *in.PublicHTTPPort > 0 {
		fmt.Fprintf(&b, "frontend http_in\n    bind :%d\n    mode http\n", *in.PublicHTTPPort)
		if in.EnableHTTPRedirect == nil || *in.EnableHTTPRedirect {
			addRedirect := func(tag, host string) {
				acl := fmt.Sprintf("host_%s_%s", tag, safeACLName(host))
				fmt.Fprintf(&b, "    acl %s hdr(host) -i %s\n", acl, host)
				fmt.Fprintf(&b, "    http-request redirect scheme https code 301 if %s\n", acl)
			}
			if frpsEnabled {
				for _, svc := range in.FRPS.Services {
					for _, h := range svc.SNI {
						addRedirect("frp_"+svc.Name, h)
					}
				}
			}
			if derpEnabled {
				addRedirect("derp", in.DERP.Hostname)
			}
			if monViaHAProxy && node.Domain != "" {
				addRedirect("vm", node.Domain)
			}
			if hasProxy && proxyCfg.Subscription != nil && proxyCfg.Subscription.Enabled && proxyCfg.Subscription.Domain != "" {
				addRedirect("sub", proxyCfg.Subscription.Domain)
			}
			for _, site := range in.StaticSites {
				for _, h := range site.Hostnames {
					addRedirect("static_"+site.Name, h)
				}
			}
		}
		b.WriteString("    http-request return status 404\n\n")
	}

	// Unified 443 SNI routing frontend.
	fmt.Fprintf(&b, "frontend tls_in\n    bind :%d\n    tcp-request inspect-delay 5s\n", in.PublicHTTPSPort)
	if hasMonitor {
		b.WriteString("    log global\n")
		b.WriteString("    tcp-request content set-var(txn.sni) req.ssl_sni\n")
		b.WriteString("    tcp-request content accept if { req.ssl_hello_type 1 }\n")
		b.WriteString("    log-format \"%ci:%cp [%tr] %ft %b/%s %Tw/%Tc/%Tt %B %ts %ac/%fc/%bc/%sc/%rc %sq/%bq sni=%[var(txn.sni)] up=%U\"\n")
	} else {
		b.WriteString("    tcp-request content accept if { req.ssl_hello_type 1 }\n")
	}
	if hasProxy {
		fmt.Fprintf(&b, "    acl sni_xray_reality req.ssl_sni -i %s\n", proxyCfg.ServerName)
	}
	if frpsEnabled {
		for _, svc := range in.FRPS.Services {
			for _, h := range svc.SNI {
				fmt.Fprintf(&b, "    acl sni_frp_%s_%s req.ssl_sni -i %s\n", safeACLName(svc.Name), safeACLName(h), h)
			}
		}
	}
	if derpEnabled {
		fmt.Fprintf(&b, "    acl sni_derp req.ssl_sni -i %s\n", in.DERP.Hostname)
	}
	if monViaHAProxy && node.Domain != "" {
		fmt.Fprintf(&b, "    acl sni_vm req.ssl_sni -i %s\n", node.Domain)
	}
	if hasProxy && proxyCfg.Subscription != nil && proxyCfg.Subscription.Enabled && proxyCfg.Subscription.Domain != "" {
		fmt.Fprintf(&b, "    acl sni_sub req.ssl_sni -i %s\n", proxyCfg.Subscription.Domain)
	}
	for _, site := range in.StaticSites {
		for _, h := range site.Hostnames {
			fmt.Fprintf(&b, "    acl sni_static_%s_%s req.ssl_sni -i %s\n", safeACLName(site.Name), safeACLName(h), h)
		}
	}

	if hasProxy {
		b.WriteString("    use_backend xray_reality if sni_xray_reality\n")
	}
	var fallbackFRP string
	if frpsEnabled {
		for _, svc := range in.FRPS.Services {
			if svc.Fallback && fallbackFRP == "" {
				fallbackFRP = "frp_" + safeACLName(svc.Name)
			}
			for _, h := range svc.SNI {
				fmt.Fprintf(&b, "    use_backend frp_%s if sni_frp_%s_%s\n", safeACLName(svc.Name), safeACLName(svc.Name), safeACLName(h))
			}
		}
	}
	if derpEnabled {
		b.WriteString("    use_backend derp_backend if sni_derp\n")
	}
	if monViaHAProxy && node.Domain != "" {
		b.WriteString("    use_backend vm_tls_loopback if sni_vm\n")
	}
	if hasProxy && proxyCfg.Subscription != nil && proxyCfg.Subscription.Enabled && proxyCfg.Subscription.Domain != "" {
		b.WriteString("    use_backend sub_tls_loopback if sni_sub\n")
	}
	for _, site := range in.StaticSites {
		for _, h := range site.Hostnames {
			fmt.Fprintf(&b, "    use_backend static_%s_tls_loopback if sni_static_%s_%s\n", safeACLName(site.Name), safeACLName(site.Name), safeACLName(h))
		}
	}
	if fallbackFRP != "" {
		fmt.Fprintf(&b, "    default_backend %s\n\n", fallbackFRP)
	} else {
		b.WriteString("    default_backend reject_unknown\n\n")
	}

	// Loopback TLS vhosts.
	if hasProxy {
		fmt.Fprintf(&b, `frontend reality_fallback
    bind 127.0.0.1:%d ssl crt /usr/local/etc/haproxy/certs/relay.pem
    mode http
    http-request return status 200 content-type text/plain string "ok\n"

`, proxyCfg.FallbackPort)
	}

	if monViaHAProxy && node.Domain != "" {
		fmt.Fprintf(&b, `frontend vm_tls
    bind 127.0.0.1:%d ssl crt /usr/local/etc/haproxy/certs/%s.pem
    mode http
    default_backend vm_http

backend vm_http
    mode http
    server vm 127.0.0.1:%d

backend vm_tls_loopback
    server vm_tls 127.0.0.1:%d

`, config.DefaultMonVHostPort, node.Domain, DefaultGatePort, config.DefaultMonVHostPort)
	}

	if hasProxy && proxyCfg.Subscription != nil && proxyCfg.Subscription.Enabled && proxyCfg.Subscription.Domain != "" {
		sub := proxyCfg.Subscription
		fmt.Fprintf(&b, `frontend sub_tls
    bind 127.0.0.1:%d ssl crt /usr/local/etc/haproxy/certs/%s.pem
    mode http
    http-request return status 404 if { path -m str / }
    default_backend sub_http

backend sub_http
    mode http
    server sub 127.0.0.1:%d

backend sub_tls_loopback
    server sub_tls 127.0.0.1:%d

`, sub.VHostPort, sub.Domain, sub.BackendPort, sub.VHostPort)
	}

	for _, site := range in.StaticSites {
		safe := safeACLName(site.Name)
		primary := site.Hostnames[0]
		fmt.Fprintf(&b, `frontend static_%[1]s_tls
    bind 127.0.0.1:%[2]d ssl crt /usr/local/etc/haproxy/certs/%[3]s.pem
    mode http
    http-request return status 200 content-type "text/html; charset=utf-8" hdr cache-control "public, max-age=300" file /usr/local/etc/haproxy/static-%[4]s.html if { path / } or { path /index.html }
    http-request return status 204 if { path /favicon.ico }
    http-request return status 404 content-type "text/plain; charset=utf-8" string "Not Found\n"

backend static_%[1]s_tls_loopback
    server static_%[1]s_tls 127.0.0.1:%[2]d

`, safe, site.VHostPort, primary, site.Name)
	}

	// Backends.
	if hasProxy {
		fmt.Fprintf(&b, "backend xray_reality\n")
		fmt.Fprintf(&b, "    stick-table type string size 16 expire 30s store conn_cur,bytes_in_rate(1000ms),bytes_out_rate(1000ms)\n")
		fmt.Fprintf(&b, "    tcp-request content track-sc0 str(xray-pool)\n")
		fmt.Fprintf(&b, "    tcp-request content reject if { sc0_conn_cur gt %d }\n", in.XrayMaxConns)
		if in.XrayUploadBps > 0 {
			fmt.Fprintf(&b, "    filter bwlim-in xray-in limit %d key str(xray-pool) table xray_reality\n", in.XrayUploadBps)
			fmt.Fprintf(&b, "    tcp-request content set-bandwidth-limit xray-in\n")
		}
		if in.XrayDownloadBps > 0 {
			fmt.Fprintf(&b, "    filter bwlim-out xray-out limit %d key str(xray-pool) table xray_reality\n", in.XrayDownloadBps)
			fmt.Fprintf(&b, "    tcp-response content set-bandwidth-limit xray-out\n")
		}
		pp := ""
		if hasMonitor {
			pp = " send-proxy-v2"
		}
		fmt.Fprintf(&b, "    server xray 127.0.0.1:%d%s\n\n", proxyCfg.InternalPort, pp)
	}

	if frpsEnabled {
		for _, svc := range in.FRPS.Services {
			safe := safeACLName(svc.Name)
			pp := ""
			if svc.ProxyProtocol {
				pp = " send-proxy-v2"
			}
			fmt.Fprintf(&b, `backend frp_%[1]s
    stick-table type string size 16 expire 30s store conn_cur
    tcp-request content track-sc0 str(%[1]s-pool)
    tcp-request content reject if { sc0_conn_cur gt %[2]d }
    server %[1]s 127.0.0.1:%[3]d%[4]s

`, safe, svc.MaxConns, svc.RemotePort, pp)
		}
	}

	if derpEnabled {
		fmt.Fprintf(&b, `backend derp_backend
    stick-table type string size 16 expire 30s store conn_cur
    tcp-request content track-sc0 str(derp-pool)
    tcp-request content reject if { sc0_conn_cur gt 512 }
    server derp 127.0.0.1:%d

`, in.DERP.LocalPort)
	}

	if fallbackFRP == "" {
		b.WriteString("backend reject_unknown\n    server reject 127.0.0.1:1\n\n")
	}

	fmt.Fprintf(&b, `listen stats
    bind 127.0.0.1:%d
    mode http
    http-request return status 200 content-type text/plain string OK if { path /ping }
    stats enable
    stats uri /stats
`, in.ManagementPort)

	return b.String()
}

func renderFRPSTOML(frps *config.FRPSConfig) string {
	bindAddr := "0.0.0.0"
	if frps.BindLoopback != nil && *frps.BindLoopback {
		bindAddr = "127.0.0.1"
	}
	allow := make([]string, 0, len(frps.Services))
	for _, svc := range frps.Services {
		allow = append(allow, fmt.Sprintf("{ start = %d, end = %d }", svc.RemotePort, svc.RemotePort))
	}
	maxPorts := len(frps.Services)
	if maxPorts < 1 {
		maxPorts = 1
	}
	return fmt.Sprintf(`# Managed by wander CLI (module: ingress / frps)
bindAddr = %q
bindPort = %d
proxyBindAddr = "127.0.0.1"
transport.tls.force = true
transport.tls.certFile = "/run/secrets/frps.crt"
transport.tls.keyFile = "/run/secrets/frps.key"
auth.method = "token"
auth.tokenSource.type = "file"
auth.tokenSource.file.path = "/run/secrets/frp_token"
auth.additionalScopes = ["HeartBeats", "NewWorkConns"]
allowPorts = [%s]
maxPortsPerClient = %d
detailedErrorsToClient = false
log.to = "console"
log.level = "info"
`, bindAddr, frps.BindPort, strings.Join(allow, ", "), maxPorts)
}

func renderIngressCompose(nodeName string, in config.IngressModuleConfig, frpsEnabled, derpEnabled bool) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# Managed by wander CLI (module: ingress) for %s\nservices:\n", nodeName)
	fmt.Fprintf(&b, `  haproxy:
    image: %s
    container_name: vps-haproxy
    command: ["haproxy", "-W", "-db", "-f", "/usr/local/etc/haproxy/haproxy.cfg"]
    user: "0:0"
    network_mode: host
    restart: unless-stopped
    read_only: true
    tmpfs:
      - /run
    volumes:
      - ./haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro
      - ./certs:/usr/local/etc/haproxy/certs:ro
`, in.HAProxyImage)
	for _, site := range in.StaticSites {
		fmt.Fprintf(&b, "      - ./static-%[1]s.html:/usr/local/etc/haproxy/static-%[1]s.html:ro\n", site.Name)
	}
	fmt.Fprintf(&b, `    healthcheck:
      test: ["CMD-SHELL", "wget -q -O /dev/null http://127.0.0.1:%d/ping"]
      interval: 30s
      timeout: 5s
      retries: 3
`, in.ManagementPort)

	if frpsEnabled {
		fmt.Fprintf(&b, `
  frps:
    image: %s
    container_name: vps-frps
    command: ["-c", "/etc/frp/frps.toml"]
    network_mode: host
    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    volumes:
      - ./frps.toml:/etc/frp/frps.toml:ro
      - ./secrets/frp-token:/run/secrets/frp_token:ro
      - ./secrets/frps.crt:/run/secrets/frps.crt:ro
      - ./secrets/frps.key:/run/secrets/frps.key:ro
    healthcheck:
      test: ["CMD", "frps", "verify", "-c", "/etc/frp/frps.toml"]
      interval: 30s
      timeout: 5s
      retries: 3
`, in.FRPS.Image)
	}

	if derpEnabled {
		d := in.DERP
		stunFlag := "true"
		if d.STUN != nil && !*d.STUN {
			stunFlag = "false"
		}
		fmt.Fprintf(&b, `
  derper:
    image: %s
    container_name: vps-derper
    init: true
    command:
      - derper
      - -hostname=%s
      - -a=:%d
      - -http-port=-1
      - -stun=%s
      - -stun-port=%d
      - -verify-clients=%v
      - -certmode=manual
      - -certdir=/run/secrets/derp
      - -c=/var/lib/derper/derper.key
    ports:
      - "127.0.0.1:%d:%d/tcp"
`, d.Image, d.Hostname, d.LocalPort, stunFlag, d.STUNPort, d.VerifyClients, d.LocalPort, d.LocalPort)
		if stunFlag == "true" {
			fmt.Fprintf(&b, "      - \"0.0.0.0:%d:%d/udp\"\n", d.STUNPort, d.STUNPort)
		}
		fmt.Fprintf(&b, `    extra_hosts:
      - "%s:127.0.0.1"
    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    tmpfs:
      - /run
    volumes:
      - ./derp:/run/secrets/derp:ro
      - ./data/derper:/var/lib/derper
`, d.Hostname)
	}

	return b.String()
}

func renderTLSRenewService() string {
	return `[Unit]
Description=WANDer autonomous TLS certificate renewal
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/opt/wander/ingress/renew-tls.sh
TimeoutStartSec=600
`
}

func renderTLSRenewTimer() string {
	return `[Unit]
Description=Run WANDer TLS certificate renewal twice daily

[Timer]
OnCalendar=*-*-* 03,15:00:00
RandomizedDelaySec=1800
Persistent=true

[Install]
WantedBy=timers.target
`
}

func renderRenewTLSScript() string {
	return `#!/usr/bin/env bash
# Managed by wander CLI (module: ingress)
# Supports tls_mode=lego (Cloudflare DNS-01) and tls_mode=selfsigned.
# Always writes HAProxy .pem files IN PLACE to preserve host inode for bind mounts,
# validates with haproxy -c, and reloads via docker exec vps-haproxy sh -c "kill -USR2 1".
set -euo pipefail

FORCE=0
BOOTSTRAP_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    --bootstrap-only) BOOTSTRAP_ONLY=1 ;;
  esac
done

python3 - "$FORCE" "$BOOTSTRAP_ONLY" <<'PYEOF'
import json, os, subprocess, sys, tempfile

force = sys.argv[1] == "1"
bootstrap_only = sys.argv[2] == "1"

manifest_path = "/opt/wander/ingress/certs.json"
with open(manifest_path, "r", encoding="utf-8") as f:
    cfg = json.load(f)

tls_mode = cfg.get("tls_mode", "lego")
acme_email = cfg.get("acme_email", "")
renew_days = int(cfg.get("renew_days", 30))
certs = cfg.get("certs", [])

os.makedirs("/opt/wander/ingress/certs", mode=0o700, exist_ok=True)
os.chmod("/opt/wander/ingress/certs", 0o700)
os.makedirs("/opt/wander/ingress/derp", mode=0o700, exist_ok=True)
os.chmod("/opt/wander/ingress/derp", 0o700)

def run_cmd(cmd, env=None, input_bytes=None):
    return subprocess.run(cmd, env=env, input=input_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

def needs_renewal(cert):
    if force:
        return True
    target = cert["pem_path"] if cert["kind"] == "pem" else cert["cert_path"]
    if not os.path.isfile(target) or os.path.getsize(target) == 0:
        return True
    if cert["kind"] == "split":
        kp = cert.get("key_path", "")
        if not kp or not os.path.isfile(kp) or os.path.getsize(kp) == 0:
            return True
    if bootstrap_only:
        return False
    secs = max(0, renew_days) * 86400
    r = run_cmd(["openssl", "x509", "-noout", "-checkend", str(secs), "-in", target])
    return r.returncode != 0

def generate_selfsigned(domain, san_domains):
    all_domains = [domain] + [d for d in (san_domains or []) if d != domain]
    san_ext = "subjectAltName=" + ",".join(f"DNS:{d}" for d in all_domains)
    with tempfile.TemporaryDirectory() as td:
        crt_p = os.path.join(td, "cert.crt")
        key_p = os.path.join(td, "cert.key")
        r = run_cmd([
            "openssl", "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "90",
            "-subj", f"/CN={domain}",
            "-addext", san_ext,
            "-keyout", key_p, "-out", crt_p,
        ])
        if r.returncode != 0:
            raise RuntimeError(f"openssl selfsigned failed for {domain}: {r.stderr.decode('utf-8', 'replace')}")
        with open(crt_p, "rb") as f:
            crt_b = f.read()
        with open(key_p, "rb") as f:
            key_b = f.read()
        return crt_b, key_b

def generate_lego(domain, san_domains):
    lego_bin = "/usr/local/bin/lego"
    if not os.path.isfile(lego_bin):
        raise RuntimeError(f"lego binary missing at {lego_bin} (install lego or set tls_mode = \"selfsigned\")")
    token_path = "/opt/wander/ingress/secrets/cf-dns-token"
    if not os.path.isfile(token_path):
        raise RuntimeError(f"Cloudflare DNS token missing at {token_path}")
    with open(token_path, "r", encoding="utf-8") as f:
        cf_token = f.read().strip()
    if not acme_email:
        raise RuntimeError("ingress.acme_email is required when tls_mode = \"lego\"")
    lego_dir = "/opt/wander/state/lego"
    os.makedirs(lego_dir, mode=0o700, exist_ok=True)
    os.chmod(lego_dir, 0o700)
    env = dict(os.environ)
    env["CF_DNS_API_TOKEN"] = cf_token
    all_domains = [domain] + [d for d in (san_domains or []) if d != domain]
    cmd = [
        lego_bin, "--accept-tos", "--email", acme_email,
        "--path", lego_dir, "--dns", "cloudflare",
        "--dns.propagation.wait", "20s",
    ]
    for d in all_domains:
        cmd.extend(["--domains", d])
    cmd.append("run")
    r = run_cmd(cmd, env=env)
    if r.returncode != 0:
        raise RuntimeError(f"lego failed for {domain}: {r.stderr.decode('utf-8', 'replace')[-600:]}")
    with open(os.path.join(lego_dir, "certificates", f"{domain}.crt"), "rb") as f:
        crt_b = f.read()
    with open(os.path.join(lego_dir, "certificates", f"{domain}.key"), "rb") as f:
        key_b = f.read()
    return crt_b, key_b

def write_in_place(path, data):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    prev = None
    if os.path.isfile(path):
        with open(path, "rb") as f:
            prev = f.read()
        # Write in place so single-file Docker bind mounts keep the exact same inode.
        with open(path, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(path, 0o600)
    else:
        with open(path, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(path, 0o600)
    return prev

def container_running(name):
    r = run_cmd(["docker", "inspect", "-f", "{{.State.Running}}", name])
    return r.returncode == 0 and r.stdout.decode().strip() == "true"

results = {}
reload_haproxy = False
reload_derper = False
backups = {}

for cert in certs:
    dom = cert["domain"]
    if not needs_renewal(cert):
        results[dom] = "skipped"
        continue
    if tls_mode == "selfsigned":
        crt_b, key_b = generate_selfsigned(dom, cert.get("san_domains", []))
    else:
        crt_b, key_b = generate_lego(dom, cert.get("san_domains", []))

    if cert["kind"] == "pem":
        pem_b = crt_b.rstrip(b"\n") + b"\n" + key_b.rstrip(b"\n") + b"\n"
        prev = write_in_place(cert["pem_path"], pem_b)
        backups[cert["pem_path"]] = prev
        results[dom] = "renewed"
        reload_haproxy = True
    else:
        write_in_place(cert["cert_path"], crt_b)
        write_in_place(cert["key_path"], key_b)
        results[dom] = "renewed"
        reload_derper = True

reloaded = []
if reload_haproxy and not bootstrap_only and container_running("vps-haproxy"):
    chk = run_cmd(["docker", "exec", "vps-haproxy", "haproxy", "-c", "-f", "/usr/local/etc/haproxy/haproxy.cfg"])
    if chk.returncode != 0:
        for p, prev in backups.items():
            if prev is not None:
                write_in_place(p, prev)
        raise RuntimeError("haproxy -c failed after cert renewal; rolled back: " + chk.stderr.decode("utf-8", "replace"))
    # Zero-downtime master-worker reload via USR2 inside container (avoids manual stop flag).
    rel = run_cmd(["docker", "exec", "vps-haproxy", "sh", "-c", "kill -USR2 1"])
    if rel.returncode != 0:
        raise RuntimeError("haproxy USR2 reload failed: " + rel.stderr.decode("utf-8", "replace"))
    reloaded.append("vps-haproxy")

if reload_derper and not bootstrap_only and container_running("vps-derper"):
    run_cmd(["docker", "restart", "vps-derper"])
    reloaded.append("vps-derper")

print(json.dumps({"tls_mode": tls_mode, "certs": results, "reloaded": reloaded}))
PYEOF
`
}

func renderApplyIngressScript(in config.IngressModuleConfig, frpsEnabled bool) string {
	frpsPrep := ""
	if frpsEnabled {
		frpsPrep = fmt.Sprintf(`
# Ensure FRPS internal TLS cert/key exist (0600, ECDSA P-256, for transport.tls.force = true)
mkdir -p /opt/wander/ingress/secrets
chmod 0700 /opt/wander/ingress/secrets
if [ ! -f /opt/wander/ingress/secrets/frps.crt ] || [ ! -f /opt/wander/ingress/secrets/frps.key ]; then
  echo "[ingress] generating internal FRPS TLS certificate..."
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 3650 \
    -subj "/CN=wander-frps" \
    -keyout /opt/wander/ingress/secrets/frps.key \
    -out /opt/wander/ingress/secrets/frps.crt >/dev/null 2>&1
  chmod 0600 /opt/wander/ingress/secrets/frps.key /opt/wander/ingress/secrets/frps.crt
fi
echo "[ingress] validating frps.toml with frps verify..."
docker run --rm --network none \
  -v /opt/wander/ingress/frps.toml:/etc/frp/frps.toml:ro \
  -v /opt/wander/ingress/secrets/frp-token:/run/secrets/frp_token:ro \
  -v /opt/wander/ingress/secrets/frps.crt:/run/secrets/frps.crt:ro \
  -v /opt/wander/ingress/secrets/frps.key:/run/secrets/frps.key:ro \
  %q verify -c /etc/frp/frps.toml
`, in.FRPS.Image)
	}
	staticVols := ""
	for _, site := range in.StaticSites {
		staticVols += fmt.Sprintf("  -v /opt/wander/ingress/static-%[1]s.html:/usr/local/etc/haproxy/static-%[1]s.html:ro \\\n", site.Name)
	}
	return fmt.Sprintf(`#!/usr/bin/env bash
# Managed by wander CLI (module: ingress)
set -euo pipefail
umask 077

mkdir -p /opt/wander/ingress/certs /opt/wander/ingress/derp /opt/wander/ingress/secrets /opt/wander/ingress/data/derper
chmod 0700 /opt/wander/ingress /opt/wander/ingress/certs /opt/wander/ingress/derp /opt/wander/ingress/secrets
chmod 0600 /opt/wander/ingress/certs.json
chmod 0700 /opt/wander/ingress/renew-tls.sh
%s
# Bootstrap any missing TLS certs before validating HAProxy config
/opt/wander/ingress/renew-tls.sh --bootstrap-only >/dev/null

# Pre-flight validate haproxy.cfg BEFORE touching running vps-haproxy
echo "[ingress] validating haproxy.cfg with haproxy -c..."
docker run --rm --network none --user 0:0 \
  -v /opt/wander/ingress/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro \
  -v /opt/wander/ingress/certs:/usr/local/etc/haproxy/certs:ro \
%s  %q haproxy -c -f /usr/local/etc/haproxy/haproxy.cfg

cd /opt/wander/ingress
docker compose -f /opt/wander/ingress/compose.yaml up -d --remove-orphans

# Zero-downtime reload if vps-haproxy was already running with an updated haproxy.cfg
if docker inspect -f '{{.State.Running}}' vps-haproxy 2>/dev/null | grep -qx true; then
  docker exec vps-haproxy sh -c "kill -USR2 1" >/dev/null 2>&1 || true
fi

# Install and enable autonomous TLS renewal timer
install -m 0644 /opt/wander/ingress/wander-tls-renew.service /etc/systemd/system/wander-tls-renew.service
install -m 0644 /opt/wander/ingress/wander-tls-renew.timer /etc/systemd/system/wander-tls-renew.timer
systemctl daemon-reload
systemctl enable --now wander-tls-renew.timer
echo "[ingress] apply complete"
`, frpsPrep, staticVols, in.HAProxyImage)
}
