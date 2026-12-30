package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/ylang-ylang/wander-cli/internal/cloudflare"
	"github.com/ylang-ylang/wander-cli/internal/config"
	"github.com/ylang-ylang/wander-cli/internal/deploy"
	"github.com/ylang-ylang/wander-cli/internal/module"
	"github.com/ylang-ylang/wander-cli/internal/probe"
	"github.com/ylang-ylang/wander-cli/internal/render"
	"github.com/ylang-ylang/wander-cli/internal/version"
)

// App holds injectable IO and backends for clean CLI execution and testing.
type App struct {
	Stdout         io.Writer
	Stderr         io.Writer
	SSHRunner      deploy.Runner
	HTTPClient     *http.Client
	LookupHost     func(ctx context.Context, host string) ([]string, error)
	CloudflareBase string
}

func DefaultApp() *App {
	return &App{
		Stdout:    os.Stdout,
		Stderr:    os.Stderr,
		SSHRunner: deploy.ExecRunner{},
	}
}

// Run dispatches CLI arguments and returns a process exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	if a.Stdout == nil {
		a.Stdout = os.Stdout
	}
	if a.Stderr == nil {
		a.Stderr = os.Stderr
	}

	globalCfg, rest, helpRequested, err := extractGlobalFlags(args)
	if err != nil {
		fmt.Fprintf(a.Stderr, "error: %v\n", err)
		return 2
	}
	if helpRequested || len(rest) == 0 {
		a.printRootUsage(a.Stdout)
		if len(rest) == 0 && !helpRequested {
			return 2
		}
		return 0
	}

	cmd := rest[0]
	subArgs := rest[1:]

	switch cmd {
	case "version", "--version", "-v":
		err = a.cmdVersion(subArgs)
	case "help", "-h", "--help":
		a.printRootUsage(a.Stdout)
		return 0
	case "init":
		err = a.cmdInit(globalCfg, subArgs)
	case "node":
		err = a.cmdNode(globalCfg, subArgs)
	case "dns":
		err = a.cmdDNS(ctx, globalCfg, subArgs)
	case "vps":
		err = a.cmdVPS(ctx, globalCfg, subArgs)
	case "status":
		err = a.cmdStatus(ctx, globalCfg, subArgs)
	default:
		fmt.Fprintf(a.Stderr, "error: unknown command %q\n\n", cmd)
		a.printRootUsage(a.Stderr)
		return 2
	}

	if err != nil {
		var exitErr *exitCodeError
		if errors.As(err, &exitErr) {
			if exitErr.msg != "" {
				fmt.Fprintf(a.Stderr, "error: %s\n", exitErr.msg)
			}
			return exitErr.code
		}
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintf(a.Stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

type exitCodeError struct {
	code int
	msg  string
}

func (e *exitCodeError) Error() string { return e.msg }

func extractGlobalFlags(args []string) (configPath string, rest []string, help bool, err error) {
	i := 0
	for i < len(args) {
		arg := args[i]
		switch {
		case arg == "--config" || arg == "-c":
			if i+1 >= len(args) {
				return "", nil, false, fmt.Errorf("%s requires a value", arg)
			}
			configPath = args[i+1]
			i += 2
		case strings.HasPrefix(arg, "--config="):
			configPath = strings.TrimPrefix(arg, "--config=")
			i++
		case arg == "-h" || arg == "--help":
			return configPath, nil, true, nil
		default:
			return configPath, args[i:], false, nil
		}
	}
	return configPath, nil, false, nil
}

type boolFlag interface {
	IsBoolFlag() bool
}

// parseFlagsFlexible allows flags to appear before or after positional arguments.
func parseFlagsFlexible(fs *flag.FlagSet, args []string) error {
	var flagArgs, posArgs []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posArgs = append(posArgs, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			posArgs = append(posArgs, arg)
			continue
		}
		flagArgs = append(flagArgs, arg)
		if strings.Contains(arg, "=") {
			continue
		}
		name := strings.TrimLeft(arg, "-")
		if name == "h" || name == "help" {
			continue
		}
		f := fs.Lookup(name)
		if f == nil {
			continue
		}
		if bf, ok := f.Value.(boolFlag); ok && bf.IsBoolFlag() {
			continue
		}
		if i+1 < len(args) {
			i++
			flagArgs = append(flagArgs, args[i])
		}
	}
	return fs.Parse(append(flagArgs, posArgs...))
}

func (a *App) writeJSON(v any) error {
	enc := json.NewEncoder(a.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func (a *App) printRootUsage(w io.Writer) {
	fmt.Fprintf(w, `wander — Decentralized VPS monitoring & node fleet CLI

Usage:
  wander [--config <path>] <command> [subcommand] [flags]

Commands:
  version                    Print version, commit, and build date
  init                       Initialize wander.toml and 0700 secrets/ directory
  node add|list|rm           Manage declarative nodes and 0600 per-node secrets
  dns sync                   Sync Cloudflare A/AAAA records (proxied=false)
  vps render <node|all>      Render selected independent modules (--modules base,ingress,proxy,security,monitor)
  vps up <node|all>          Deploy selected modules via detached systemd-run (or --foreground)
  vps drift <node|all>       Read-only SSH drift audit for selected modules
  vps verify <node|all>      Verify selected modules (host modules + monitor HTTP/DNS)
  vps tls renew <node|all>   Trigger TLS renewal & zero-downtime HAProxy USR2 reload (ingress module)
  vps mon render <node|all>  Shortcut: render standalone monitor bundle (v0.1.0 compatible)
  vps mon up <node|all>      Shortcut: deploy standalone monitor bundle (v0.1.0 compatible)
  vps creds <node>           Read bootstrapped initial admin password over SSH
  status                     Concurrently query all VPS nodes (quota, reset, CPU, RAM)

Environment:
  WANDER_CONFIG              Override default config path (~/.config/wander/wander.toml)
  CLOUDFLARE_API_TOKEN       Fallback Cloudflare API token if token_file is absent

Run "wander <command> --help" for command-specific flags.
`)
}

// --- version ---

func (a *App) cmdVersion(args []string) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := parseFlagsFlexible(fs, args); err != nil {
		return err
	}
	if *asJSON {
		return a.writeJSON(version.Current())
	}
	fmt.Fprintln(a.Stdout, version.String())
	return nil
}

// --- init ---

func (a *App) cmdInit(globalCfg string, args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	dir := fs.String("dir", "", "config directory (default ~/.config/wander or --config)")
	domain := fs.String("domain", "", "base domain for auto-derived monitor domains (e.g. example.com)")
	cfZoneID := fs.String("cf-zone-id", "", "Cloudflare DNS zone ID")
	cfTokenFile := fs.String("cf-token-file", "", "path to Cloudflare API token file (default secrets/cloudflare.token)")
	force := fs.Bool("force", false, "overwrite existing wander.toml")
	asJSON := fs.Bool("json", false, "output JSON")
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "Usage: wander init [--dir <path>] [--domain <base-domain>] [--cf-zone-id <id>] [--cf-token-file <path>] [--force] [--json]\n")
		fs.PrintDefaults()
	}
	if err := parseFlagsFlexible(fs, args); err != nil {
		return err
	}

	targetOverride := *dir
	if targetOverride == "" {
		targetOverride = globalCfg
	}
	paths, err := config.ResolvePaths(targetOverride)
	if err != nil {
		return err
	}
	cfg, err := config.Init(paths, *domain, *cfZoneID, *cfTokenFile, *force)
	if err != nil {
		return err
	}

	if *asJSON {
		return a.writeJSON(map[string]any{
			"config_file": paths.ConfigFile,
			"secrets_dir": paths.SecretsDir,
			"base_domain": cfg.BaseDomain,
			"dns":         cfg.DNS,
		})
	}
	fmt.Fprintf(a.Stdout, "Initialized WANDer config:\n")
	fmt.Fprintf(a.Stdout, "  config:  %s\n", paths.ConfigFile)
	fmt.Fprintf(a.Stdout, "  secrets: %s (0700)\n", paths.SecretsDir)
	if cfg.BaseDomain != "" {
		fmt.Fprintf(a.Stdout, "  domain:  %s\n", cfg.BaseDomain)
	}
	fmt.Fprintf(a.Stdout, "\nNext steps:\n")
	fmt.Fprintf(a.Stdout, "  1. Store your Cloudflare API token (0600) at %s\n", filepath.Join(paths.ConfigDir, cfg.DNS.TokenFile))
	fmt.Fprintf(a.Stdout, "  2. Add a VPS node: wander node add --name us1 --type vps --host 203.0.113.10\n")
	return nil
}

// --- node ---

func (a *App) cmdNode(globalCfg string, args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintf(a.Stderr, `Usage: wander node <subcommand> [flags]

Subcommands:
  add    Add a node to wander.toml and mint 0600 Basic Auth credentials
  list   List configured nodes (never prints secret values)
  rm     Remove a node from wander.toml
`)
		if len(args) == 0 {
			return &exitCodeError{code: 2}
		}
		return nil
	}
	switch args[0] {
	case "add":
		return a.cmdNodeAdd(globalCfg, args[1:])
	case "list", "ls":
		return a.cmdNodeList(globalCfg, args[1:])
	case "rm", "remove", "delete":
		return a.cmdNodeRm(globalCfg, args[1:])
	default:
		return fmt.Errorf("unknown node subcommand %q (expected add, list, or rm)", args[0])
	}
}

func (a *App) cmdNodeAdd(globalCfg string, args []string) error {
	fs := flag.NewFlagSet("node add", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	cfgFlag := fs.String("config", globalCfg, "config path override")
	name := fs.String("name", "", "unique node identifier (e.g. us1, eu1)")
	nodeType := fs.String("type", config.NodeTypeVPS, "node type (currently: vps)")
	host := fs.String("host", "", "SSH hostname or IP address")
	publicIP := fs.String("public-ip", "", "public IP for DNS record (defaults to --host if literal IP)")
	domain := fs.String("domain", "", "monitor FQDN (defaults to mon.<name>.<base_domain>)")
	sshUser := fs.String("ssh-user", config.DefaultSSHUser, "SSH username")
	sshPort := fs.Int("ssh-port", config.DefaultSSHPort, "SSH port")
	sshKey := fs.String("ssh-key", "", "SSH private key path")
	quotaGiB := fs.Float64("quota-gib", config.DefaultQuotaGiB, "monthly traffic quota in GiB")
	resetDay := fs.Int("reset-day", config.DefaultResetDay, "monthly quota reset day (1-28 UTC)")
	provider := fs.String("provider", "", "VPS provider label")
	location := fs.String("location", "", "VPS location label")
	reverseProxy := fs.String("reverse-proxy", config.DefaultReverseProxy, "reverse proxy mode: caddy or none")
	dashboardImage := fs.String("dashboard-image", config.DefaultDashboardImage, "dashboard container image")
	peersFlag := fs.String("peers", "auto", "peer federation: \"auto\", \"none\", or comma-separated node names")
	modulesFlag := fs.String("modules", "", "optional comma-separated independent modules (e.g. base,monitor)")
	asJSON := fs.Bool("json", false, "output JSON (without secret values)")
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "Usage: wander node add --name <id> --type vps --host <ssh-host> [flags]\n")
		fs.PrintDefaults()
	}
	if err := parseFlagsFlexible(fs, args); err != nil {
		return err
	}

	paths, err := config.ResolvePaths(*cfgFlag)
	if err != nil {
		return err
	}
	cfg, err := config.Load(paths.ConfigFile)
	if err != nil {
		return err
	}

	nodeName := strings.ToLower(strings.TrimSpace(*name))
	if err := config.ValidateNodeName(nodeName); err != nil {
		return err
	}
	if _, exists := cfg.Nodes[nodeName]; exists {
		return fmt.Errorf("node %q already exists in %s", nodeName, paths.ConfigFile)
	}

	peerSpec := config.AutoPeers()
	rawPeers := strings.TrimSpace(strings.ToLower(*peersFlag))
	switch rawPeers {
	case "", "auto":
		peerSpec = config.AutoPeers()
	case "none":
		peerSpec = config.PeerSpec{Auto: false}
	default:
		parts := strings.Split(rawPeers, ",")
		var list []string
		for _, p := range parts {
			if t := strings.TrimSpace(p); t != "" {
				list = append(list, t)
			}
		}
		peerSpec = config.PeerSpec{Auto: false, Nodes: list}
	}

	var declaredModules []string
	if strings.TrimSpace(*modulesFlag) != "" {
		parsedMods, err := module.SortAndValidate(strings.Split(*modulesFlag, ","))
		if err != nil {
			return err
		}
		declaredModules = parsedMods
	}

	node := &config.NodeConfig{
		Type:           strings.ToLower(strings.TrimSpace(*nodeType)),
		Host:           strings.TrimSpace(*host),
		SSHUser:        strings.TrimSpace(*sshUser),
		SSHPort:        *sshPort,
		SSHKey:         strings.TrimSpace(*sshKey),
		PublicIP:       strings.TrimSpace(*publicIP),
		Domain:         strings.ToLower(strings.TrimSpace(*domain)),
		Provider:       strings.TrimSpace(*provider),
		Location:       strings.TrimSpace(*location),
		QuotaGiB:       *quotaGiB,
		ResetDay:       *resetDay,
		ReverseProxy:   strings.ToLower(strings.TrimSpace(*reverseProxy)),
		DashboardImage: strings.TrimSpace(*dashboardImage),
		Peers:          peerSpec,
		Modules:        declaredModules,
	}
	if err := node.ApplyDefaults(nodeName, cfg.BaseDomain); err != nil {
		return err
	}
	if err := node.Validate(nodeName); err != nil {
		return err
	}

	secPath, _, minted, err := config.MintNodeSecrets(paths.ConfigDir, nodeName, false)
	if err != nil {
		return err
	}
	cfg.Nodes[nodeName] = node
	if err := cfg.Save(paths.ConfigFile); err != nil {
		return err
	}

	if *asJSON {
		return a.writeJSON(map[string]any{
			"node":           nodeName,
			"config":         node,
			"secrets_file":   secPath,
			"secrets_minted": minted,
		})
	}
	state := "reused existing"
	if minted {
		state = "minted 0600"
	}
	fmt.Fprintf(a.Stdout, "Added node %q (type=%s)\n", nodeName, node.Type)
	fmt.Fprintf(a.Stdout, "  domain:  %s\n", node.Domain)
	fmt.Fprintf(a.Stdout, "  host:    %s@%s:%d\n", node.SSHUser, node.Host, node.SSHPort)
	if node.PublicIP != "" {
		fmt.Fprintf(a.Stdout, "  ip:      %s\n", node.PublicIP)
	}
	fmt.Fprintf(a.Stdout, "  proxy:   %s\n", node.ReverseProxy)
	fmt.Fprintf(a.Stdout, "  secrets: %s (%s)\n", secPath, state)
	return nil
}

func (a *App) cmdNodeList(globalCfg string, args []string) error {
	fs := flag.NewFlagSet("node list", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	cfgFlag := fs.String("config", globalCfg, "config path override")
	asJSON := fs.Bool("json", false, "output JSON")
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "Usage: wander node list [--json]\n")
		fs.PrintDefaults()
	}
	if err := parseFlagsFlexible(fs, args); err != nil {
		return err
	}

	paths, err := config.ResolvePaths(*cfgFlag)
	if err != nil {
		return err
	}
	cfg, err := config.Load(paths.ConfigFile)
	if err != nil {
		return err
	}

	type nodeSummary struct {
		Name          string   `json:"name"`
		Type          string   `json:"type"`
		Host          string   `json:"host"`
		PublicIP      string   `json:"public_ip,omitempty"`
		Domain        string   `json:"domain"`
		Provider      string   `json:"provider,omitempty"`
		Location      string   `json:"location,omitempty"`
		QuotaGiB      float64  `json:"quota_gib"`
		ResetDay      int      `json:"reset_day"`
		ReverseProxy  string   `json:"reverse_proxy"`
		Peers         []string `json:"peers"`
		SecretsExists bool     `json:"secrets_exists"`
	}

	names := cfg.SortedNodeNames()
	rows := make([]nodeSummary, 0, len(names))
	for _, name := range names {
		n := cfg.Nodes[name]
		peers, _ := cfg.ResolvePeers(name)
		_, statErr := os.Stat(config.NodeSecretsPath(paths.ConfigDir, name))
		rows = append(rows, nodeSummary{
			Name:          name,
			Type:          n.Type,
			Host:          n.Host,
			PublicIP:      n.PublicIP,
			Domain:        n.Domain,
			Provider:      n.Provider,
			Location:      n.Location,
			QuotaGiB:      n.QuotaGiB,
			ResetDay:      n.ResetDay,
			ReverseProxy:  n.ReverseProxy,
			Peers:         peers,
			SecretsExists: statErr == nil,
		})
	}

	if *asJSON {
		return a.writeJSON(rows)
	}
	if len(rows) == 0 {
		fmt.Fprintln(a.Stdout, "No nodes configured. Add one with `wander node add --name <id> --type vps --host <host>`.")
		return nil
	}
	tw := newTableWriter(a.Stdout)
	fmt.Fprintln(tw, "NAME\tTYPE\tDOMAIN\tPUBLIC IP\tPROXY\tQUOTA\tRESET\tSECRETS")
	for _, r := range rows {
		secStatus := "missing"
		if r.SecretsExists {
			secStatus = "ok (0600)"
		}
		quotaStr := fmt.Sprintf("%g GiB", r.QuotaGiB)
		if r.QuotaGiB == 0 {
			quotaStr = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\tday %d\t%s\n",
			r.Name, r.Type, r.Domain, dashIfEmpty(r.PublicIP), r.ReverseProxy, quotaStr, r.ResetDay, secStatus)
	}
	return tw.Flush()
}

func (a *App) cmdNodeRm(globalCfg string, args []string) error {
	fs := flag.NewFlagSet("node rm", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	cfgFlag := fs.String("config", globalCfg, "config path override")
	keepSecrets := fs.Bool("keep-secrets", false, "keep secrets/<node>.basic.json on disk")
	asJSON := fs.Bool("json", false, "output JSON")
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "Usage: wander node rm <name> [--keep-secrets] [--json]\n")
		fs.PrintDefaults()
	}
	if err := parseFlagsFlexible(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: wander node rm <name>")
	}
	name := strings.ToLower(strings.TrimSpace(fs.Arg(0)))

	paths, err := config.ResolvePaths(*cfgFlag)
	if err != nil {
		return err
	}
	cfg, err := config.Load(paths.ConfigFile)
	if err != nil {
		return err
	}
	if _, ok := cfg.Nodes[name]; !ok {
		return fmt.Errorf("node %q not found in %s", name, paths.ConfigFile)
	}
	delete(cfg.Nodes, name)
	if err := cfg.Save(paths.ConfigFile); err != nil {
		return err
	}
	secretsRemoved := false
	if !*keepSecrets {
		if err := config.RemoveNodeSecrets(paths.ConfigDir, name); err != nil {
			return err
		}
		secretsRemoved = true
	}

	if *asJSON {
		return a.writeJSON(map[string]any{
			"removed":         name,
			"secrets_removed": secretsRemoved,
		})
	}
	fmt.Fprintf(a.Stdout, "Removed node %q (secrets removed: %v)\n", name, secretsRemoved)
	return nil
}

// --- dns ---

func (a *App) cmdDNS(ctx context.Context, globalCfg string, args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintf(a.Stderr, `Usage: wander dns <subcommand> [flags]

Subcommands:
  sync   Idempotently sync Cloudflare A/AAAA records (proxied=false) for VPS nodes
`)
		if len(args) == 0 {
			return &exitCodeError{code: 2}
		}
		return nil
	}
	if args[0] != "sync" {
		return fmt.Errorf("unknown dns subcommand %q (expected sync)", args[0])
	}
	return a.cmdDNSSync(ctx, globalCfg, args[1:])
}

func (a *App) syncCloudflare(ctx context.Context, paths config.Paths, cfg *config.Config, nodeNames []string, dryRun bool) ([]cloudflare.SyncResult, error) {
	if strings.ToLower(cfg.DNS.Provider) != config.DefaultDNSProvider {
		return nil, fmt.Errorf("unsupported dns provider %q (supported: %q)", cfg.DNS.Provider, config.DefaultDNSProvider)
	}
	token, err := config.LoadCloudflareToken(paths.ConfigDir, cfg.DNS)
	if err != nil {
		return nil, err
	}
	specs := make([]cloudflare.SyncSpec, 0, len(nodeNames))
	for _, name := range nodeNames {
		node := cfg.Nodes[name]
		if strings.TrimSpace(node.PublicIP) == "" {
			return nil, fmt.Errorf("node %q has no public_ip configured for DNS sync", name)
		}
		specs = append(specs, cloudflare.SyncSpec{
			Node:   name,
			Domain: node.Domain,
			IP:     node.PublicIP,
		})
	}
	client := cloudflare.NewClient(token)
	if a.CloudflareBase != "" {
		client.BaseURL = a.CloudflareBase
	}
	if a.HTTPClient != nil {
		client.HTTPClient = a.HTTPClient
	}
	return client.SyncRecords(ctx, cfg.DNS.ZoneID, specs, dryRun)
}

func (a *App) cmdDNSSync(ctx context.Context, globalCfg string, args []string) error {
	fs := flag.NewFlagSet("dns sync", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	cfgFlag := fs.String("config", globalCfg, "config path override")
	dryRun := fs.Bool("dry-run", false, "preview DNS changes without mutating Cloudflare")
	asJSON := fs.Bool("json", false, "output JSON")
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "Usage: wander dns sync [--dry-run] [--json]\n")
		fs.PrintDefaults()
	}
	if err := parseFlagsFlexible(fs, args); err != nil {
		return err
	}

	paths, err := config.ResolvePaths(*cfgFlag)
	if err != nil {
		return err
	}
	cfg, err := config.Load(paths.ConfigFile)
	if err != nil {
		return err
	}
	names := cfg.VPSNodeNames()
	if len(names) == 0 {
		return errors.New("no vps nodes configured")
	}
	results, err := a.syncCloudflare(ctx, paths, cfg, names, *dryRun)
	if err != nil {
		return err
	}
	if *asJSON {
		return a.writeJSON(results)
	}
	tw := newTableWriter(a.Stdout)
	fmt.Fprintln(tw, "NODE\tTYPE\tDOMAIN\tIP\tPROXIED\tACTION")
	for _, r := range results {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%v\t%s\n",
			r.Node, r.RecordType, r.Domain, r.IP, r.Proxied, r.Action)
	}
	return tw.Flush()
}

// --- vps ---

func (a *App) cmdVPS(ctx context.Context, globalCfg string, args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintf(a.Stderr, `Usage: wander vps <subcommand> [flags]

Subcommands:
  render <node|all> [--modules base,ingress,proxy,security,monitor] --out <dir>
                                     Render independent module bundles
  up <node|all> [--modules ...] [--dry-run] [--foreground] [--skip-dns] [--confirm-fw]
                                     Deploy independent modules via detached systemd-run
  drift <node|all> [--modules ...] [--json]
                                     Read-only SSH drift audit for selected modules
  verify <node|all> [--modules ...] [--scheme https|http] [--skip-dns] [--json]
                                     Verify selected modules (host modules and/or monitor HTTP/DNS)
  tls renew <node|all> [--force] [--json]
                                     Renew managed TLS certs in-place and reload HAProxy via USR2
  mon render <node|all> --out <dir>  Shortcut: render standalone monitor bundle (v0.1.0 compatible)
  mon up <node|all>                  Shortcut: deploy standalone monitor bundle (v0.1.0 compatible)
  creds <node>                       Read bootstrapped initial admin password over SSH
`)
		if len(args) == 0 {
			return &exitCodeError{code: 2}
		}
		return nil
	}
	switch args[0] {
	case "render":
		return a.cmdVPSRender(globalCfg, args[1:])
	case "up":
		return a.cmdVPSUp(ctx, globalCfg, args[1:])
	case "drift":
		return a.cmdVPSDrift(ctx, globalCfg, args[1:])
	case "tls":
		return a.cmdVPSTLS(ctx, globalCfg, args[1:])
	case "mon":
		return a.cmdVPSMon(ctx, globalCfg, args[1:])
	case "verify":
		return a.cmdVPSVerify(ctx, globalCfg, args[1:])
	case "creds":
		return a.cmdVPSCreds(ctx, globalCfg, args[1:])
	default:
		return fmt.Errorf("unknown vps subcommand %q (expected render, up, drift, verify, tls, mon, or creds)", args[0])
	}
}

func (a *App) cmdVPSTLS(ctx context.Context, globalCfg string, args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintf(a.Stderr, `Usage: wander vps tls <subcommand> [flags]

Subcommands:
  renew <node|all> [--force] [--json]   Run remote ingress TLS renewal (in-place .pem + HAProxy USR2 reload)
`)
		if len(args) == 0 {
			return &exitCodeError{code: 2}
		}
		return nil
	}
	if args[0] != "renew" {
		return fmt.Errorf("unknown vps tls subcommand %q (expected renew)", args[0])
	}

	fs := flag.NewFlagSet("vps tls renew", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	cfgFlag := fs.String("config", globalCfg, "config path override")
	force := fs.Bool("force", false, "force renewal even if certificates are not near expiry")
	asJSON := fs.Bool("json", false, "output JSON")
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "Usage: wander vps tls renew <node|all> [--force] [--json]\n")
		fs.PrintDefaults()
	}
	if err := parseFlagsFlexible(fs, args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: wander vps tls renew <node|all> [--force] [--json]")
	}
	target := strings.ToLower(strings.TrimSpace(fs.Arg(0)))

	paths, err := config.ResolvePaths(*cfgFlag)
	if err != nil {
		return err
	}
	cfg, err := config.Load(paths.ConfigFile)
	if err != nil {
		return err
	}
	nodes, err := cfg.ResolveVPSNodes(target)
	if err != nil {
		return err
	}

	results := make([]*deploy.TLSRenewResult, 0, len(nodes))
	for _, name := range nodes {
		node := cfg.Nodes[name]
		if !module.Contains(node.Modules, module.Ingress) && node.Ingress == nil {
			if target == "all" {
				continue
			}
			return fmt.Errorf("node %q does not have the ingress module enabled", name)
		}
		res, err := deploy.RenewTLS(ctx, a.SSHRunner, node, name, *force)
		if err != nil {
			return err
		}
		results = append(results, res)
	}
	if len(results) == 0 {
		return errors.New("no nodes with ingress module enabled")
	}

	if *asJSON {
		return a.writeJSON(results)
	}
	for _, r := range results {
		fmt.Fprintf(a.Stdout, "TLS renew %s (%s) mode=%s reloaded=[%s]\n", r.Node, r.Host, r.TLSMode, strings.Join(r.Reloaded, ","))
		for dom, st := range r.Certs {
			fmt.Fprintf(a.Stdout, "  - %-32s %s\n", dom, st)
		}
	}
	return nil
}

func resolvePortContext(node *config.NodeConfig, selected []string) []string {
	if len(node.Modules) == 0 {
		return selected
	}
	combined := append(append([]string(nil), node.Modules...), selected...)
	ordered, err := module.SortAndValidate(combined)
	if err != nil {
		return selected
	}
	return ordered
}

func (a *App) cmdVPSRender(globalCfg string, args []string) error {
	fs := flag.NewFlagSet("vps render", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	cfgFlag := fs.String("config", globalCfg, "config path override")
	modulesFlag := fs.String("modules", "", "comma-separated independent modules (e.g. base,monitor)")
	outDir := fs.String("out", "", "output directory for rendered module bundles")
	asJSON := fs.Bool("json", false, "output JSON")
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "Usage: wander vps render <node|all> [--modules base,monitor] --out <dir> [--json]\n")
		fs.PrintDefaults()
	}
	if err := parseFlagsFlexible(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 || strings.TrimSpace(*outDir) == "" {
		return errors.New("usage: wander vps render <node|all> [--modules base,monitor] --out <dir>")
	}
	target := strings.ToLower(strings.TrimSpace(fs.Arg(0)))

	paths, err := config.ResolvePaths(*cfgFlag)
	if err != nil {
		return err
	}
	cfg, err := config.Load(paths.ConfigFile)
	if err != nil {
		return err
	}
	nodes, err := cfg.ResolveVPSNodes(target)
	if err != nil {
		return err
	}

	type renderedModule struct {
		Module      string   `json:"module"`
		OutDir      string   `json:"out_dir"`
		Fingerprint string   `json:"fingerprint"`
		Files       []string `json:"files"`
	}
	type renderedNode struct {
		Node    string           `json:"node"`
		Domain  string           `json:"domain,omitempty"`
		Modules []renderedModule `json:"modules"`
	}

	outRoot, err := filepath.Abs(*outDir)
	if err != nil {
		return err
	}

	var rendered []renderedNode
	for _, name := range nodes {
		node := cfg.Nodes[name]
		selected, err := module.ResolveSelection(node.Modules, *modulesFlag, []string{module.Monitor})
		if err != nil {
			return fmt.Errorf("node %q: %w", name, err)
		}
		portCtx := resolvePortContext(node, selected)
		bundles, err := render.RenderModules(cfg, paths.ConfigDir, name, selected, portCtx)
		if err != nil {
			return err
		}
		nodeRoot := outRoot
		if target == "all" {
			nodeRoot = filepath.Join(outRoot, name)
		}
		rn := renderedNode{
			Node:   name,
			Domain: node.Domain,
		}
		for _, mb := range bundles {
			dest := filepath.Join(nodeRoot, mb.Module)
			written, err := render.WriteModuleBundle(mb, dest)
			if err != nil {
				return err
			}
			rn.Modules = append(rn.Modules, renderedModule{
				Module:      mb.Module,
				OutDir:      dest,
				Fingerprint: mb.Fingerprint,
				Files:       written,
			})
		}
		rendered = append(rendered, rn)
	}

	if *asJSON {
		return a.writeJSON(rendered)
	}
	for _, item := range rendered {
		fmt.Fprintf(a.Stdout, "Rendered %s:\n", item.Node)
		for _, m := range item.Modules {
			fmt.Fprintf(a.Stdout, "  [%s] %s (fingerprint %s)\n", m.Module, m.OutDir, m.Fingerprint[:12])
			for _, f := range m.Files {
				fmt.Fprintf(a.Stdout, "    - %s\n", filepath.Base(f))
			}
		}
	}
	return nil
}

func (a *App) cmdVPSUp(ctx context.Context, globalCfg string, args []string) error {
	fs := flag.NewFlagSet("vps up", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	cfgFlag := fs.String("config", globalCfg, "config path override")
	modulesFlag := fs.String("modules", "", "comma-separated independent modules (e.g. base,monitor)")
	dryRun := fs.Bool("dry-run", false, "preview DNS + modular SSH deploy actions without applying")
	foreground := fs.Bool("foreground", false, "run remote apply directly in SSH session instead of detached systemd-run")
	skipDNS := fs.Bool("skip-dns", false, "skip Cloudflare DNS sync before deploy")
	confirmFW := fs.Bool("confirm-fw", false, "confirm firewall rules, cancel watchdog timer, and persist wander-fw.service")
	asJSON := fs.Bool("json", false, "output JSON")
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "Usage: wander vps up <node|all> [--modules base,monitor] [--dry-run] [--foreground] [--skip-dns] [--confirm-fw] [--json]\n")
		fs.PrintDefaults()
	}
	if err := parseFlagsFlexible(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: wander vps up <node|all> [--modules base,monitor] [--dry-run] [--foreground] [--skip-dns] [--confirm-fw]")
	}
	target := strings.ToLower(strings.TrimSpace(fs.Arg(0)))

	paths, err := config.ResolvePaths(*cfgFlag)
	if err != nil {
		return err
	}
	cfg, err := config.Load(paths.ConfigFile)
	if err != nil {
		return err
	}
	nodes, err := cfg.ResolveVPSNodes(target)
	if err != nil {
		return err
	}

	// Resolve per-node module selections up front (fail fast before touching DNS or SSH).
	nodeSelections := make(map[string][]string, len(nodes))
	var dnsNodes []string
	for _, name := range nodes {
		selected, err := module.ResolveSelection(cfg.Nodes[name].Modules, *modulesFlag, []string{module.Monitor})
		if err != nil {
			return fmt.Errorf("node %q: %w", name, err)
		}
		nodeSelections[name] = selected
		if module.Contains(selected, module.Monitor) {
			dnsNodes = append(dnsNodes, name)
		}
	}

	var dnsResults []cloudflare.SyncResult
	if !*skipDNS && len(dnsNodes) > 0 && strings.EqualFold(cfg.DNS.Provider, config.DefaultDNSProvider) && strings.TrimSpace(cfg.DNS.ZoneID) != "" {
		dnsResults, err = a.syncCloudflare(ctx, paths, cfg, dnsNodes, *dryRun)
		if err != nil {
			return fmt.Errorf("dns sync failed (pass --skip-dns to bypass): %w", err)
		}
	}

	deployResults := make([]*deploy.ModuleUpResult, 0, len(nodes))
	for _, name := range nodes {
		node := cfg.Nodes[name]
		selected := nodeSelections[name]
		portCtx := resolvePortContext(node, selected)
		bundles, err := render.RenderModules(cfg, paths.ConfigDir, name, selected, portCtx)
		if err != nil {
			return err
		}
		res, err := deploy.UpModules(ctx, a.SSHRunner, node, bundles, deploy.ModuleUpOptions{
			DryRun:     *dryRun,
			Foreground: *foreground,
			ConfirmFW:  *confirmFW,
		})
		if err != nil {
			return err
		}
		deployResults = append(deployResults, res)
	}

	if *asJSON {
		return a.writeJSON(map[string]any{
			"dry_run": *dryRun,
			"dns":     dnsResults,
			"nodes":   deployResults,
		})
	}

	if len(dnsResults) > 0 {
		fmt.Fprintln(a.Stdout, "DNS sync:")
		for _, r := range dnsResults {
			fmt.Fprintf(a.Stdout, "  %s: %s %s -> %s (%s)\n", r.Node, r.RecordType, r.Domain, r.IP, r.Action)
		}
	}
	for _, res := range deployResults {
		mode := "Deployed"
		if res.DryRun {
			mode = "[dry-run] Would deploy"
		}
		execKind := "systemd-run (system.slice)"
		if !res.Detached {
			execKind = "foreground"
		}
		fmt.Fprintf(a.Stdout, "%s %s (%s) modules=[%s] mode=%s\n", mode, res.Node, res.Host, strings.Join(res.Modules, ","), execKind)
		fmt.Fprintf(a.Stdout, "  run_id:   %s (unit: %s)\n", res.RunID, res.Unit)
		fmt.Fprintf(a.Stdout, "  log:      %s\n", res.RemoteLogPath)
		if res.FirewallStatus != "" {
			fmt.Fprintf(a.Stdout, "  firewall: %s\n", res.FirewallStatus)
			if res.FirewallStatus == "pending_confirm" {
				fmt.Fprintf(a.Stdout, "  next:     verify SSH access, then run `wander vps up %s --modules base --confirm-fw` before watchdog rollback\n", res.Node)
			}
		}
		if res.InitialCredsPath != "" && !res.DryRun {
			fmt.Fprintf(a.Stdout, "  creds:    wander vps creds %s\n", res.Node)
		}
	}
	return nil
}

func (a *App) cmdVPSDrift(ctx context.Context, globalCfg string, args []string) error {
	fs := flag.NewFlagSet("vps drift", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	cfgFlag := fs.String("config", globalCfg, "config path override")
	modulesFlag := fs.String("modules", "", "comma-separated independent modules to audit (e.g. base,monitor)")
	asJSON := fs.Bool("json", false, "output JSON")
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "Usage: wander vps drift <node|all> [--modules base,monitor] [--json]\n")
		fs.PrintDefaults()
	}
	if err := parseFlagsFlexible(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: wander vps drift <node|all> [--modules base,monitor] [--json]")
	}
	target := strings.ToLower(strings.TrimSpace(fs.Arg(0)))

	paths, err := config.ResolvePaths(*cfgFlag)
	if err != nil {
		return err
	}
	cfg, err := config.Load(paths.ConfigFile)
	if err != nil {
		return err
	}
	nodes, err := cfg.ResolveVPSNodes(target)
	if err != nil {
		return err
	}

	reports := make([]*deploy.NodeDriftReport, 0, len(nodes))
	anyDrifted := false
	for _, name := range nodes {
		node := cfg.Nodes[name]
		selected, err := module.ResolveSelection(node.Modules, *modulesFlag, []string{module.Monitor})
		if err != nil {
			return fmt.Errorf("node %q: %w", name, err)
		}
		portCtx := resolvePortContext(node, selected)
		bundles, err := render.RenderModules(cfg, paths.ConfigDir, name, selected, portCtx)
		if err != nil {
			return err
		}
		rep, err := deploy.DriftAudit(ctx, a.SSHRunner, node, bundles, portCtx)
		if err != nil {
			return err
		}
		if rep.Drifted {
			anyDrifted = true
		}
		reports = append(reports, rep)
	}

	if *asJSON {
		if err := a.writeJSON(reports); err != nil {
			return err
		}
		if anyDrifted {
			return &exitCodeError{code: 1}
		}
		return nil
	}

	for _, rep := range reports {
		status := "IN_SYNC"
		if rep.Drifted {
			status = "DRIFTED"
		}
		fmt.Fprintf(a.Stdout, "[%s] %s (%s) modules=[%s]\n", status, rep.Node, rep.Host, strings.Join(rep.Modules, ","))
		if len(rep.Items) == 0 {
			fmt.Fprintln(a.Stdout, "  zero drift")
			continue
		}
		for _, item := range rep.Items {
			fmt.Fprintf(a.Stdout, "  - [%s] %s: expected=%s actual=%s\n", item.Module, item.Resource, item.Expected, item.Actual)
		}
	}
	if anyDrifted {
		return &exitCodeError{code: 1}
	}
	return nil
}

func (a *App) cmdVPSMon(ctx context.Context, globalCfg string, args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintf(a.Stderr, `Usage: wander vps mon <render|up> <node|all> [flags]

Subcommands:
  render <node|all> --out <dir>              Render compose.yaml, gate.py, traffic-exporter.py, envs, Caddyfile
  up <node|all> [--dry-run] [--skip-dns]     Sync DNS, stream bundle over SSH to /opt/wander/mon/, docker compose up -d
`)
		if len(args) == 0 {
			return &exitCodeError{code: 2}
		}
		return nil
	}
	switch args[0] {
	case "render":
		return a.cmdVPSMonRender(globalCfg, args[1:])
	case "up":
		return a.cmdVPSMonUp(ctx, globalCfg, args[1:])
	default:
		return fmt.Errorf("unknown vps mon subcommand %q (expected render or up)", args[0])
	}
}

func (a *App) cmdVPSMonRender(globalCfg string, args []string) error {
	fs := flag.NewFlagSet("vps mon render", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	cfgFlag := fs.String("config", globalCfg, "config path override")
	outDir := fs.String("out", "", "output directory for rendered bundle(s)")
	asJSON := fs.Bool("json", false, "output JSON")
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "Usage: wander vps mon render <node|all> --out <dir> [--json]\n")
		fs.PrintDefaults()
	}
	if err := parseFlagsFlexible(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 || strings.TrimSpace(*outDir) == "" {
		return errors.New("usage: wander vps mon render <node|all> --out <dir>")
	}
	target := strings.ToLower(strings.TrimSpace(fs.Arg(0)))

	paths, err := config.ResolvePaths(*cfgFlag)
	if err != nil {
		return err
	}
	cfg, err := config.Load(paths.ConfigFile)
	if err != nil {
		return err
	}
	nodes, err := cfg.ResolveVPSNodes(target)
	if err != nil {
		return err
	}

	type renderedNode struct {
		Node   string   `json:"node"`
		Domain string   `json:"domain"`
		OutDir string   `json:"out_dir"`
		Files  []string `json:"files"`
	}
	outRoot, err := filepath.Abs(*outDir)
	if err != nil {
		return err
	}

	var rendered []renderedNode
	for _, name := range nodes {
		bundle, err := render.RenderNode(cfg, paths.ConfigDir, name)
		if err != nil {
			return err
		}
		dest := outRoot
		if target == "all" {
			dest = filepath.Join(outRoot, name)
		}
		written, err := render.WriteBundle(bundle, dest)
		if err != nil {
			return err
		}
		rendered = append(rendered, renderedNode{
			Node:   name,
			Domain: bundle.Domain,
			OutDir: dest,
			Files:  written,
		})
	}

	if *asJSON {
		return a.writeJSON(rendered)
	}
	for _, item := range rendered {
		fmt.Fprintf(a.Stdout, "Rendered %s (%s) -> %s\n", item.Node, item.Domain, item.OutDir)
		for _, f := range item.Files {
			fmt.Fprintf(a.Stdout, "  - %s\n", filepath.Base(f))
		}
	}
	return nil
}

func (a *App) cmdVPSMonUp(ctx context.Context, globalCfg string, args []string) error {
	fs := flag.NewFlagSet("vps mon up", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	cfgFlag := fs.String("config", globalCfg, "config path override")
	dryRun := fs.Bool("dry-run", false, "preview DNS + SSH deploy actions without applying")
	skipDNS := fs.Bool("skip-dns", false, "skip Cloudflare DNS sync before deploy")
	asJSON := fs.Bool("json", false, "output JSON")
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "Usage: wander vps mon up <node|all> [--dry-run] [--skip-dns] [--json]\n")
		fs.PrintDefaults()
	}
	if err := parseFlagsFlexible(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: wander vps mon up <node|all> [--dry-run] [--skip-dns]")
	}
	target := strings.ToLower(strings.TrimSpace(fs.Arg(0)))

	paths, err := config.ResolvePaths(*cfgFlag)
	if err != nil {
		return err
	}
	cfg, err := config.Load(paths.ConfigFile)
	if err != nil {
		return err
	}
	nodes, err := cfg.ResolveVPSNodes(target)
	if err != nil {
		return err
	}

	var dnsResults []cloudflare.SyncResult
	if !*skipDNS && strings.EqualFold(cfg.DNS.Provider, config.DefaultDNSProvider) && strings.TrimSpace(cfg.DNS.ZoneID) != "" {
		dnsResults, err = a.syncCloudflare(ctx, paths, cfg, nodes, *dryRun)
		if err != nil {
			return fmt.Errorf("dns sync failed (pass --skip-dns to bypass): %w", err)
		}
	}

	deployResults := make([]*deploy.UpResult, 0, len(nodes))
	for _, name := range nodes {
		bundle, err := render.RenderNode(cfg, paths.ConfigDir, name)
		if err != nil {
			return err
		}
		res, err := deploy.Up(ctx, a.SSHRunner, cfg.Nodes[name], bundle, *dryRun)
		if err != nil {
			return err
		}
		deployResults = append(deployResults, res)
	}

	if *asJSON {
		return a.writeJSON(map[string]any{
			"dry_run": *dryRun,
			"dns":     dnsResults,
			"nodes":   deployResults,
		})
	}

	if len(dnsResults) > 0 {
		fmt.Fprintln(a.Stdout, "DNS sync:")
		for _, r := range dnsResults {
			fmt.Fprintf(a.Stdout, "  %s: %s %s -> %s (%s)\n", r.Node, r.RecordType, r.Domain, r.IP, r.Action)
		}
	}
	for _, res := range deployResults {
		mode := "Deployed"
		if res.DryRun {
			mode = "[dry-run] Would deploy"
		}
		fmt.Fprintf(a.Stdout, "%s %s (%s) -> %s:%s\n", mode, res.Node, res.Domain, res.Host, res.RemoteDir)
		fmt.Fprintf(a.Stdout, "  files:         %s\n", strings.Join(res.Files, ", "))
		fmt.Fprintf(a.Stdout, "  initial creds: %s (container %s)\n", res.InitialCredsPath, res.ContainerCredsPath)
		if !res.DryRun {
			fmt.Fprintf(a.Stdout, "  read creds:    wander vps creds %s\n", res.Node)
		}
	}
	return nil
}

func (a *App) cmdVPSVerify(ctx context.Context, globalCfg string, args []string) error {
	fs := flag.NewFlagSet("vps verify", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	cfgFlag := fs.String("config", globalCfg, "config path override")
	modulesFlag := fs.String("modules", "", "comma-separated independent modules to verify (e.g. base,monitor)")
	scheme := fs.String("scheme", "https", "URL scheme when endpoint_url is unset (https or http)")
	skipDNS := fs.Bool("skip-dns", false, "skip public DNS resolution check for monitor verification")
	asJSON := fs.Bool("json", false, "output JSON")
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "Usage: wander vps verify <node|all> [--modules base,monitor] [--scheme https|http] [--skip-dns] [--json]\n")
		fs.PrintDefaults()
	}
	if err := parseFlagsFlexible(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: wander vps verify <node|all> [--modules base,monitor] [--json]")
	}
	target := strings.ToLower(strings.TrimSpace(fs.Arg(0)))

	paths, err := config.ResolvePaths(*cfgFlag)
	if err != nil {
		return err
	}
	cfg, err := config.Load(paths.ConfigFile)
	if err != nil {
		return err
	}
	nodes, err := cfg.ResolveVPSNodes(target)
	if err != nil {
		return err
	}

	opts := probe.VerifyOptions{
		Scheme:     *scheme,
		SkipDNS:    *skipDNS,
		HTTPClient: a.HTTPClient,
		LookupHost: a.LookupHost,
	}
	reports := make([]*probe.NodeVerifyReport, 0, len(nodes))
	allOK := true
	for _, name := range nodes {
		node := cfg.Nodes[name]
		selected, err := module.ResolveSelection(node.Modules, *modulesFlag, []string{module.Monitor})
		if err != nil {
			return fmt.Errorf("node %q: %w", name, err)
		}
		portCtx := resolvePortContext(node, selected)

		rep := &probe.NodeVerifyReport{
			Node:   name,
			Domain: node.Domain,
			OK:     true,
		}
		var hostMods []string
		for _, m := range selected {
			if m != module.Monitor {
				hostMods = append(hostMods, m)
			}
		}
		if len(hostMods) > 0 {
			hostBundles, err := render.RenderModules(cfg, paths.ConfigDir, name, hostMods, portCtx)
			if err != nil {
				return err
			}
			hostChecks, err := deploy.VerifyHostModules(ctx, a.SSHRunner, node, hostBundles, portCtx)
			if err != nil {
				return err
			}
			for _, c := range hostChecks {
				rep.Checks = append(rep.Checks, c)
				if !c.OK {
					rep.OK = false
				}
			}
		}
		if module.Contains(selected, module.Monitor) {
			monRep, err := probe.VerifyNode(ctx, cfg, paths.ConfigDir, name, opts)
			if err != nil {
				return err
			}
			rep.BaseURL = monRep.BaseURL
			for _, c := range monRep.Checks {
				rep.Checks = append(rep.Checks, c)
				if !c.OK {
					rep.OK = false
				}
			}
		}
		if !rep.OK {
			allOK = false
		}
		reports = append(reports, rep)
	}

	if *asJSON {
		if err := a.writeJSON(reports); err != nil {
			return err
		}
		if !allOK {
			return &exitCodeError{code: 1}
		}
		return nil
	}

	for _, rep := range reports {
		status := "PASS"
		if !rep.OK {
			status = "FAIL"
		}
		targetLabel := rep.BaseURL
		if targetLabel == "" {
			targetLabel = rep.Domain
		}
		if targetLabel == "" {
			targetLabel = "host"
		}
		fmt.Fprintf(a.Stdout, "[%s] %s (%s)\n", status, rep.Node, targetLabel)
		for _, c := range rep.Checks {
			mark := "OK"
			if !c.OK {
				mark = "FAIL"
			}
			fmt.Fprintf(a.Stdout, "  %-20s %-4s  %s\n", c.Name, mark, c.Detail)
		}
	}
	if !allOK {
		return &exitCodeError{code: 1}
	}
	return nil
}

func (a *App) cmdVPSCreds(ctx context.Context, globalCfg string, args []string) error {
	fs := flag.NewFlagSet("vps creds", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	cfgFlag := fs.String("config", globalCfg, "config path override")
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "Usage: wander vps creds <node>\n")
		fs.PrintDefaults()
	}
	if err := parseFlagsFlexible(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: wander vps creds <node>")
	}
	name := strings.ToLower(strings.TrimSpace(fs.Arg(0)))

	paths, err := config.ResolvePaths(*cfgFlag)
	if err != nil {
		return err
	}
	cfg, err := config.Load(paths.ConfigFile)
	if err != nil {
		return err
	}
	node, ok := cfg.Nodes[name]
	if !ok || node == nil {
		return fmt.Errorf("unknown node %q", name)
	}
	if node.Type != config.NodeTypeVPS {
		return fmt.Errorf("node %q has type %q, expected %q", name, node.Type, config.NodeTypeVPS)
	}
	content, err := deploy.ReadInitialCreds(ctx, a.SSHRunner, node)
	if err != nil {
		return err
	}
	fmt.Fprintln(a.Stdout, content)
	return nil
}

// --- status ---

func (a *App) cmdStatus(ctx context.Context, globalCfg string, args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	cfgFlag := fs.String("config", globalCfg, "config path override")
	scheme := fs.String("scheme", "https", "URL scheme when endpoint_url is unset (https or http)")
	asJSON := fs.Bool("json", false, "output JSON")
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "Usage: wander status [--scheme https|http] [--json]\n")
		fs.PrintDefaults()
	}
	if err := parseFlagsFlexible(fs, args); err != nil {
		return err
	}

	paths, err := config.ResolvePaths(*cfgFlag)
	if err != nil {
		return err
	}
	cfg, err := config.Load(paths.ConfigFile)
	if err != nil {
		return err
	}
	if len(cfg.VPSNodeNames()) == 0 {
		if *asJSON {
			return a.writeJSON(probe.StatusReport{Nodes: []probe.NodeStatus{}})
		}
		fmt.Fprintln(a.Stdout, "No vps nodes configured.")
		return nil
	}

	report := probe.QueryStatus(ctx, cfg, paths.ConfigDir, probe.StatusOptions{
		Scheme:     *scheme,
		HTTPClient: a.HTTPClient,
	})
	if *asJSON {
		return a.writeJSON(report)
	}

	tw := newTableWriter(a.Stdout)
	fmt.Fprintln(tw, "NODE\tSTATUS\tQUOTA\tRESET\tCPU\tRAM\tWARNINGS")
	for _, n := range report.Nodes {
		state := "offline"
		if n.Online {
			state = "online"
		}
		quotaStr := "-"
		if n.UsedBytes != nil && n.QuotaBytes != nil && n.QuotaPct != nil {
			quotaStr = fmt.Sprintf("%s / %s (%.1f%%)", formatBytes(*n.UsedBytes), formatBytes(*n.QuotaBytes), *n.QuotaPct)
		} else if n.UsedBytes != nil {
			quotaStr = formatBytes(*n.UsedBytes)
		} else if n.QuotaBytes != nil {
			quotaStr = fmt.Sprintf("- / %s", formatBytes(*n.QuotaBytes))
		}
		resetStr := "-"
		if n.ResetInSeconds != nil {
			resetStr = formatDurationCountdown(*n.ResetInSeconds)
		}
		cpuStr := "-"
		if n.CPUPercent != nil {
			cpuStr = fmt.Sprintf("%.1f%%", *n.CPUPercent)
		}
		ramStr := "-"
		if n.RAMPercent != nil {
			ramStr = fmt.Sprintf("%.1f%%", *n.RAMPercent)
		}
		warnStr := "-"
		if len(n.Warnings) > 0 {
			warnStr = strings.Join(n.Warnings, "; ")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			n.Node, state, quotaStr, resetStr, cpuStr, ramStr, warnStr)
	}
	return tw.Flush()
}
