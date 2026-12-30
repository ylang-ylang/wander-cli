package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/ylang-ylang/wander-cli/internal/config"
)

// CheckResult represents one verification check for a node.
type CheckResult struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// NodeVerifyReport summarizes all verification checks for one VPS node.
type NodeVerifyReport struct {
	Node    string        `json:"node"`
	Domain  string        `json:"domain"`
	BaseURL string        `json:"base_url"`
	OK      bool          `json:"ok"`
	Checks  []CheckResult `json:"checks"`
}

// VerifyOptions configures HTTP/DNS probing (injectable for unit tests).
type VerifyOptions struct {
	Scheme     string
	SkipDNS    bool
	Timeout    time.Duration
	HTTPClient *http.Client
	LookupHost func(ctx context.Context, host string) ([]string, error)
}

func (o VerifyOptions) client() *http.Client {
	if o.HTTPClient != nil {
		return o.HTTPClient
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (o VerifyOptions) lookup() func(context.Context, string) ([]string, error) {
	if o.LookupHost != nil {
		return o.LookupHost
	}
	return net.DefaultResolver.LookupHost
}

// VerifyNode runs end-to-end health, security, and peer federation checks against one VPS node.
func VerifyNode(ctx context.Context, cfg *config.Config, configDir, nodeName string, opts VerifyOptions) (*NodeVerifyReport, error) {
	node, ok := cfg.Nodes[nodeName]
	if !ok || node == nil {
		return nil, fmt.Errorf("unknown node %q", nodeName)
	}
	sec, err := config.LoadNodeSecrets(configDir, nodeName)
	if err != nil {
		return nil, err
	}
	peers, err := cfg.ResolvePeers(nodeName)
	if err != nil {
		return nil, err
	}
	expectedNodes := append([]string{nodeName}, peers...)

	scheme := opts.Scheme
	if scheme == "" {
		scheme = "https"
	}
	baseURL := node.BaseURL(scheme)
	client := opts.client()

	report := &NodeVerifyReport{
		Node:    nodeName,
		Domain:  node.Domain,
		BaseURL: baseURL,
		OK:      true,
	}
	addCheck := func(name string, passed bool, detail string) {
		report.Checks = append(report.Checks, CheckResult{
			Name:   name,
			OK:     passed,
			Detail: detail,
		})
		if !passed {
			report.OK = false
		}
	}

	// 1. DNS resolution (optional when --skip-dns is used for local/offline verification)
	if !opts.SkipDNS {
		ips, dnsErr := opts.lookup()(ctx, node.Domain)
		if dnsErr != nil {
			addCheck("dns", false, fmt.Sprintf("lookup %s failed: %v", node.Domain, dnsErr))
		} else if len(ips) == 0 {
			addCheck("dns", false, fmt.Sprintf("no DNS records returned for %s", node.Domain))
		} else if node.PublicIP != "" && !slices.Contains(ips, node.PublicIP) {
			addCheck("dns", false, fmt.Sprintf("%s resolved to %v, expected %s", node.Domain, ips, node.PublicIP))
		} else {
			addCheck("dns", true, fmt.Sprintf("%s -> %s", node.Domain, strings.Join(ips, ", ")))
		}
	}

	// 2. /register permanently returns 404
	status, _, err := doGet(ctx, client, baseURL+"/register", "", "")
	if err != nil {
		addCheck("register_404", false, fmt.Sprintf("GET /register failed: %v", err))
	} else if status != http.StatusNotFound {
		addCheck("register_404", false, fmt.Sprintf("GET /register returned HTTP %d, expected 404", status))
	} else {
		addCheck("register_404", true, "HTTP 404")
	}

	// 3. Unauthenticated / requires login
	status, body, err := doGet(ctx, client, baseURL+"/", "", "")
	if err != nil {
		addCheck("unauth_login", false, fmt.Sprintf("GET / failed: %v", err))
	} else {
		lower := strings.ToLower(string(body))
		isLoginForm := status == http.StatusOK && strings.Contains(lower, "<form") && strings.Contains(lower, "password")
		isAuthChallenge := status == http.StatusUnauthorized || status == http.StatusFound || status == http.StatusSeeOther
		if isLoginForm {
			addCheck("unauth_login", true, "HTTP 200 login form")
		} else if isAuthChallenge {
			addCheck("unauth_login", true, fmt.Sprintf("HTTP %d auth challenge", status))
		} else {
			addCheck("unauth_login", false, fmt.Sprintf("GET / returned HTTP %d without login gate", status))
		}
	}

	// 4. Basic Auth /api/v1/query?query=up == 200
	status, body, err = doGet(ctx, client, baseURL+"/api/v1/query?query=up", sec.Username, sec.Password)
	if err != nil {
		addCheck("vm_query", false, fmt.Sprintf("GET /api/v1/query failed: %v", err))
	} else if status != http.StatusOK {
		addCheck("vm_query", false, fmt.Sprintf("HTTP %d (expected 200)", status))
	} else {
		var payload struct {
			Status string `json:"status"`
		}
		if json.Unmarshal(body, &payload) != nil || payload.Status != "success" {
			addCheck("vm_query", false, "HTTP 200 but invalid VM JSON response")
		} else {
			addCheck("vm_query", true, "HTTP 200 status=success")
		}
	}

	// 5. Basic Auth /dashboard/api/overview == 200 + peer coverage
	status, body, err = doGet(ctx, client, baseURL+"/dashboard/api/overview", sec.Username, sec.Password)
	if err != nil {
		addCheck("dashboard_overview", false, fmt.Sprintf("GET /dashboard/api/overview failed: %v", err))
	} else if status != http.StatusOK {
		addCheck("dashboard_overview", false, fmt.Sprintf("HTTP %d (expected 200)", status))
	} else {
		var payload struct {
			Instances []struct {
				Instance    string `json:"instance"`
				Region      string `json:"region"`
				Source      string `json:"source"`
				Online      bool   `json:"online"`
				Unavailable bool   `json:"unavailable"`
			} `json:"instances"`
			Warnings []string `json:"warnings"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			addCheck("dashboard_overview", false, fmt.Sprintf("invalid JSON: %v", err))
		} else {
			covered := make(map[string]bool)
			var unavailable []string
			for _, inst := range payload.Instances {
				if inst.Source != "" {
					covered[inst.Source] = true
				}
				if inst.Region != "" {
					covered[inst.Region] = true
				}
				if inst.Instance != "" {
					covered[inst.Instance] = true
				}
				if inst.Unavailable {
					name := inst.Source
					if name == "" {
						name = inst.Instance
					}
					unavailable = append(unavailable, name)
				}
			}
			var missing []string
			for _, exp := range expectedNodes {
				if !covered[exp] {
					missing = append(missing, exp)
				}
			}
			if len(missing) > 0 {
				addCheck("dashboard_overview", false, fmt.Sprintf("HTTP 200 but missing peers: %s", strings.Join(missing, ", ")))
			} else if len(unavailable) > 0 {
				addCheck("dashboard_overview", false, fmt.Sprintf("HTTP 200 but peer(s) unavailable: %s", strings.Join(unavailable, ", ")))
			} else {
				addCheck("dashboard_overview", true, fmt.Sprintf("HTTP 200 (%d instance(s), peers covered)", len(payload.Instances)))
			}
		}
	}

	// 6. Basic Auth /dashboard/api/trend?window=24h == 200 + peer coverage
	status, body, err = doGet(ctx, client, baseURL+"/dashboard/api/trend?window=24h", sec.Username, sec.Password)
	if err != nil {
		addCheck("dashboard_trend", false, fmt.Sprintf("GET /dashboard/api/trend?window=24h failed: %v", err))
	} else if status != http.StatusOK {
		addCheck("dashboard_trend", false, fmt.Sprintf("HTTP %d (expected 200)", status))
	} else {
		var payload struct {
			Window string `json:"window"`
			Series map[string]struct {
				Unavailable bool `json:"unavailable"`
			} `json:"series"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			addCheck("dashboard_trend", false, fmt.Sprintf("invalid JSON: %v", err))
		} else {
			var missing, unavailable []string
			for _, exp := range expectedNodes {
				s, exists := payload.Series[exp]
				if !exists {
					missing = append(missing, exp)
				} else if s.Unavailable {
					unavailable = append(unavailable, exp)
				}
			}
			if len(missing) > 0 {
				addCheck("dashboard_trend", false, fmt.Sprintf("HTTP 200 but missing trend peers: %s", strings.Join(missing, ", ")))
			} else if len(unavailable) > 0 {
				addCheck("dashboard_trend", false, fmt.Sprintf("HTTP 200 but trend peer(s) unavailable: %s", strings.Join(unavailable, ", ")))
			} else {
				addCheck("dashboard_trend", true, fmt.Sprintf("HTTP 200 window=%s (%d peer series)", payload.Window, len(payload.Series)))
			}
		}
	}

	return report, nil
}

func doGet(ctx context.Context, client *http.Client, targetURL, username, password string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, nil, err
	}
	if username != "" || password != "" {
		req.SetBasicAuth(username, password)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}
