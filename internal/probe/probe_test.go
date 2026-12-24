package probe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ylang-ylang/wander-cli/internal/config"
)

func mockNodeServer(t *testing.T, user, pass, selfName, peerName string, peerUnavailable bool, brokenRegister bool) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/register":
			if brokenRegister {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("register open"))
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("not found\n"))
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><form id="login-form"><input name="username"><input type="password" name="password"></form></html>`))
		case "/api/v1/query":
			u, p, ok := r.BasicAuth()
			if !ok || u != user || p != pass {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			q := r.URL.Query().Get("query")
			var result []map[string]any
			switch {
			case q == "up":
				result = []map[string]any{{"metric": map[string]string{"job": "vmsingle"}, "value": []any{1760000000, "1"}}}
			case strings.Contains(q, "vps_traffic_cycle_used_bytes"):
				result = []map[string]any{
					{"metric": map[string]string{"__name__": "vps_traffic_cycle_used_bytes", "instance": selfName}, "value": []any{1760000000, "268435456000"}}, // 250 GiB
					{"metric": map[string]string{"__name__": "vps_plan_traffic_quota_bytes", "instance": selfName}, "value": []any{1760000000, "536870912000"}}, // 500 GiB
					{"metric": map[string]string{"__name__": "vps_traffic_cycle_period_end_seconds", "instance": selfName}, "value": []any{1760000000, "1760864000"}},
				}
			case strings.Contains(q, "node_cpu_seconds_total"):
				result = []map[string]any{{"metric": map[string]string{}, "value": []any{1760000000, "14.5"}}}
			case strings.Contains(q, "node_memory_MemTotal_bytes"):
				result = []map[string]any{
					{"metric": map[string]string{"__name__": "node_memory_MemTotal_bytes"}, "value": []any{1760000000, "1073741824"}},
					{"metric": map[string]string{"__name__": "node_memory_MemAvailable_bytes"}, "value": []any{1760000000, "536870912"}},
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "success",
				"data":   map[string]any{"resultType": "vector", "result": result},
			})
		case "/dashboard/api/overview":
			u, p, ok := r.BasicAuth()
			if !ok || u != user || p != pass {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"generated_at": 1760000000,
				"instances": []map[string]any{
					{"instance": selfName, "region": selfName, "source": selfName, "online": true, "unavailable": false},
					{"instance": peerName, "region": peerName, "source": peerName, "online": !peerUnavailable, "unavailable": peerUnavailable},
				},
			})
		case "/dashboard/api/trend":
			u, p, ok := r.BasicAuth()
			if !ok || u != user || p != pass {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"window": r.URL.Query().Get("window"),
				"series": map[string]any{
					selfName: map[string]any{"unavailable": false},
					peerName: map[string]any{"unavailable": peerUnavailable},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestVerifyAndStatusWithHealthyAndPartialPeerFailure(t *testing.T) {
	tmp := t.TempDir()
	paths, _ := config.ResolvePaths(tmp)
	cfg, err := config.Init(paths, "example.com", "", "", false)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	_, secUS, _, err := config.MintNodeSecrets(paths.ConfigDir, "us1", false)
	if err != nil {
		t.Fatalf("MintNodeSecrets us1: %v", err)
	}
	_, secEU, _, err := config.MintNodeSecrets(paths.ConfigDir, "eu1", false)
	if err != nil {
		t.Fatalf("MintNodeSecrets eu1: %v", err)
	}

	usSrv := mockNodeServer(t, secUS.Username, secUS.Password, "us1", "eu1", false, false)
	defer usSrv.Close()
	euSrv := mockNodeServer(t, secEU.Username, secEU.Password, "eu1", "us1", false, false)
	defer euSrv.Close()

	cfg.Nodes["us1"] = &config.NodeConfig{
		Type:        config.NodeTypeVPS,
		Host:        "203.0.113.10",
		PublicIP:    "203.0.113.10",
		Domain:      "mon.us1.example.com",
		QuotaGiB:    500,
		ResetDay:    27,
		Peers:       config.AutoPeers(),
		EndpointURL: usSrv.URL,
	}
	cfg.Nodes["eu1"] = &config.NodeConfig{
		Type:        config.NodeTypeVPS,
		Host:        "198.51.100.20",
		PublicIP:    "198.51.100.20",
		Domain:      "mon.eu1.example.com",
		QuotaGiB:    500,
		ResetDay:    1,
		Peers:       config.AutoPeers(),
		EndpointURL: euSrv.URL,
	}

	fakeDNS := func(_ context.Context, host string) ([]string, error) {
		switch host {
		case "mon.us1.example.com":
			return []string{"203.0.113.10"}, nil
		case "mon.eu1.example.com":
			return []string{"198.51.100.20"}, nil
		default:
			return nil, nil
		}
	}

	// 1. Healthy verify passes all 6 checks.
	rep, err := VerifyNode(context.Background(), cfg, paths.ConfigDir, "us1", VerifyOptions{
		HTTPClient: usSrv.Client(),
		LookupHost: fakeDNS,
	})
	if err != nil {
		t.Fatalf("VerifyNode us1: %v", err)
	}
	if !rep.OK {
		t.Fatalf("expected healthy verify OK, got checks: %+v", rep.Checks)
	}
	if len(rep.Checks) != 6 {
		t.Fatalf("expected 6 verify checks, got %d", len(rep.Checks))
	}

	// 2. Healthy status reports both nodes online with 50% quota, 14.5% CPU, 50% RAM.
	fixedNow := func() time.Time { return time.Unix(1760000000, 0).UTC() }
	st := QueryStatus(context.Background(), cfg, paths.ConfigDir, StatusOptions{
		HTTPClient: usSrv.Client(),
		Now:        fixedNow,
	})
	if len(st.Nodes) != 2 {
		t.Fatalf("expected 2 nodes in status, got %d", len(st.Nodes))
	}
	for _, n := range st.Nodes {
		if !n.Online {
			t.Fatalf("expected node %s online, warnings=%v", n.Node, n.Warnings)
		}
		if n.QuotaPct == nil || *n.QuotaPct != 50.0 {
			t.Fatalf("node %s quota_pct = %v, want 50.0", n.Node, n.QuotaPct)
		}
		if n.CPUPercent == nil || *n.CPUPercent != 14.5 {
			t.Fatalf("node %s cpu = %v, want 14.5", n.Node, n.CPUPercent)
		}
		if n.RAMPercent == nil || *n.RAMPercent != 50.0 {
			t.Fatalf("node %s ram = %v, want 50.0", n.Node, n.RAMPercent)
		}
		if n.ResetInSeconds == nil || *n.ResetInSeconds != 864000 {
			t.Fatalf("node %s reset_in_seconds = %v, want 864000", n.Node, n.ResetInSeconds)
		}
	}

	// 3. Partial peer failure: eu1 unreachable during status, and us1 reports degraded peer & broken /register during verify.
	euSrv.Close()
	degradedUS := mockNodeServer(t, secUS.Username, secUS.Password, "us1", "eu1", true, true)
	defer degradedUS.Close()
	cfg.Nodes["us1"].EndpointURL = degradedUS.URL

	stPartial := QueryStatus(context.Background(), cfg, paths.ConfigDir, StatusOptions{
		HTTPClient: degradedUS.Client(),
		Now:        fixedNow,
	})
	onlineCount := 0
	offlineCount := 0
	for _, n := range stPartial.Nodes {
		if n.Online {
			onlineCount++
		} else {
			offlineCount++
			if len(n.Warnings) == 0 {
				t.Fatalf("expected warning on offline node %s", n.Node)
			}
		}
	}
	if onlineCount != 1 || offlineCount != 1 {
		t.Fatalf("partial status want 1 online / 1 offline, got %d / %d", onlineCount, offlineCount)
	}

	repFail, err := VerifyNode(context.Background(), cfg, paths.ConfigDir, "us1", VerifyOptions{
		HTTPClient: degradedUS.Client(),
		LookupHost: fakeDNS,
	})
	if err != nil {
		t.Fatalf("VerifyNode degraded: %v", err)
	}
	if repFail.OK {
		t.Fatal("expected VerifyNode to fail when /register!=404 and peer is unavailable")
	}
	failed := map[string]bool{}
	for _, c := range repFail.Checks {
		if !c.OK {
			failed[c.Name] = true
		}
	}
	for _, wantFail := range []string{"register_404", "dashboard_overview", "dashboard_trend"} {
		if !failed[wantFail] {
			t.Fatalf("expected check %q to fail, checks=%+v", wantFail, repFail.Checks)
		}
	}
}
