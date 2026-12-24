package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/ylang-ylang/wander-cli/internal/config"
)

const (
	bytesPerGiB      = 1024 * 1024 * 1024
	statusPlanQuery  = `{__name__=~"vps_traffic_cycle_used_bytes|vps_plan_traffic_quota_bytes|vps_traffic_cycle_period_end_seconds|vps_plan_traffic_reset_day"}`
	statusCPUQuery   = `100 - avg(irate(node_cpu_seconds_total{mode="idle"}[5m])) * 100`
	statusMemQuery   = `{__name__=~"node_memory_MemTotal_bytes|node_memory_MemAvailable_bytes"}`
)

// NodeStatus represents one node's live telemetry summary for `wander status`.
type NodeStatus struct {
	Node           string   `json:"node"`
	Domain         string   `json:"domain"`
	Location       string   `json:"location,omitempty"`
	Online         bool     `json:"online"`
	UsedBytes      *float64 `json:"used_bytes,omitempty"`
	QuotaBytes     *float64 `json:"quota_bytes,omitempty"`
	QuotaPct       *float64 `json:"quota_pct,omitempty"`
	ResetInSeconds *int64   `json:"reset_in_seconds,omitempty"`
	CPUPercent     *float64 `json:"cpu_percent,omitempty"`
	RAMPercent     *float64 `json:"ram_percent,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
}

// StatusReport aggregates concurrent node telemetry across all configured VPS nodes.
type StatusReport struct {
	GeneratedAt int64        `json:"generated_at"`
	Nodes       []NodeStatus `json:"nodes"`
}

// StatusOptions configures concurrent status probing.
type StatusOptions struct {
	Scheme     string
	Timeout    time.Duration
	HTTPClient *http.Client
	Now        func() time.Time
}

func (o StatusOptions) client() *http.Client {
	if o.HTTPClient != nil {
		return o.HTTPClient
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	return &http.Client{Timeout: timeout}
}

func (o StatusOptions) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now().UTC()
}

type vmSample struct {
	Metric map[string]string
	Value  float64
}

func queryVM(ctx context.Context, client *http.Client, baseURL, user, pass, expr string) ([]vmSample, error) {
	endpoint := baseURL + "/api/v1/query?" + url.Values{"query": {expr}}.Encode()
	status, body, err := doGet(ctx, client, endpoint, user, pass)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", status)
	}
	var payload struct {
		Status string `json:"status"`
		Data   struct {
			Result []struct {
				Metric map[string]string `json:"metric"`
				Value  []json.RawMessage `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("decode VM response: %w", err)
	}
	if payload.Status != "success" {
		return nil, fmt.Errorf("VM query status %q", payload.Status)
	}
	out := make([]vmSample, 0, len(payload.Data.Result))
	for _, row := range payload.Data.Result {
		if len(row.Value) != 2 {
			continue
		}
		var rawVal string
		if err := json.Unmarshal(row.Value[1], &rawVal); err != nil {
			continue
		}
		val, err := strconv.ParseFloat(rawVal, 64)
		if err != nil || math.IsNaN(val) || math.IsInf(val, 0) {
			continue
		}
		out = append(out, vmSample{Metric: row.Metric, Value: val})
	}
	return out, nil
}

// NextResetUTC returns the next UTC reset boundary after now for resetDay (1..28).
func NextResetUTC(now time.Time, resetDay int) time.Time {
	u := now.UTC()
	day := resetDay
	if day < 1 {
		day = 1
	}
	if day > 28 {
		day = 28
	}
	cur := time.Date(u.Year(), u.Month(), day, 0, 0, 0, 0, time.UTC)
	if u.Before(cur) {
		return cur
	}
	return time.Date(u.Year(), u.Month()+1, day, 0, 0, 0, 0, time.UTC)
}

// QueryStatus concurrently fetches status for all configured VPS nodes.
func QueryStatus(ctx context.Context, cfg *config.Config, configDir string, opts StatusOptions) *StatusReport {
	names := cfg.VPSNodeNames()
	now := opts.now()
	scheme := opts.Scheme
	if scheme == "" {
		scheme = "https"
	}
	client := opts.client()

	results := make([]NodeStatus, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Add(1)
		go func(idx int, nodeName string) {
			defer wg.Done()
			results[idx] = queryOneNode(ctx, client, cfg.Nodes[nodeName], configDir, nodeName, scheme, now)
		}(i, name)
	}
	wg.Wait()

	return &StatusReport{
		GeneratedAt: now.Unix(),
		Nodes:       results,
	}
}

func queryOneNode(ctx context.Context, client *http.Client, node *config.NodeConfig, configDir, nodeName, scheme string, now time.Time) NodeStatus {
	st := NodeStatus{
		Node:     nodeName,
		Domain:   node.Domain,
		Location: node.Location,
	}
	if node.QuotaGiB > 0 {
		q := node.QuotaGiB * bytesPerGiB
		st.QuotaBytes = &q
	}

	sec, err := config.LoadNodeSecrets(configDir, nodeName)
	if err != nil {
		st.Warnings = append(st.Warnings, fmt.Sprintf("missing secrets: %v", err))
		return st
	}
	baseURL := node.BaseURL(scheme)

	// 1. Check basic connectivity via up
	if _, err := queryVM(ctx, client, baseURL, sec.Username, sec.Password, "up"); err != nil {
		st.Warnings = append(st.Warnings, fmt.Sprintf("unreachable: %v", err))
		return st
	}
	st.Online = true

	// 2. Concurrently fetch traffic/quota, CPU, and memory
	var planRows, cpuRows, memRows []vmSample
	var planErr, cpuErr, memErr error
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		planRows, planErr = queryVM(ctx, client, baseURL, sec.Username, sec.Password, statusPlanQuery)
	}()
	go func() {
		defer wg.Done()
		cpuRows, cpuErr = queryVM(ctx, client, baseURL, sec.Username, sec.Password, statusCPUQuery)
	}()
	go func() {
		defer wg.Done()
		memRows, memErr = queryVM(ctx, client, baseURL, sec.Username, sec.Password, statusMemQuery)
	}()
	wg.Wait()

	var periodEnd *float64
	if planErr == nil {
		for _, s := range planRows {
			val := s.Value
			switch s.Metric["__name__"] {
			case "vps_traffic_cycle_used_bytes":
				if val >= 0 && (st.UsedBytes == nil || val > *st.UsedBytes) {
					v := val
					st.UsedBytes = &v
				}
			case "vps_plan_traffic_quota_bytes":
				if val > 0 {
					v := val
					st.QuotaBytes = &v
				}
			case "vps_traffic_cycle_period_end_seconds":
				if val > 0 && (periodEnd == nil || val > *periodEnd) {
					v := val
					periodEnd = &v
				}
			}
		}
	} else {
		st.Warnings = append(st.Warnings, fmt.Sprintf("traffic metrics error: %v", planErr))
	}

	if periodEnd != nil && int64(*periodEnd) > now.Unix() {
		rem := int64(math.Round(*periodEnd)) - now.Unix()
		st.ResetInSeconds = &rem
	} else {
		rem := int64(NextResetUTC(now, node.ResetDay).Sub(now).Seconds())
		if rem < 0 {
			rem = 0
		}
		st.ResetInSeconds = &rem
	}

	if st.UsedBytes != nil && st.QuotaBytes != nil && *st.QuotaBytes > 0 {
		pct := math.Round(*st.UsedBytes / *st.QuotaBytes * 1000) / 10
		st.QuotaPct = &pct
		if pct >= 100 {
			st.Warnings = append(st.Warnings, fmt.Sprintf("quota exceeded (%.1f%%)", pct))
		} else if pct >= 80 {
			st.Warnings = append(st.Warnings, fmt.Sprintf("quota high (%.1f%%)", pct))
		}
	}

	if cpuErr == nil && len(cpuRows) > 0 {
		v := math.Round(math.Min(100, math.Max(0, cpuRows[0].Value))*10) / 10
		st.CPUPercent = &v
		if v >= 90 {
			st.Warnings = append(st.Warnings, fmt.Sprintf("cpu high (%.1f%%)", v))
		}
	}

	if memErr == nil {
		var total, avail *float64
		for _, s := range memRows {
			val := s.Value
			switch s.Metric["__name__"] {
			case "node_memory_MemTotal_bytes":
				if val > 0 {
					v := val
					total = &v
				}
			case "node_memory_MemAvailable_bytes":
				if val >= 0 {
					v := val
					avail = &v
				}
			}
		}
		if total != nil && avail != nil && *total > 0 {
			used := math.Max(0, *total-*avail)
			pct := math.Round(math.Min(100, used / *total * 100)*10) / 10
			st.RAMPercent = &pct
			if pct >= 90 {
				st.Warnings = append(st.Warnings, fmt.Sprintf("ram high (%.1f%%)", pct))
			}
		}
	}

	return st
}
