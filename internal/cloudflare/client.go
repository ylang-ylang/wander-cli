package cloudflare

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const DefaultBaseURL = "https://api.cloudflare.com/client/v4"

// Client talks to the Cloudflare REST API v4 for idempotent DNS record sync.
type Client struct {
	BaseURL    string
	Token      string
	HTTPClient *http.Client
}

// NewClient creates a Cloudflare API client. CLOUDFLARE_API_BASE may override BaseURL for testing.
func NewClient(token string) *Client {
	base := strings.TrimSpace(os.Getenv("CLOUDFLARE_API_BASE"))
	if base == "" {
		base = DefaultBaseURL
	}
	return &Client{
		BaseURL: strings.TrimRight(base, "/"),
		Token:   token,
		HTTPClient: &http.Client{
			Timeout: 15 * time.Second,
		},
	}
}

type DNSRecord struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Name    string `json:"name"`
	Content string `json:"content"`
	TTL     int    `json:"ttl"`
	Proxied bool   `json:"proxied"`
}

type apiError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type listResponse struct {
	Success bool        `json:"success"`
	Errors  []apiError  `json:"errors"`
	Result  []DNSRecord `json:"result"`
}

type singleResponse struct {
	Success bool       `json:"success"`
	Errors  []apiError `json:"errors"`
	Result  DNSRecord  `json:"result"`
}

// SyncSpec describes one desired monitor DNS record (always proxied=false).
type SyncSpec struct {
	Node   string
	Domain string
	IP     string
}

// SyncResult describes what was done (or would be done on dry-run) for one node.
type SyncResult struct {
	Node       string `json:"node"`
	Domain     string `json:"domain"`
	RecordType string `json:"record_type"`
	IP         string `json:"ip"`
	Proxied    bool   `json:"proxied"`
	Action     string `json:"action"`
	RecordID   string `json:"record_id,omitempty"`
	OldIP      string `json:"old_ip,omitempty"`
	OldProxied *bool  `json:"old_proxied,omitempty"`
}

func recordTypeForIP(rawIP string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(rawIP))
	if ip == nil {
		return "", fmt.Errorf("invalid IP address %q", rawIP)
	}
	if ip.To4() != nil {
		return "A", nil
	}
	return "AAAA", nil
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 15 * time.Second}
}

func (c *Client) baseURL() string {
	if strings.TrimSpace(c.BaseURL) != "" {
		return strings.TrimRight(strings.TrimSpace(c.BaseURL), "/")
	}
	return DefaultBaseURL
}

func (c *Client) doJSON(ctx context.Context, method, path string, body any, out any) error {
	var bodyReader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL()+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return fmt.Errorf("cloudflare API %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	payload, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return fmt.Errorf("read cloudflare API response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errResp struct {
			Errors []apiError `json:"errors"`
		}
		if json.Unmarshal(payload, &errResp) == nil && len(errResp.Errors) > 0 {
			return fmt.Errorf("cloudflare API HTTP %d: %s (code %d)", resp.StatusCode, errResp.Errors[0].Message, errResp.Errors[0].Code)
		}
		return fmt.Errorf("cloudflare API HTTP %d", resp.StatusCode)
	}
	if err := json.Unmarshal(payload, out); err != nil {
		return fmt.Errorf("decode cloudflare API response: %w", err)
	}
	return nil
}

// ListRecords returns DNS records matching exact name and type (e.g. A), never touching other types like HTTPS.
func (c *Client) ListRecords(ctx context.Context, zoneID, recordType, name string) ([]DNSRecord, error) {
	q := url.Values{
		"type": {recordType},
		"name": {name},
	}
	path := fmt.Sprintf("/zones/%s/dns_records?%s", url.PathEscape(zoneID), q.Encode())
	var resp listResponse
	if err := c.doJSON(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return nil, err
	}
	if !resp.Success {
		return nil, formatAPIErrors(resp.Errors)
	}
	return resp.Result, nil
}

// CreateRecord creates a DNS record with proxied=false.
func (c *Client) CreateRecord(ctx context.Context, zoneID, recordType, name, content string) (DNSRecord, error) {
	path := fmt.Sprintf("/zones/%s/dns_records", url.PathEscape(zoneID))
	reqBody := map[string]any{
		"type":    recordType,
		"name":    name,
		"content": content,
		"ttl":     1,
		"proxied": false,
	}
	var resp singleResponse
	if err := c.doJSON(ctx, http.MethodPost, path, reqBody, &resp); err != nil {
		return DNSRecord{}, err
	}
	if !resp.Success {
		return DNSRecord{}, formatAPIErrors(resp.Errors)
	}
	return resp.Result, nil
}

// UpdateRecord updates an existing DNS record by ID, enforcing proxied=false.
func (c *Client) UpdateRecord(ctx context.Context, zoneID, recordID, recordType, name, content string) (DNSRecord, error) {
	path := fmt.Sprintf("/zones/%s/dns_records/%s", url.PathEscape(zoneID), url.PathEscape(recordID))
	reqBody := map[string]any{
		"type":    recordType,
		"name":    name,
		"content": content,
		"ttl":     1,
		"proxied": false,
	}
	var resp singleResponse
	if err := c.doJSON(ctx, http.MethodPut, path, reqBody, &resp); err != nil {
		return DNSRecord{}, err
	}
	if !resp.Success {
		return DNSRecord{}, formatAPIErrors(resp.Errors)
	}
	return resp.Result, nil
}

// SyncRecords idempotently creates or updates A/AAAA records (proxied=false) for the given specs.
// Unrelated records and HTTPS/SVCB records are never modified or deleted.
func (c *Client) SyncRecords(ctx context.Context, zoneID string, specs []SyncSpec, dryRun bool) ([]SyncResult, error) {
	if strings.TrimSpace(zoneID) == "" {
		return nil, errors.New("cloudflare zone_id is required in wander.toml [dns]")
	}
	results := make([]SyncResult, 0, len(specs))
	for _, spec := range specs {
		recType, err := recordTypeForIP(spec.IP)
		if err != nil {
			return nil, fmt.Errorf("node %q: %w", spec.Node, err)
		}
		existing, err := c.ListRecords(ctx, zoneID, recType, spec.Domain)
		if err != nil {
			return nil, fmt.Errorf("node %q (%s): %w", spec.Node, spec.Domain, err)
		}
		// Filter defensively in case an API mock returns extra record types or names.
		var matching []DNSRecord
		for _, rec := range existing {
			if strings.EqualFold(rec.Type, recType) && strings.EqualFold(rec.Name, spec.Domain) {
				matching = append(matching, rec)
			}
		}
		if len(matching) == 0 {
			res := SyncResult{
				Node:       spec.Node,
				Domain:     spec.Domain,
				RecordType: recType,
				IP:         spec.IP,
				Proxied:    false,
			}
			if dryRun {
				res.Action = "dry-run-create"
				results = append(results, res)
				continue
			}
			created, err := c.CreateRecord(ctx, zoneID, recType, spec.Domain, spec.IP)
			if err != nil {
				return nil, fmt.Errorf("node %q create %s %s: %w", spec.Node, recType, spec.Domain, err)
			}
			res.Action = "created"
			res.RecordID = created.ID
			results = append(results, res)
			continue
		}

		cur := matching[0]
		if cur.Content == spec.IP && !cur.Proxied {
			results = append(results, SyncResult{
				Node:       spec.Node,
				Domain:     spec.Domain,
				RecordType: recType,
				IP:         spec.IP,
				Proxied:    false,
				Action:     "unchanged",
				RecordID:   cur.ID,
			})
			continue
		}

		oldProxied := cur.Proxied
		res := SyncResult{
			Node:       spec.Node,
			Domain:     spec.Domain,
			RecordType: recType,
			IP:         spec.IP,
			Proxied:    false,
			RecordID:   cur.ID,
			OldIP:      cur.Content,
			OldProxied: &oldProxied,
		}
		if dryRun {
			res.Action = "dry-run-update"
			results = append(results, res)
			continue
		}
		updated, err := c.UpdateRecord(ctx, zoneID, cur.ID, recType, spec.Domain, spec.IP)
		if err != nil {
			return nil, fmt.Errorf("node %q update %s %s: %w", spec.Node, recType, spec.Domain, err)
		}
		res.Action = "updated"
		res.RecordID = updated.ID
		results = append(results, res)
	}
	return results, nil
}

func formatAPIErrors(errs []apiError) error {
	if len(errs) == 0 {
		return errors.New("cloudflare API returned success=false")
	}
	parts := make([]string, len(errs))
	for i, e := range errs {
		parts[i] = fmt.Sprintf("%s (code %d)", e.Message, e.Code)
	}
	return fmt.Errorf("cloudflare API error: %s", strings.Join(parts, "; "))
}
