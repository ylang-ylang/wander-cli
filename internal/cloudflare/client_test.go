package cloudflare

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestSyncRecordsDryRunAndLiveApplyPreservesUnrelatedAndHTTPS(t *testing.T) {
	var mu sync.Mutex
	records := map[string]DNSRecord{
		"rec-existing-same": {
			ID:      "rec-existing-same",
			Type:    "A",
			Name:    "mon.same.example.com",
			Content: "203.0.113.10",
			TTL:     1,
			Proxied: false,
		},
		"rec-existing-stale": {
			ID:      "rec-existing-stale",
			Type:    "A",
			Name:    "mon.stale.example.com",
			Content: "203.0.113.99",
			TTL:     1,
			Proxied: true, // stale IP + proxied=true -> must update to proxied=false
		},
		"rec-https-keep": {
			ID:      "rec-https-keep",
			Type:    "HTTPS",
			Name:    "mon.stale.example.com",
			Content: "1 . alpn=h2",
			TTL:     1,
			Proxied: false,
		},
		"rec-unrelated": {
			ID:      "rec-unrelated",
			Type:    "A",
			Name:    "www.example.com",
			Content: "198.51.100.1",
			TTL:     1,
			Proxied: true,
		},
	}
	mutations := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-cf-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones/zone-1/dns_records":
			recType := r.URL.Query().Get("type")
			name := r.URL.Query().Get("name")
			var matched []DNSRecord
			for _, rec := range records {
				if (recType == "" || rec.Type == recType) && (name == "" || rec.Name == name) {
					matched = append(matched, rec)
				}
			}
			_ = json.NewEncoder(w).Encode(listResponse{Success: true, Result: matched})
		case r.Method == http.MethodPost && r.URL.Path == "/zones/zone-1/dns_records":
			mutations++
			var body DNSRecord
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			body.ID = "rec-created-1"
			records[body.ID] = body
			_ = json.NewEncoder(w).Encode(singleResponse{Success: true, Result: body})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/zones/zone-1/dns_records/"):
			mutations++
			id := strings.TrimPrefix(r.URL.Path, "/zones/zone-1/dns_records/")
			var body DNSRecord
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			body.ID = id
			records[id] = body
			_ = json.NewEncoder(w).Encode(singleResponse{Success: true, Result: body})
		default:
			t.Errorf("unexpected method/path: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	client := &Client{
		BaseURL:    srv.URL,
		Token:      "test-cf-token",
		HTTPClient: srv.Client(),
	}
	specs := []SyncSpec{
		{Node: "same", Domain: "mon.same.example.com", IP: "203.0.113.10"},
		{Node: "stale", Domain: "mon.stale.example.com", IP: "203.0.113.20"},
		{Node: "fresh", Domain: "mon.fresh.example.com", IP: "198.51.100.30"},
	}

	// 1. Dry-run must perform zero mutations.
	dryRes, err := client.SyncRecords(context.Background(), "zone-1", specs, true)
	if err != nil {
		t.Fatalf("dry-run SyncRecords: %v", err)
	}
	if mutations != 0 {
		t.Fatalf("dry-run performed %d mutations, want 0", mutations)
	}
	wantDry := []string{"unchanged", "dry-run-update", "dry-run-create"}
	for i, want := range wantDry {
		if dryRes[i].Action != want {
			t.Fatalf("dryRes[%d].Action = %q, want %q", i, dryRes[i].Action, want)
		}
	}

	// 2. Live sync creates fresh, updates stale (proxied=false), leaves same/HTTPS/unrelated untouched.
	liveRes, err := client.SyncRecords(context.Background(), "zone-1", specs, false)
	if err != nil {
		t.Fatalf("live SyncRecords: %v", err)
	}
	if mutations != 2 {
		t.Fatalf("live sync performed %d mutations, want 2", mutations)
	}
	wantLive := []string{"unchanged", "updated", "created"}
	for i, want := range wantLive {
		if liveRes[i].Action != want {
			t.Fatalf("liveRes[%d].Action = %q, want %q", i, liveRes[i].Action, want)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if got := records["rec-existing-stale"]; got.Content != "203.0.113.20" || got.Proxied {
		t.Fatalf("stale record not updated properly: %+v", got)
	}
	if got := records["rec-created-1"]; got.Name != "mon.fresh.example.com" || got.Content != "198.51.100.30" || got.Proxied {
		t.Fatalf("created record mismatch: %+v", got)
	}
	if got, ok := records["rec-https-keep"]; !ok || got.Type != "HTTPS" || got.Content != "1 . alpn=h2" {
		t.Fatalf("HTTPS record was unexpectedly modified: %+v", got)
	}
	if got, ok := records["rec-unrelated"]; !ok || !got.Proxied || got.Content != "198.51.100.1" {
		t.Fatalf("unrelated record was unexpectedly modified: %+v", got)
	}

	// 3. Second live sync is completely idempotent (0 new mutations).
	before := mutations
	mu.Unlock()
	idemRes, err := client.SyncRecords(context.Background(), "zone-1", specs, false)
	mu.Lock()
	if err != nil {
		t.Fatalf("idempotent SyncRecords: %v", err)
	}
	if mutations != before {
		t.Fatalf("expected 0 mutations on second sync, got %d", mutations-before)
	}
	for _, r := range idemRes {
		if r.Action != "unchanged" {
			t.Fatalf("expected unchanged on second sync, got %+v", r)
		}
	}
}
