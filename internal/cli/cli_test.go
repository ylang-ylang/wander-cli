package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ylang-ylang/wander-cli/internal/config"
)

type stubRunner struct {
	stdout string
	calls  int
}

func (s *stubRunner) Run(_ context.Context, _ []string, _ io.Reader) (string, string, error) {
	s.calls++
	return s.stdout, "", nil
}

func TestCLIEndToEndWorkflow(t *testing.T) {
	cfgDir := filepath.Join(t.TempDir(), "wander")
	renderDir := filepath.Join(t.TempDir(), "rendered")

	run := func(app *App, args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		app.Stdout = &out
		app.Stderr = &errBuf
		code := app.Run(context.Background(), args)
		return code, out.String(), errBuf.String()
	}

	app := &App{}

	// 1. version
	code, out, _ := run(app, "version")
	if code != 0 || !strings.Contains(out, "wander ") {
		t.Fatalf("version failed: code=%d out=%q", code, out)
	}

	// 2. init
	code, out, errOut := run(app, "init", "--dir", cfgDir, "--domain", "example.com", "--cf-zone-id", "zone-demo")
	if code != 0 {
		t.Fatalf("init failed: code=%d err=%q", code, errOut)
	}
	if !strings.Contains(out, "Initialized WANDer config") {
		t.Fatalf("unexpected init output: %q", out)
	}

	// Write a 0600 mock Cloudflare token file.
	if err := config.WritePrivateFile(filepath.Join(cfgDir, "secrets", "cloudflare.token"), []byte("cf-demo-token\n")); err != nil {
		t.Fatalf("write cf token: %v", err)
	}

	// 3. node add (two nodes)
	code, out, errOut = run(app, "--config", cfgDir, "node", "add",
		"--name", "us1", "--type", "vps", "--host", "203.0.113.10",
		"--provider", "cloudco", "--location", "Los Angeles", "--quota-gib", "500", "--reset-day", "27")
	if code != 0 {
		t.Fatalf("node add us1 failed: code=%d err=%q", code, errOut)
	}
	if !strings.Contains(out, "mon.us1.example.com") {
		t.Fatalf("expected derived domain in output: %q", out)
	}

	code, _, errOut = run(app, "--config", cfgDir, "node", "add",
		"--name", "eu1", "--type", "vps", "--host", "198.51.100.20",
		"--reverse-proxy", "none", "--quota-gib", "1000", "--reset-day", "1")
	if code != 0 {
		t.Fatalf("node add eu1 failed: code=%d err=%q", code, errOut)
	}

	// 4. node list --json must NEVER print secret values.
	secUS, err := config.LoadNodeSecrets(cfgDir, "us1")
	if err != nil {
		t.Fatalf("LoadNodeSecrets us1: %v", err)
	}
	code, out, errOut = run(app, "--config", cfgDir, "node", "list", "--json")
	if code != 0 {
		t.Fatalf("node list failed: code=%d err=%q", code, errOut)
	}
	if strings.Contains(out, secUS.Password) || strings.Contains(out, secUS.GateSecret) {
		t.Fatal("node list leaked secret values!")
	}
	var listed []map[string]any
	if err := json.Unmarshal([]byte(out), &listed); err != nil || len(listed) != 2 {
		t.Fatalf("unexpected node list json: %v / %s", err, out)
	}

	// 5. dns sync --dry-run against mock Cloudflare API.
	cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": []any{}})
	}))
	defer cfSrv.Close()
	app.CloudflareBase = cfSrv.URL
	app.HTTPClient = cfSrv.Client()

	code, out, errOut = run(app, "--config", cfgDir, "dns", "sync", "--dry-run", "--json")
	if code != 0 {
		t.Fatalf("dns sync --dry-run failed: code=%d err=%q", code, errOut)
	}
	if !strings.Contains(out, "dry-run-create") {
		t.Fatalf("expected dry-run-create in dns sync output: %q", out)
	}

	// 6. vps mon render all --out <dir>
	code, out, errOut = run(app, "--config", cfgDir, "vps", "mon", "render", "all", "--out", renderDir)
	if code != 0 {
		t.Fatalf("vps mon render failed: code=%d err=%q", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(renderDir, "us1", "Caddyfile")); err != nil {
		t.Fatalf("expected rendered Caddyfile for us1: %v", err)
	}
	if _, err := os.Stat(filepath.Join(renderDir, "eu1", "compose.yaml")); err != nil {
		t.Fatalf("expected rendered compose.yaml for eu1: %v", err)
	}

	// 7. vps mon up us1 --dry-run and live with stub SSH runner
	stub := &stubRunner{stdout: "wander-mon-gate Up"}
	app.SSHRunner = stub
	code, out, errOut = run(app, "--config", cfgDir, "vps", "mon", "up", "us1", "--dry-run", "--skip-dns")
	if code != 0 || stub.calls != 0 || !strings.Contains(out, "[dry-run]") {
		t.Fatalf("vps mon up --dry-run failed: code=%d calls=%d out=%q err=%q", code, stub.calls, out, errOut)
	}
	code, out, errOut = run(app, "--config", cfgDir, "vps", "mon", "up", "us1", "--skip-dns")
	if code != 0 || stub.calls != 1 || !strings.Contains(out, "wander vps creds us1") {
		t.Fatalf("vps mon up failed: code=%d calls=%d out=%q err=%q", code, stub.calls, out, errOut)
	}

	// 8. vps creds us1
	stub.stdout = "username=admin\npassword=initial-pass-test\n"
	code, out, errOut = run(app, "--config", cfgDir, "vps", "creds", "us1")
	if code != 0 || !strings.Contains(out, "username=admin") {
		t.Fatalf("vps creds failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// 9. node rm eu1
	code, _, errOut = run(app, "--config", cfgDir, "node", "rm", "eu1")
	if code != 0 {
		t.Fatalf("node rm eu1 failed: code=%d err=%q", code, errOut)
	}
	if _, err := os.Stat(filepath.Join(cfgDir, "secrets", "eu1.basic.json")); !os.IsNotExist(err) {
		t.Fatalf("expected eu1.basic.json removed after node rm")
	}
}
