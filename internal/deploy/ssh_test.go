package deploy

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"strings"
	"testing"

	"github.com/ylang-ylang/wander-cli/internal/config"
	"github.com/ylang-ylang/wander-cli/internal/render"
)

type mockSSHRunner struct {
	lastArgs  []string
	lastStdin []byte
	stdout    string
	stderr    string
	err       error
	calls     int
}

func (m *mockSSHRunner) Run(_ context.Context, args []string, stdin io.Reader) (string, string, error) {
	m.calls++
	m.lastArgs = append([]string(nil), args...)
	if stdin != nil {
		m.lastStdin, _ = io.ReadAll(stdin)
	}
	return m.stdout, m.stderr, m.err
}

func TestBuildTarModesAndSSHDeploy(t *testing.T) {
	bundle := &render.Bundle{
		Node:   "us1",
		Domain: "mon.us1.example.com",
		Files: []render.BundleFile{
			{Name: "compose.yaml", Mode: 0o644, Content: []byte("services: {}\n")},
			{Name: "vm.env", Mode: 0o600, Secret: true, Content: []byte("VM_AUTH_PASS=super-secret-xyz\n")},
			{Name: "dashboard.env", Mode: 0o600, Secret: true, Content: []byte("DASH_SOURCES=[]\n")},
			{Name: "gate.py", Mode: 0o755, Content: []byte("#!/usr/bin/env python3\n")},
			{Name: "Caddyfile", Mode: 0o644, Content: []byte("mon.us1.example.com {}\n")},
		},
	}

	tarBytes, err := BuildTar(bundle)
	if err != nil {
		t.Fatalf("BuildTar: %v", err)
	}
	modes := map[string]int64{}
	tr := tar.NewReader(bytes.NewReader(tarBytes))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read tar: %v", err)
		}
		modes[hdr.Name] = hdr.Mode
	}
	if modes["vm.env"] != 0o600 || modes["dashboard.env"] != 0o600 {
		t.Fatalf("expected 0600 on env files, got %o / %o", modes["vm.env"], modes["dashboard.env"])
	}
	if modes["gate.py"] != 0o755 {
		t.Fatalf("expected 0755 on gate.py, got %o", modes["gate.py"])
	}

	node := &config.NodeConfig{
		Type:    config.NodeTypeVPS,
		Host:    "203.0.113.10",
		SSHUser: "root",
		SSHPort: 2222,
		SSHKey:  "/tmp/test_key",
		Domain:  "mon.us1.example.com",
	}

	runner := &mockSSHRunner{stdout: "NAME STATUS\nwander-mon-gate Up"}
	// Dry-run must NOT call ssh.
	dryRes, err := Up(context.Background(), runner, node, bundle, true)
	if err != nil {
		t.Fatalf("dry-run Up: %v", err)
	}
	if runner.calls != 0 || !dryRes.DryRun {
		t.Fatalf("dry-run should not call SSH: calls=%d dryRun=%v", runner.calls, dryRes.DryRun)
	}

	// Real Up streams tar over SSH and never leaks secrets in UpResult.
	res, err := Up(context.Background(), runner, node, bundle, false)
	if err != nil {
		t.Fatalf("Up: %v", err)
	}
	if runner.calls != 1 {
		t.Fatalf("expected 1 SSH call, got %d", runner.calls)
	}
	if len(runner.lastStdin) == 0 {
		t.Fatal("expected tar archive piped to SSH stdin")
	}
	joinedArgs := strings.Join(runner.lastArgs, " ")
	if !strings.Contains(joinedArgs, "-p 2222") || !strings.Contains(joinedArgs, "root@203.0.113.10") {
		t.Fatalf("unexpected SSH args: %s", joinedArgs)
	}
	if strings.Contains(res.ComposeOutput, "super-secret-xyz") {
		t.Fatal("UpResult leaked plaintext secret")
	}

	// ReadInitialCreds fetches over SSH.
	credRunner := &mockSSHRunner{stdout: "username=admin\npassword=bootstrapped-demo-val\n"}
	creds, err := ReadInitialCreds(context.Background(), credRunner, node)
	if err != nil {
		t.Fatalf("ReadInitialCreds: %v", err)
	}
	if !strings.Contains(creds, "username=admin") {
		t.Fatalf("unexpected creds output: %q", creds)
	}
}
