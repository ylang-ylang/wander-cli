package deploy

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/ylang-ylang/wander-cli/internal/config"
	"github.com/ylang-ylang/wander-cli/internal/render"
)

const (
	RemoteBaseDir          = "/opt/wander/mon"
	RemoteContainerCreds   = "/var/lib/vm-gate/initial-admin-password.txt"
	RemoteHostCreds        = "/opt/wander/mon/data/vm-gate/initial-admin-password.txt"
)

// Runner executes an SSH command with optional stdin. Mockable in tests.
type Runner interface {
	Run(ctx context.Context, sshArgs []string, stdin io.Reader) (stdout string, stderr string, err error)
}

// ExecRunner invokes the system `ssh` binary.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, sshArgs []string, stdin io.Reader) (string, string, error) {
	cmd := exec.CommandContext(ctx, "ssh", sshArgs...)
	cmd.Stdin = stdin
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

// UpResult summarizes a single node's deployment outcome (never containing plaintext secrets).
type UpResult struct {
	Node               string   `json:"node"`
	Host               string   `json:"host"`
	Domain             string   `json:"domain"`
	RemoteDir          string   `json:"remote_dir"`
	Files              []string `json:"files"`
	DryRun             bool     `json:"dry_run"`
	InitialCredsPath   string   `json:"initial_creds_path"`
	ContainerCredsPath string   `json:"container_creds_path"`
	ComposeOutput      string   `json:"compose_output,omitempty"`
}

// BuildTar packs a rendered bundle into a tar archive preserving exact 0600/0644/0755 modes.
func BuildTar(bundle *render.Bundle) ([]byte, error) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	now := time.Now().UTC()
	for _, f := range bundle.Files {
		hdr := &tar.Header{
			Name:    f.Name,
			Mode:    int64(f.Mode.Perm()),
			Size:    int64(len(f.Content)),
			ModTime: now,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, fmt.Errorf("write tar header %s: %w", f.Name, err)
		}
		if _, err := tw.Write(f.Content); err != nil {
			return nil, fmt.Errorf("write tar body %s: %w", f.Name, err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("close tar writer: %w", err)
	}
	return buf.Bytes(), nil
}

// SSHArgs builds the ssh command arguments for a node.
func SSHArgs(node *config.NodeConfig, remoteCmd string) ([]string, error) {
	args := []string{
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=accept-new",
		"-o", "ConnectTimeout=15",
		"-p", strconv.Itoa(node.SSHPort),
	}
	if kh := strings.TrimSpace(os.Getenv("WANDER_SSH_KNOWN_HOSTS")); kh != "" {
		args = append(args, "-o", "UserKnownHostsFile="+kh)
	}
	if strings.TrimSpace(node.SSHKey) != "" {
		expanded, err := config.ExpandHome(strings.TrimSpace(node.SSHKey))
		if err != nil {
			return nil, err
		}
		args = append(args, "-i", expanded)
	}
	target := fmt.Sprintf("%s@%s", node.SSHUser, node.Host)
	args = append(args, target, remoteCmd)
	return args, nil
}

// RemoteDeployScript creates 0700/0600 paths, extracts the tar stream into /opt/wander/mon, and runs docker compose up -d.
func RemoteDeployScript(useCaddy bool) string {
	cleanupCaddy := ""
	if !useCaddy {
		cleanupCaddy = "rm -f /opt/wander/mon/Caddyfile\n"
	}
	return strings.TrimSpace(fmt.Sprintf(`
set -eu
umask 077
mkdir -p %[1]s %[1]s/data/vm %[1]s/data/vm-gate %[1]s/data/traffic-exporter %[1]s/data/caddy/data %[1]s/data/caddy/config
chmod 0700 %[1]s %[1]s/data %[1]s/data/vm %[1]s/data/vm-gate %[1]s/data/traffic-exporter
tar -xpf - -C %[1]s
%[2]schmod 0600 %[1]s/vm.env %[1]s/dashboard.env
cd %[1]s
docker compose -f %[1]s/compose.yaml up -d --remove-orphans
docker compose -f %[1]s/compose.yaml ps
`, RemoteBaseDir, cleanupCaddy))
}

// Up streams a rendered bundle over SSH to /opt/wander/mon/ and brings up docker compose.
func Up(ctx context.Context, runner Runner, node *config.NodeConfig, bundle *render.Bundle, dryRun bool) (*UpResult, error) {
	if runner == nil {
		runner = ExecRunner{}
	}
	fileNames := make([]string, len(bundle.Files))
	useCaddy := false
	for i, f := range bundle.Files {
		fileNames[i] = f.Name
		if f.Name == "Caddyfile" {
			useCaddy = true
		}
	}
	res := &UpResult{
		Node:               bundle.Node,
		Host:               node.Host,
		Domain:             node.Domain,
		RemoteDir:          RemoteBaseDir,
		Files:              fileNames,
		DryRun:             dryRun,
		InitialCredsPath:   RemoteHostCreds,
		ContainerCredsPath: RemoteContainerCreds,
	}
	if dryRun {
		return res, nil
	}

	archive, err := BuildTar(bundle)
	if err != nil {
		return nil, err
	}
	args, err := SSHArgs(node, RemoteDeployScript(useCaddy))
	if err != nil {
		return nil, err
	}
	stdout, stderr, err := runner.Run(ctx, args, bytes.NewReader(archive))
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = strings.TrimSpace(stdout)
		}
		return nil, fmt.Errorf("ssh deploy to %s (%s): %w (%s)", bundle.Node, node.Host, err, msg)
	}
	res.ComposeOutput = strings.TrimSpace(stdout)
	return res, nil
}

// ReadInitialCreds explicitly fetches the bootstrapped initial admin credentials over SSH.
func ReadInitialCreds(ctx context.Context, runner Runner, node *config.NodeConfig) (string, error) {
	if runner == nil {
		runner = ExecRunner{}
	}
	remoteCmd := fmt.Sprintf(
		`if [ -f %[1]s ]; then cat %[1]s; elif docker exec wander-mon-gate test -f %[2]s 2>/dev/null; then docker exec wander-mon-gate cat %[2]s; else echo "initial credentials file not found at %[1]s" >&2; exit 1; fi`,
		RemoteHostCreds, RemoteContainerCreds,
	)
	args, err := SSHArgs(node, remoteCmd)
	if err != nil {
		return "", err
	}
	stdout, stderr, err := runner.Run(ctx, args, nil)
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("read initial credentials from %s: %s", node.Host, msg)
	}
	return strings.TrimSpace(stdout), nil
}
