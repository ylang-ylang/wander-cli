package config

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const DefaultBasicAuthUser = "wander"

// NodeSecrets stores per-node Basic Auth credentials and gate secret in 0600 JSON.
type NodeSecrets struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	GateSecret string `json:"gate_secret"`
}

// EnsureSecretsDir creates <configDir>/secrets with strict 0700 permissions.
func EnsureSecretsDir(configDir string) (string, error) {
	dir := filepath.Join(configDir, DefaultSecretsDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create secrets dir %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", fmt.Errorf("chmod 0700 %s: %w", dir, err)
	}
	return dir, nil
}

// NodeSecretsPath returns <configDir>/secrets/<node>.basic.json.
func NodeSecretsPath(configDir, nodeName string) string {
	return filepath.Join(configDir, DefaultSecretsDirName, nodeName+".basic.json")
}

// WritePrivateFile atomically writes a 0600 file inside a 0700 parent directory.
func WritePrivateFile(path string, data []byte) error {
	parent := filepath.Dir(path)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return fmt.Errorf("create private dir %s: %w", parent, err)
	}
	if err := os.Chmod(parent, 0o700); err != nil {
		return fmt.Errorf("chmod 0700 %s: %w", parent, err)
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create temp secret %s: %w", tmp, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp secret %s: %w", tmp, err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("chmod 0600 %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close temp secret %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("replace secret %s: %w", path, err)
	}
	return nil
}

func randomURLSafe(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func randomHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random bytes: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// MintNodeSecrets creates 0600 <node>.basic.json with a 32-byte random password and gate_secret.
// If the file already exists and overwrite is false, it loads and returns the existing credentials.
func MintNodeSecrets(configDir, nodeName string, overwrite bool) (string, *NodeSecrets, bool, error) {
	if err := ValidateNodeName(nodeName); err != nil {
		return "", nil, false, err
	}
	if _, err := EnsureSecretsDir(configDir); err != nil {
		return "", nil, false, err
	}
	path := NodeSecretsPath(configDir, nodeName)
	if !overwrite {
		if _, err := os.Stat(path); err == nil {
			existing, loadErr := LoadNodeSecrets(configDir, nodeName)
			if loadErr != nil {
				return "", nil, false, loadErr
			}
			return path, existing, false, nil
		}
	}
	password, err := randomURLSafe(32)
	if err != nil {
		return "", nil, false, err
	}
	gateSecret, err := randomHex(32)
	if err != nil {
		return "", nil, false, err
	}
	sec := &NodeSecrets{
		Username:   DefaultBasicAuthUser,
		Password:   password,
		GateSecret: gateSecret,
	}
	payload, err := json.MarshalIndent(sec, "", "  ")
	if err != nil {
		return "", nil, false, err
	}
	payload = append(payload, '\n')
	if err := WritePrivateFile(path, payload); err != nil {
		return "", nil, false, err
	}
	return path, sec, true, nil
}

// LoadNodeSecrets reads and validates <configDir>/secrets/<node>.basic.json.
func LoadNodeSecrets(configDir, nodeName string) (*NodeSecrets, error) {
	path := NodeSecretsPath(configDir, nodeName)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read node secrets %s: %w", path, err)
	}
	var sec NodeSecrets
	if err := json.Unmarshal(data, &sec); err != nil {
		return nil, fmt.Errorf("parse node secrets %s: %w", path, err)
	}
	if strings.TrimSpace(sec.Username) == "" || strings.TrimSpace(sec.Password) == "" {
		return nil, fmt.Errorf("node secrets %s missing username or password", path)
	}
	if strings.ContainsAny(sec.Username+sec.Password+sec.GateSecret, "\r\n") {
		return nil, fmt.Errorf("node secrets %s contains illegal newline", path)
	}
	return &sec, nil
}

// RemoveNodeSecrets deletes <node>.basic.json if present.
func RemoveNodeSecrets(configDir, nodeName string) error {
	path := NodeSecretsPath(configDir, nodeName)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove node secrets %s: %w", path, err)
	}
	return nil
}

// ResolveTokenPath resolves a potentially relative or ~-prefixed token file path against configDir.
func ResolveTokenPath(configDir, tokenFile string) (string, error) {
	if strings.TrimSpace(tokenFile) == "" {
		tokenFile = DefaultCFTokenRelPath
	}
	expanded, err := ExpandHome(tokenFile)
	if err != nil {
		return "", err
	}
	if filepath.IsAbs(expanded) {
		return expanded, nil
	}
	return filepath.Join(configDir, expanded), nil
}

// LoadCloudflareToken reads the Cloudflare API token from dns.token_file (or CLOUDFLARE_API_TOKEN fallback).
func LoadCloudflareToken(configDir string, dns DNSConfig) (string, error) {
	tokenPath, err := ResolveTokenPath(configDir, dns.TokenFile)
	if err != nil {
		return "", err
	}
	data, readErr := os.ReadFile(tokenPath)
	if readErr == nil {
		token := strings.TrimSpace(string(data))
		if token == "" {
			return "", fmt.Errorf("cloudflare token file %s is empty", tokenPath)
		}
		if strings.ContainsAny(token, "\r\n") {
			return "", fmt.Errorf("cloudflare token file %s contains multiple lines", tokenPath)
		}
		return token, nil
	}
	if envToken := strings.TrimSpace(os.Getenv("CLOUDFLARE_API_TOKEN")); envToken != "" {
		return envToken, nil
	}
	return "", fmt.Errorf("read cloudflare token from %s: %w (or set CLOUDFLARE_API_TOKEN)", tokenPath, readErr)
}
