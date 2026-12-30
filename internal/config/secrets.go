package config

import (
	"crypto/ecdh"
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

// RemoveNodeSecrets deletes per-node secret files (<node>.basic.json, <node>.proxy.json, <node>.ingress.json) if present.
func RemoveNodeSecrets(configDir, nodeName string) error {
	for _, p := range []string{
		NodeSecretsPath(configDir, nodeName),
		ProxySecretsPath(configDir, nodeName),
		IngressSecretsPath(configDir, nodeName),
	} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove node secrets %s: %w", p, err)
		}
	}
	return nil
}

// ProxySecrets stores per-node Xray REALITY and subscription credentials in 0600 JSON.
type ProxySecrets struct {
	UUID              string            `json:"uuid"`
	FRPUUID           string            `json:"frp_uuid"`
	RealityPrivateKey string            `json:"reality_private_key"`
	RealityPublicKey  string            `json:"reality_public_key"`
	RealityShortID    string            `json:"reality_short_id"`
	SubToken          string            `json:"sub_token"`
	SlotUUIDs         map[string]string `json:"slot_uuids,omitempty"`
}

// IngressSecrets stores per-node FRPS token credentials in 0600 JSON.
type IngressSecrets struct {
	FRPToken string `json:"frp_token"`
}

func ProxySecretsPath(configDir, nodeName string) string {
	return filepath.Join(configDir, DefaultSecretsDirName, nodeName+".proxy.json")
}

func IngressSecretsPath(configDir, nodeName string) string {
	return filepath.Join(configDir, DefaultSecretsDirName, nodeName+".ingress.json")
}

func randomUUIDv4() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate uuid bytes: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// GenerateRealityX25519 generates a standard RFC 7748 X25519 keypair encoded with
// base64.RawURLEncoding (matching `xray x25519`).
func GenerateRealityX25519() (privateKey, publicKey string, err error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate X25519 key: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(priv.Bytes()),
		base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
		nil
}

// EnsureProxySecrets loads or auto-mints 0600 <node>.proxy.json, ensuring at least `slots`
// named client slot UUIDs exist.
func EnsureProxySecrets(configDir, nodeName string, slots int) (string, *ProxySecrets, bool, error) {
	if err := ValidateNodeName(nodeName); err != nil {
		return "", nil, false, err
	}
	if _, err := EnsureSecretsDir(configDir); err != nil {
		return "", nil, false, err
	}
	path := ProxySecretsPath(configDir, nodeName)
	var sec ProxySecrets
	changed := false

	if data, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(data, &sec); err != nil {
			return "", nil, false, fmt.Errorf("parse proxy secrets %s: %w", path, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", nil, false, fmt.Errorf("read proxy secrets %s: %w", path, err)
	} else {
		changed = true
	}

	if sec.UUID == "" {
		u, err := randomUUIDv4()
		if err != nil {
			return "", nil, false, err
		}
		sec.UUID = u
		changed = true
	}
	if sec.FRPUUID == "" {
		u, err := randomUUIDv4()
		if err != nil {
			return "", nil, false, err
		}
		sec.FRPUUID = u
		changed = true
	}
	if sec.RealityPrivateKey == "" || sec.RealityPublicKey == "" {
		priv, pub, err := GenerateRealityX25519()
		if err != nil {
			return "", nil, false, err
		}
		sec.RealityPrivateKey = priv
		sec.RealityPublicKey = pub
		changed = true
	}
	if sec.RealityShortID == "" {
		sid, err := randomHex(4)
		if err != nil {
			return "", nil, false, err
		}
		sec.RealityShortID = sid
		changed = true
	}
	if sec.SubToken == "" {
		tok, err := randomURLSafe(24)
		if err != nil {
			return "", nil, false, err
		}
		sec.SubToken = tok
		changed = true
	}
	if slots > 0 {
		if sec.SlotUUIDs == nil {
			sec.SlotUUIDs = make(map[string]string, slots)
		}
		for i := 1; i <= slots; i++ {
			k := fmt.Sprintf("slot-%d", i)
			if sec.SlotUUIDs[k] == "" {
				u, err := randomUUIDv4()
				if err != nil {
					return "", nil, false, err
				}
				sec.SlotUUIDs[k] = u
				changed = true
			}
		}
	}

	if changed {
		payload, err := json.MarshalIndent(&sec, "", "  ")
		if err != nil {
			return "", nil, false, err
		}
		payload = append(payload, '\n')
		if err := WritePrivateFile(path, payload); err != nil {
			return "", nil, false, err
		}
	}
	return path, &sec, changed, nil
}

// EnsureIngressSecrets loads or auto-mints 0600 <node>.ingress.json (FRPS token).
func EnsureIngressSecrets(configDir, nodeName string) (string, *IngressSecrets, bool, error) {
	if err := ValidateNodeName(nodeName); err != nil {
		return "", nil, false, err
	}
	if _, err := EnsureSecretsDir(configDir); err != nil {
		return "", nil, false, err
	}
	path := IngressSecretsPath(configDir, nodeName)
	var sec IngressSecrets
	if data, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(data, &sec); err != nil {
			return "", nil, false, fmt.Errorf("parse ingress secrets %s: %w", path, err)
		}
		if strings.TrimSpace(sec.FRPToken) != "" {
			return path, &sec, false, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", nil, false, fmt.Errorf("read ingress secrets %s: %w", path, err)
	}
	tok, err := randomURLSafe(32)
	if err != nil {
		return "", nil, false, err
	}
	sec.FRPToken = tok
	payload, err := json.MarshalIndent(&sec, "", "  ")
	if err != nil {
		return "", nil, false, err
	}
	payload = append(payload, '\n')
	if err := WritePrivateFile(path, payload); err != nil {
		return "", nil, false, err
	}
	return path, &sec, true, nil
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
