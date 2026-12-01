// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	data := []byte(`{
		// labeler configuration
		"listenAddr": ":8081",
		"stateDir": "./state",
		"jetstreamURL": "wss://jetstream1.us-east.bsky.network/subscribe",
		"signingKeyPath": "./state/signing.key",
		"reverifyInterval": "24h",
	}`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.ListenAddr != ":8081" {
		t.Errorf("ListenAddr = %q, want %q", cfg.ListenAddr, ":8081")
	}
	if cfg.StateDir != "./state" {
		t.Errorf("StateDir = %q, want %q", cfg.StateDir, "./state")
	}
	if cfg.JetstreamURL != "wss://jetstream1.us-east.bsky.network/subscribe" {
		t.Errorf("JetstreamURL = %q", cfg.JetstreamURL)
	}
	if cfg.SigningKeyPath != "./state/signing.key" {
		t.Errorf("SigningKeyPath = %q", cfg.SigningKeyPath)
	}
	if cfg.ReverifyInterval != 24*time.Hour {
		t.Errorf("ReverifyInterval = %v, want 24h", cfg.ReverifyInterval)
	}
}

func TestLoadDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if cfg.ListenAddr != ":8081" {
		t.Errorf("default ListenAddr = %q, want %q", cfg.ListenAddr, ":8081")
	}
	if cfg.StateDir != "./state" {
		t.Errorf("default StateDir = %q, want %q", cfg.StateDir, "./state")
	}
	if cfg.ReverifyInterval != 24*time.Hour {
		t.Errorf("default ReverifyInterval = %v, want 24h", cfg.ReverifyInterval)
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load("/nonexistent/path/config.json")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}

func TestLoadInvalidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	if err := os.WriteFile(path, []byte(`{not json`), 0600); err != nil {
		t.Fatal(err)
	}

	_, err := Load(path)
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

// TestLoadRelayReputation guards the clean-sender wiring (chainlink #855):
// relayReputationURL must round-trip from config.json, and the token must be
// injectable via the RELAY_REPUTATION_TOKEN env var so it stays out of the
// world-readable config file. cmd/labeler/main.go enables the reputation
// client only when RelayReputationURL is non-empty, so a regression here
// silently disables the clean-sender label platform-wide.
func TestLoadRelayReputation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	// Use a synthetic service host in the reputation configuration.
	const repURL = "http://relay.example.test:8080"
	data := []byte(`{
		"listenAddr": "100.64.0.42:8081",
		"stateDir": "/var/lib/atmos-labeler/state",
		"signingKeyPath": "/var/lib/atmos-labeler/state/signing.key",
		"jetstreamURL": "wss://jetstream1.us-east.bsky.network/subscribe",
		"reverifyInterval": "1h",
		"relayReputationURL": "` + repURL + `"
	}`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.RelayReputationURL != repURL {
		t.Errorf("RelayReputationURL = %q, want %q", cfg.RelayReputationURL, repURL)
	}
	if cfg.RelayReputationToken != "" {
		t.Errorf("RelayReputationToken should be empty without env, got %q", cfg.RelayReputationToken)
	}

	// Env var supplies the secret (Nomad/sops-template friendly) and wins.
	t.Setenv("RELAY_REPUTATION_TOKEN", "relay-secret-xyz")
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load with env: %v", err)
	}
	if cfg.RelayReputationToken != "relay-secret-xyz" {
		t.Errorf("RelayReputationToken from env = %q, want %q", cfg.RelayReputationToken, "relay-secret-xyz")
	}
}

// TestLoadPDSRecheck guards the chainlink #907 knobs: the PDS record
// re-verification interval and request delay must parse from config.json,
// default to 24h / 500ms when absent, and accept the negative-duration
// sentinel that cmd/labeler treats as "disabled".
func TestLoadPDSRecheck(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	data := []byte(`{
		"pdsRecheckInterval": "6h",
		"pdsRecheckRequestDelay": "250ms"
	}`)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.PDSRecheckInterval != 6*time.Hour {
		t.Errorf("PDSRecheckInterval = %v, want 6h", cfg.PDSRecheckInterval)
	}
	if cfg.PDSRecheckRequestDelay != 250*time.Millisecond {
		t.Errorf("PDSRecheckRequestDelay = %v, want 250ms", cfg.PDSRecheckRequestDelay)
	}

	// Defaults when absent.
	if err := os.WriteFile(path, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load defaults: %v", err)
	}
	if cfg.PDSRecheckInterval != 24*time.Hour {
		t.Errorf("default PDSRecheckInterval = %v, want 24h", cfg.PDSRecheckInterval)
	}
	if cfg.PDSRecheckRequestDelay != 500*time.Millisecond {
		t.Errorf("default PDSRecheckRequestDelay = %v, want 500ms", cfg.PDSRecheckRequestDelay)
	}

	// Negative sentinel disables (must survive applyDefaults untouched).
	if err := os.WriteFile(path, []byte(`{"pdsRecheckInterval": "-1s"}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("Load negative sentinel: %v", err)
	}
	if cfg.PDSRecheckInterval != -time.Second {
		t.Errorf("PDSRecheckInterval = %v, want -1s (disable sentinel)", cfg.PDSRecheckInterval)
	}

	// Invalid duration is a load error, not a silent default.
	if err := os.WriteFile(path, []byte(`{"pdsRecheckInterval": "soon"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Error("expected error for invalid pdsRecheckInterval")
	}
}

func TestValidateWebhookURL(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		wantErr bool
	}{
		{"empty is ok (unset)", "", false},
		{"https public host", "https://example.com/hook", false},
		{"https with port", "https://hooks.example.com:8443/path", false},
		{"https to internal host (allowed — TLS)", "https://10.0.0.5/hook", false},
		{"https to private network", "https://admin.example.test/notify", false},
		{"http public host (rejected)", "http://example.com/hook", true},
		{"http 127.0.0.1 (loopback ok)", "http://127.0.0.1:9000/hook", false},
		{"http 127.0.0.1 no port (ok)", "http://127.0.0.1/hook", false},
		{"http localhost (loopback ok)", "http://localhost:9000/hook", false},
		{"http localhost no port (ok)", "http://localhost/hook", false},
		{"http ::1 (loopback ok)", "http://[::1]:9000/hook", false},
		{"http RFC1918 10.x", "http://10.0.0.5/hook", true},
		{"http RFC1918 192.168.x", "http://192.168.1.2:8080/hook", true},
		{"http RFC1918 172.16.x", "http://172.16.0.1/hook", true},
		{"http link-local", "http://169.254.0.1/hook", true},
		{"http private network CGNAT 100.64.x", "http://100.64.0.1/hook", true},
		{"http private network CGNAT 100.127.x", "http://100.127.255.254/hook", true},
		{"http non-CGNAT 100.x (public)", "http://100.200.0.1/hook", true}, // rejected: scheme http disallowed on non-loopback regardless
		{"file scheme rejected", "file:///etc/passwd", true},
		{"ftp scheme rejected", "ftp://example.com/x", true},
		{"javascript scheme rejected", "javascript:alert(1)", true},
		{"not a URL", "://::broken", true},
		{"missing host", "https:///no-host", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateWebhookURL(tc.url)
			if tc.wantErr && err == nil {
				t.Errorf("ValidateWebhookURL(%q) = nil, want error", tc.url)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("ValidateWebhookURL(%q) = %v, want nil", tc.url, err)
			}
		})
	}
}

// gitea mail#1342 / chainlink #1063: the labeler must fail CLOSED when the
// admin token is unset. RequireAdminToken is the startup seam — it returns
// ErrNoAdminToken for an empty/whitespace token so cmd/labeler can refuse to
// start before mounting the unauthenticated /admin/* surface (revoke can
// negate every label for any DID; bootstrap can inject attestations).
func TestRequireAdminToken(t *testing.T) {
	tests := []struct {
		name    string
		token   string
		wantErr bool
	}{
		{"empty token fails closed", "", true},
		{"whitespace-only token fails closed", "   ", true},
		{"tab/newline-only token fails closed", "\t\n", true},
		{"configured token passes", "s3cret-admin-token", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{AdminToken: tc.token}
			err := cfg.RequireAdminToken()
			if tc.wantErr && err == nil {
				t.Errorf("RequireAdminToken() with token %q = nil, want error", tc.token)
			}
			if !tc.wantErr && err != nil {
				t.Errorf("RequireAdminToken() with token %q = %v, want nil", tc.token, err)
			}
		})
	}
}
