// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/tailscale/hujson"
)

// ErrNoAdminToken is returned by RequireAdminToken when no admin token is
// configured. The labeler's /admin/* surface (revoke, reverify, bootstrap)
// is operator-only: revoke can negate every label for any DID and bootstrap
// can inject attestations. Mirroring gdpr.ErrNoSalt, the labeler wires this
// into its startup path so a token-less deploy refuses to bind a listener
// rather than silently serving those endpoints unauthenticated.
var ErrNoAdminToken = errors.New("config: adminToken (ADMIN_TOKEN) is unset — labeler admin endpoints would be unauthenticated")

type Config struct {
	ListenAddr       string        `json:"listenAddr"`
	StateDir         string        `json:"stateDir"`
	JetstreamURL     string        `json:"jetstreamURL"`
	SigningKeyPath   string        `json:"signingKeyPath"`
	ReverifyInterval time.Duration `json:"reverifyInterval"`
	AdminToken       string        `json:"adminToken"`

	PrivateFixture *PrivateFixtureConfig `json:"privateFixture"`
	// OperatorWebhookURL, when set, receives signed JSON notifications for
	// operator-facing events (e.g. key rotations, security alerts). Must be
	// https:// or http://localhost — see ValidateWebhookURL.
	OperatorWebhookURL string `json:"operatorWebhookURL"`
	// OperatorWebhookSecret is the HMAC-SHA256 shared secret used to sign
	// webhook payloads. Required when OperatorWebhookURL is set.
	OperatorWebhookSecret string `json:"operatorWebhookSecret"`

	// PLCTombstoneCheckInterval controls how often the labeler polls
	// plc.directory for tombstoned DIDs. Default 24h. Set to 0
	// to disable the checker entirely (emergency knob if PLC is having
	// trouble or our request volume is unwelcome).
	PLCTombstoneCheckInterval time.Duration `json:"plcTombstoneCheckInterval"`
	// PLCRequestDelay is the minimum gap between PLC requests within a
	// single tombstone-check pass. Default 500ms (= 2 req/s) — fits
	// PLC's published fair-use guidelines without need for tuning.
	PLCRequestDelay time.Duration `json:"plcRequestDelay"`

	// PDSRecheckInterval controls how often the labeler re-verifies that
	// each attestation record still exists in the member's PDS. This backs
	// up the relay's revocation push. Default 24h. A negative duration disables the
	// checker entirely.
	PDSRecheckInterval time.Duration `json:"pdsRecheckInterval"`
	// PDSRecheckRequestDelay is the minimum gap between network checks
	// within a single PDS-recheck pass. Default 500ms.
	PDSRecheckRequestDelay time.Duration `json:"pdsRecheckRequestDelay"`

	// RelayReputationURL is the base URL of the relay's admin API, used by
	// the labeler to query sender reputation for clean-sender label
	// computation. When empty, clean-sender labels are not emitted.
	RelayReputationURL string `json:"relayReputationURL"`
	// RelayReputationToken is the Bearer token for authenticating to the
	// relay's /admin/sender-reputation endpoint.
	RelayReputationToken string `json:"relayReputationToken"`
}

type PrivateFixtureConfig struct {
	PLCOrigin    string `json:"plcOrigin"`
	PDSOrigin    string `json:"pdsOrigin"`
	SocketPath   string `json:"socketPath"`
	CAFile       string `json:"caFile"`
	HandleDomain string `json:"handleDomain"`
	DNSAddress   string `json:"dnsAddress"`
}

type configJSON struct {
	ListenAddr                string `json:"listenAddr"`
	StateDir                  string `json:"stateDir"`
	JetstreamURL              string `json:"jetstreamURL"`
	SigningKeyPath            string `json:"signingKeyPath"`
	ReverifyInterval          string `json:"reverifyInterval"`
	AdminToken                string `json:"adminToken"`
	OperatorWebhookURL        string `json:"operatorWebhookURL"`
	OperatorWebhookSecret     string `json:"operatorWebhookSecret"`
	PLCTombstoneCheckInterval string `json:"plcTombstoneCheckInterval"`
	PLCRequestDelay           string `json:"plcRequestDelay"`
	PDSRecheckInterval        string `json:"pdsRecheckInterval"`
	PDSRecheckRequestDelay    string `json:"pdsRecheckRequestDelay"`
	RelayReputationURL        string `json:"relayReputationURL"`
	RelayReputationToken      string `json:"relayReputationToken"`

	PrivateFixture *PrivateFixtureConfig `json:"privateFixture"`
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read config %s: %w", path, err)
	}

	data, err = hujson.Standardize(data)
	if err != nil {
		return nil, fmt.Errorf("cannot parse config %s: %w", path, err)
	}

	var raw configJSON
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("cannot unmarshal config %s: %w", path, err)
	}

	cfg := &Config{
		ListenAddr:            raw.ListenAddr,
		StateDir:              raw.StateDir,
		JetstreamURL:          raw.JetstreamURL,
		PrivateFixture:        raw.PrivateFixture,
		SigningKeyPath:        raw.SigningKeyPath,
		AdminToken:            raw.AdminToken,
		OperatorWebhookURL:    raw.OperatorWebhookURL,
		OperatorWebhookSecret: raw.OperatorWebhookSecret,
		RelayReputationURL:    raw.RelayReputationURL,
		RelayReputationToken:  raw.RelayReputationToken,
	}

	// Allow env var override for admin token (Nomad template friendly)
	if env := os.Getenv("ADMIN_TOKEN"); env != "" {
		cfg.AdminToken = env
	}
	// Secrets commonly come in via env (Nomad template or Vault) to avoid
	// committing them to config files.
	if env := os.Getenv("OPERATOR_WEBHOOK_SECRET"); env != "" {
		cfg.OperatorWebhookSecret = env
	}
	if env := os.Getenv("RELAY_REPUTATION_TOKEN"); env != "" {
		cfg.RelayReputationToken = env
	}

	if raw.ReverifyInterval != "" {
		d, err := time.ParseDuration(raw.ReverifyInterval)
		if err != nil {
			return nil, fmt.Errorf("invalid reverifyInterval %q: %w", raw.ReverifyInterval, err)
		}
		cfg.ReverifyInterval = d
	}
	if raw.PLCTombstoneCheckInterval != "" {
		d, err := time.ParseDuration(raw.PLCTombstoneCheckInterval)
		if err != nil {
			return nil, fmt.Errorf("invalid plcTombstoneCheckInterval %q: %w", raw.PLCTombstoneCheckInterval, err)
		}
		cfg.PLCTombstoneCheckInterval = d
	}
	if raw.PLCRequestDelay != "" {
		d, err := time.ParseDuration(raw.PLCRequestDelay)
		if err != nil {
			return nil, fmt.Errorf("invalid plcRequestDelay %q: %w", raw.PLCRequestDelay, err)
		}
		cfg.PLCRequestDelay = d
	}
	if raw.PDSRecheckInterval != "" {
		d, err := time.ParseDuration(raw.PDSRecheckInterval)
		if err != nil {
			return nil, fmt.Errorf("invalid pdsRecheckInterval %q: %w", raw.PDSRecheckInterval, err)
		}
		cfg.PDSRecheckInterval = d
	}
	if raw.PDSRecheckRequestDelay != "" {
		d, err := time.ParseDuration(raw.PDSRecheckRequestDelay)
		if err != nil {
			return nil, fmt.Errorf("invalid pdsRecheckRequestDelay %q: %w", raw.PDSRecheckRequestDelay, err)
		}
		cfg.PDSRecheckRequestDelay = d
	}

	if err := ValidateWebhookURL(cfg.OperatorWebhookURL); err != nil {
		return nil, fmt.Errorf("operatorWebhookURL: %w", err)
	}
	if cfg.OperatorWebhookURL != "" && cfg.OperatorWebhookSecret == "" {
		return nil, fmt.Errorf("operatorWebhookURL is set but operatorWebhookSecret is empty (unsigned webhooks are not permitted)")
	}

	if cfg.PrivateFixture != nil && cfg.JetstreamURL != "off" && !fixtureJetstreamURL(cfg.JetstreamURL, cfg.PrivateFixture.HandleDomain) {
		return nil, errors.New("private fixture: jetstreamURL must select the fixture Jetstream or be off")
	}

	cfg.applyDefaults()
	return cfg, nil
}

func fixtureJetstreamURL(raw, domain string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "wss" && u.User == nil && u.RawQuery == "" &&
		!u.ForceQuery && u.Fragment == "" && u.Path == "/subscribe" && u.Port() == "" &&
		domain != "" && strings.HasSuffix(u.Host, "."+domain)
}

// RequireAdminToken returns ErrNoAdminToken when no admin token is
// configured (empty or whitespace-only). Call this from the labeler's init
// path (cmd/labeler/main.go) before serving any request: the /admin/*
// handlers only enforce the constant-time token compare when adminToken is
// non-empty, so an unset token leaves revoke/reverify/bootstrap completely
// open. The labeler has no legitimate token-less mode, so this fails closed
// at startup rather than mounting an unauthenticated admin surface.
func (c *Config) RequireAdminToken() error {
	if strings.TrimSpace(c.AdminToken) == "" {
		return ErrNoAdminToken
	}
	return nil
}

func (c *Config) applyDefaults() {
	if c.ListenAddr == "" {
		c.ListenAddr = ":8081"
	}
	if c.StateDir == "" {
		c.StateDir = "./state"
	}
	if c.JetstreamURL == "" {
		c.JetstreamURL = "wss://jetstream1.us-east.bsky.network/subscribe"
	}
	if c.SigningKeyPath == "" {
		c.SigningKeyPath = c.StateDir + "/signing.key"
	}
	if c.ReverifyInterval == 0 {
		c.ReverifyInterval = 24 * time.Hour
	}
	// PLC tombstone check defaults: runs daily, 2 req/s. Operators who
	// don't want the checker can set plcTombstoneCheckInterval to a
	// negative duration (e.g. "-1s") — cmd/labeler treats <=0 as
	// disabled. Zero would collide with "field absent" so we use the
	// negative-duration sentinel.
	if c.PLCTombstoneCheckInterval == 0 {
		c.PLCTombstoneCheckInterval = 24 * time.Hour
	}
	if c.PLCRequestDelay == 0 {
		c.PLCRequestDelay = 500 * time.Millisecond
	}
	// PDS record-recheck defaults mirror the PLC tombstone checker: daily
	// passes, gentle request pacing, negative-duration sentinel to disable
	// (zero would collide with "field absent").
	if c.PDSRecheckInterval == 0 {
		c.PDSRecheckInterval = 24 * time.Hour
	}
	if c.PDSRecheckRequestDelay == 0 {
		c.PDSRecheckRequestDelay = 500 * time.Millisecond
	}
}
