// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"fmt"
	"net/mail"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// Config reads EU IP-warming settings from the environment. NixOS supplies unit
// settings and a SOPS EnvironmentFile supplies the key path and recipients.
//
// Env var contract (all prefixed EUWARM_):
//
//	EUWARM_ENABLED        feature flag, default-off. "true"/"1" to arm.
//	EUWARM_DKIM_KEY_FILE  path to PKCS#8 RSA private key (PEM or base64-DER).
//	EUWARM_DKIM_DOMAIN    DKIM d= domain; must be an exact approved warmup domain.
//	EUWARM_ALLOWED_DOMAINS comma-separated exact sender domains for this
//	                      deployment. Required when warming is enabled.
//	EUWARM_DKIM_SELECTOR  DKIM selector, verbatim (warm1).
//	EUWARM_FROM           From / envelope-from; its domain must be approved.
//	EUWARM_REPLY_TO       optional monitored mailbox for operator replies.
//	                      Empty ⇒ no Reply-To header.
//	EUWARM_EHLO           EHLO transport hostname (mail.operator.example.com); this
//	                      is FCrDNS, not a From/DKIM sender domain.
//	EUWARM_RECIPIENTS     comma-separated operator inboxes; the Nth send goes to
//	                      list[(N-1) % len] round-robin (preferred over RECIPIENT).
//	EUWARM_RECIPIENT      single operator inbox (legacy; used when RECIPIENTS is
//	                      unset/empty). the operator inbox from the sops env.
//	EUWARM_STATE_DIR      dir holding the persistent last-sent + counter state.
//	EUWARM_EGRESS_IP      egress IP, recorded in the admin-visibility log line.
//	EUWARM_MIN_INTERVAL   minimum spacing between sends (default 8h).
//	EUWARM_START_DATE     historical start date; persisted idle/resume ramps take precedence.
//	EUWARM_DRY_RUN        build+sign+log but do NOT connect/send. Default off.
type Config struct {
	Enabled      bool
	DKIMKeyFile  string
	DKIMDomain   string
	DKIMSelector string
	// AllowedWarmupDomains is deployment-scoped. It is copied at config load
	// and matched exactly; customer enrollment never widens it.
	AllowedWarmupDomains []string
	From                 string
	// ReplyTo directs operator replies to a monitored mailbox when supplied.
	ReplyTo string
	EHLO    string
	// Recipients is the rotation list the warmer cycles through, one address per
	// send, indexed by the persisted total-send counter. It is always non-empty
	// once Validate() passes. Recipient (singular) is kept for back-compat with
	// the legacy single-address env and is the last element of the list when only
	// EUWARM_RECIPIENT is set.
	Recipients        []string
	Recipient         string
	RecipientOverride bool // true when EUWARM_RECIPIENTS overrode EUWARM_RECIPIENT
	StateDir          string
	EgressIP          string
	MinInterval       time.Duration
	StartDate         time.Time
	DryRun            bool
}

// LoadConfig reads EUWARM_* settings and applies defaults. run checks the
// enabled flag, validates the configuration, and loads the signing key.
func LoadConfig(getenv func(string) string) Config {
	c := Config{
		Enabled:      parseBool(getenv("EUWARM_ENABLED")),
		DKIMKeyFile:  getenv("EUWARM_DKIM_KEY_FILE"),
		DKIMDomain:   strings.TrimSpace(getenv("EUWARM_DKIM_DOMAIN")),
		DKIMSelector: strings.TrimSpace(getenv("EUWARM_DKIM_SELECTOR")),
		From:         strings.TrimSpace(getenv("EUWARM_FROM")),
		ReplyTo:      strings.TrimSpace(getenv("EUWARM_REPLY_TO")),
		EHLO:         strings.TrimSpace(getenv("EUWARM_EHLO")),
		Recipient:    strings.TrimSpace(getenv("EUWARM_RECIPIENT")),
		StateDir:     strings.TrimSpace(getenv("EUWARM_STATE_DIR")),
		EgressIP:     strings.TrimSpace(getenv("EUWARM_EGRESS_IP")),
		DryRun:       parseBool(getenv("EUWARM_DRY_RUN")),
	}
	c.AllowedWarmupDomains = relaystore.NormalizeWarmupSenderDomains(strings.Split(getenv("EUWARM_ALLOWED_DOMAINS"), ","))

	// The plural list takes precedence over the legacy single-recipient setting.
	plural := getenv("EUWARM_RECIPIENTS")
	if strings.TrimSpace(plural) != "" {
		c.Recipients = parseRecipients(plural)
		c.RecipientOverride = true
	} else if c.Recipient != "" {
		c.Recipients = []string{c.Recipient}
	}

	c.MinInterval = parseDuration(getenv("EUWARM_MIN_INTERVAL"), 8*time.Hour)
	if c.DKIMSelector == "" {
		c.DKIMSelector = "warm1"
	}
	if c.StateDir == "" {
		c.StateDir = "/var/lib/eu-warmer"
	}

	// StartDate (YYYY-MM-DD) drives the ramp. If absent or invalid, default to
	// today (UTC) for conservative day-1 volume rather than failing.
	if sd := strings.TrimSpace(getenv("EUWARM_START_DATE")); sd != "" {
		if t, err := time.Parse("2006-01-02", sd); err == nil {
			c.StartDate = t.UTC()
		}
	}
	if c.StartDate.IsZero() {
		c.StartDate = time.Now().UTC().Truncate(24 * time.Hour)
	}
	return c
}

// Validate checks required settings, exact sender-domain approval, and recipient
// syntax. run calls it only when enabled and checks the key file separately.
func (c Config) Validate() error {
	var missing []string
	if len(c.AllowedWarmupDomains) == 0 {
		missing = append(missing, "EUWARM_ALLOWED_DOMAINS")
	}
	if c.DKIMDomain == "" {
		missing = append(missing, "EUWARM_DKIM_DOMAIN")
	}
	if c.From == "" {
		missing = append(missing, "EUWARM_FROM")
	}
	if c.EHLO == "" {
		missing = append(missing, "EUWARM_EHLO")
	}
	// Recipient list is required when enabled. Name the preferred plural var so
	// the operator is steered to EUWARM_RECIPIENTS (the rotation list); the
	// legacy singular EUWARM_RECIPIENT still satisfies it as a one-element list.
	if len(c.Recipients) == 0 {
		missing = append(missing, "EUWARM_RECIPIENTS")
	}
	if c.DKIMKeyFile == "" {
		missing = append(missing, "EUWARM_DKIM_KEY_FILE")
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required config: %s", strings.Join(missing, ", "))
	}
	if !c.isAllowedWarmupDomain(c.DKIMDomain) {
		return fmt.Errorf("EUWARM_DKIM_DOMAIN %q is not an allowed warmup sender domain", c.DKIMDomain)
	}
	fromDomain, err := warmupAddressDomain(c.From)
	if err != nil {
		return fmt.Errorf("EUWARM_FROM is not a valid email address: %w", err)
	}
	if !c.isAllowedWarmupDomain(fromDomain) {
		return fmt.Errorf("EUWARM_FROM domain %q is not an allowed warmup sender domain", fromDomain)
	}
	if !strings.EqualFold(strings.TrimSpace(c.DKIMDomain), strings.TrimSpace(fromDomain)) {
		return fmt.Errorf("EUWARM_DKIM_DOMAIN %q must exactly match EUWARM_FROM domain %q", c.DKIMDomain, fromDomain)
	}
	// A present-but-malformed recipient list is a config error in the same
	// style (exit 2 from run), not a silent drop — the operator must fix it.
	if err := validateRecipients(c.Recipients); err != nil {
		return err
	}
	return nil
}

// isAllowedWarmupDomain is the deployment-scoped product boundary for sender
// identities used by the EU warmer. It is deliberately an exact match: a
// subdomain such as mail.example.com is not covered by example.com.
func (c Config) isAllowedWarmupDomain(domain string) bool {
	normalized := strings.ToLower(strings.TrimSpace(domain))
	for _, allowed := range c.AllowedWarmupDomains {
		if normalized == allowed {
			return true
		}
	}
	return false
}

func warmupAddressDomain(address string) (string, error) {
	parsed, err := mail.ParseAddress(address)
	if err != nil {
		return "", err
	}
	_, domain, ok := strings.Cut(parsed.Address, "@")
	if !ok || domain == "" {
		return "", fmt.Errorf("missing domain")
	}
	return domain, nil
}

func parseBool(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func parseDuration(s string, def time.Duration) time.Duration {
	s = strings.TrimSpace(s)
	if s == "" {
		return def
	}
	if d, err := time.ParseDuration(s); err == nil && d > 0 {
		return d
	}
	// Bare integer ⇒ hours, a friendlier knob for the ops env.
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return time.Duration(n) * time.Hour
	}
	return def
}

// parseRecipients trims a comma-separated list, drops empty entries, and
// preserves rotation order. validateRecipients checks syntax separately.
func parseRecipients(s string) []string {
	var out []string
	for _, raw := range strings.Split(s, ",") {
		addr := strings.TrimSpace(raw)
		if addr == "" {
			continue // drop empties (trailing comma, double comma, spaces)
		}
		out = append(out, addr)
	}
	return out
}

// validateRecipients requires one "@" and no spaces or tabs in each address.
func validateRecipients(list []string) error {
	for _, addr := range list {
		if strings.ContainsAny(addr, " \t") {
			return fmt.Errorf("EUWARM_RECIPIENTS entry %q contains whitespace", addr)
		}
		if strings.Count(addr, "@") != 1 {
			return fmt.Errorf("EUWARM_RECIPIENTS entry %q must contain exactly one @", addr)
		}
	}
	return nil
}

// recipientFor uses the persisted, one-based send counter to select
// list[(seq-1) % len(list)]. rotationIdx is the zero-based position for logging.
func recipientFor(list []string, seq int) (addr string, rotationIdx int) {
	if len(list) == 0 {
		return "", 0
	}
	if seq < 1 {
		seq = 1
	}
	rotationIdx = (seq - 1) % len(list)
	return list[rotationIdx], rotationIdx
}

// keyFileExists reports whether the DKIM key file is present and non-empty. A
// missing or empty key is the "send nothing" condition (sops secret not yet
// seeded), distinct from a parse error (corrupt key) which surfaces later.
func keyFileExists(path string) bool {
	if path == "" {
		return false
	}
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir() && fi.Size() > 0
}
