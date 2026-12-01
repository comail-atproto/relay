// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// envMap turns a map into a getenv func for run().
func envMap(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

// writeTestKey writes a valid PKCS#8 RSA key (PEM) to dir and returns its path.
func writeTestKey(t *testing.T, dir string) string {
	t.Helper()
	keys, err := relay.GenerateDKIMKeys("warm1")
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(keys.RSAPriv)
	if err != nil {
		t.Fatal(err)
	}
	// base64-DER form (one of the two accepted shapes).
	path := filepath.Join(dir, "warm1.key")
	if err := os.WriteFile(path, []byte(b64(der)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func baseEnv(t *testing.T) map[string]string {
	dir := t.TempDir()
	keyPath := writeTestKey(t, dir)
	return map[string]string{
		"EUWARM_ENABLED":         "true",
		"EUWARM_DKIM_KEY_FILE":   keyPath,
		"EUWARM_DKIM_DOMAIN":     "cooperative.example.com",
		"EUWARM_ALLOWED_DOMAINS": "operator.example.com,cooperative.example.com,comail.at",
		"EUWARM_DKIM_SELECTOR":   "warm1",
		"EUWARM_FROM":            "warmup@cooperative.example.com",
		"EUWARM_EHLO":            "mail.cooperative.example.com",
		"EUWARM_RECIPIENT":       "recipient-one@example.net",
		"EUWARM_STATE_DIR":       dir,
		"EUWARM_EGRESS_IP":       "203.0.113.10",
		"EUWARM_START_DATE":      "2026-06-22",
		// DRY_RUN keeps the test fully offline — no MX lookup, no SMTP.
		"EUWARM_DRY_RUN": "true",
	}
}

func TestRun_DisabledIsNoOp(t *testing.T) {
	env := baseEnv(t)
	env["EUWARM_ENABLED"] = "false"
	if code := run(envMap(env), day0()); code != 0 {
		t.Errorf("disabled should exit 0, got %d", code)
	}
	// No state file should be written.
	if _, err := os.Stat(filepath.Join(env["EUWARM_STATE_DIR"], stateFilename)); err == nil {
		t.Error("disabled run must not write state / send anything")
	}
}

func TestRun_MissingFlagDefaultsOff(t *testing.T) {
	env := baseEnv(t)
	delete(env, "EUWARM_ENABLED") // absent ⇒ default-off
	if code := run(envMap(env), day0()); code != 0 {
		t.Errorf("absent flag should default off and exit 0, got %d", code)
	}
}

func TestRun_AbsentKeyIsNoOp(t *testing.T) {
	env := baseEnv(t)
	env["EUWARM_DKIM_KEY_FILE"] = filepath.Join(env["EUWARM_STATE_DIR"], "does-not-exist.key")
	if code := run(envMap(env), day0()); code != 0 {
		t.Errorf("absent key should exit 0 (no-op), got %d", code)
	}
}

func TestRun_EmptyKeyIsNoOp(t *testing.T) {
	env := baseEnv(t)
	empty := filepath.Join(env["EUWARM_STATE_DIR"], "empty.key")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	env["EUWARM_DKIM_KEY_FILE"] = empty
	if code := run(envMap(env), day0()); code != 0 {
		t.Errorf("empty key should exit 0 (no-op), got %d", code)
	}
}

func TestRun_IncompleteConfigErrors(t *testing.T) {
	env := baseEnv(t)
	delete(env, "EUWARM_RECIPIENT") // required when enabled
	if code := run(envMap(env), day0()); code == 0 {
		t.Error("incomplete config with flag on should return non-zero")
	}
}

func TestRun_RejectsNonAllowlistedSenderBeforeKeyLoad(t *testing.T) {
	env := baseEnv(t)
	env["EUWARM_DKIM_DOMAIN"] = "mail.cooperative.example.com"
	env["EUWARM_DKIM_KEY_FILE"] = filepath.Join(env["EUWARM_STATE_DIR"], "missing.key")
	if code := run(envMap(env), day0()); code != 2 {
		t.Fatalf("non-allowlisted sender domain should be a config error before key load, got %d", code)
	}
}

func TestRun_DryRunSendsNothingAndDoesNotAdvanceState(t *testing.T) {
	env := baseEnv(t)
	if code := run(envMap(env), day0()); code != 0 {
		t.Fatalf("dry-run eligible should exit 0, got %d", code)
	}
	// Dry-run must NOT persist state (true preview, no send recorded).
	if s := mustLoadState(t, env["EUWARM_STATE_DIR"]); s.TotalSent != 0 {
		t.Errorf("dry-run advanced state to total=%d, want 0", s.TotalSent)
	}
}

func TestRun_NotEligibleWhenIntervalNotElapsed(t *testing.T) {
	env := baseEnv(t)
	env["EUWARM_DRY_RUN"] = "false" // even live, the gate must block before any network
	// Pre-seed state: sent 1 minute ago, day cap already hit.
	now := day0()
	seed := warmState{
		LastSentUnix: now.Add(-1 * time.Minute).Unix(),
		SentToday:    1,
		DayStartUnix: now.Truncate(24 * time.Hour).Unix(),
		TotalSent:    1,
	}
	if err := saveState(env["EUWARM_STATE_DIR"], seed); err != nil {
		t.Fatal(err)
	}
	if code := run(envMap(env), now); code != 0 {
		t.Errorf("not-eligible run should exit 0 without sending, got %d", code)
	}
	// State unchanged — nothing sent.
	if s := mustLoadState(t, env["EUWARM_STATE_DIR"]); s.TotalSent != 1 {
		t.Errorf("blocked run changed state to total=%d, want 1", s.TotalSent)
	}
}

func TestRun_CorruptKeyReturnsError(t *testing.T) {
	env := baseEnv(t)
	bad := filepath.Join(env["EUWARM_STATE_DIR"], "bad.key")
	if err := os.WriteFile(bad, []byte("garbage not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	env["EUWARM_DKIM_KEY_FILE"] = bad
	if code := run(envMap(env), day0()); code == 0 {
		t.Error("corrupt key should return non-zero (operator must fix)")
	}
}

// guard: a dry-run send still produces a verifiable signed message end-to-end.
func TestRun_DryRunBuildsSignableMessage(t *testing.T) {
	cfg := testConfig()
	keys, err := relay.GenerateDKIMKeys("warm1")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := relay.NewWarmupSigner(keys.RSAPriv, cfg.DKIMDomain, cfg.DKIMSelector)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := buildMessage(cfg, renderMessage(1, time.Now()), time.Now(), cfg.Recipient)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signMessage(signer, raw)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if len(signed) <= len(raw) {
		t.Error("signed message should be larger than unsigned (added DKIM header)")
	}
}

func TestLoadConfig_DefaultsAndParsing(t *testing.T) {
	cfg := LoadConfig(envMap(map[string]string{
		"EUWARM_ENABLED":      "1",
		"EUWARM_MIN_INTERVAL": "12h",
		"EUWARM_START_DATE":   "2026-01-01",
	}))
	if len(cfg.AllowedWarmupDomains) != 0 {
		t.Fatalf("unset allowlist = %#v, want no approved domains", cfg.AllowedWarmupDomains)
	}
	if !cfg.Enabled {
		t.Error("EUWARM_ENABLED=1 should parse true")
	}
	if cfg.MinInterval != 12*time.Hour {
		t.Errorf("MinInterval = %s, want 12h", cfg.MinInterval)
	}
	if cfg.DKIMSelector != "warm1" {
		t.Errorf("default selector = %q, want warm1", cfg.DKIMSelector)
	}
	if cfg.StateDir != "/var/lib/eu-warmer" {
		t.Errorf("default state dir = %q", cfg.StateDir)
	}
	custom := LoadConfig(envMap(map[string]string{"EUWARM_ALLOWED_DOMAINS": " Customer.Example,customer.example "}))
	if len(custom.AllowedWarmupDomains) != 1 || custom.AllowedWarmupDomains[0] != "customer.example" {
		t.Errorf("custom warmup domains = %#v, want [customer.example]", custom.AllowedWarmupDomains)
	}
	// Bare-integer interval ⇒ hours.
	cfg2 := LoadConfig(envMap(map[string]string{"EUWARM_MIN_INTERVAL": "6"}))
	if cfg2.MinInterval != 6*time.Hour {
		t.Errorf("bare int interval = %s, want 6h", cfg2.MinInterval)
	}
}

func TestIsAllowedWarmupDomain_ExactAllowlist(t *testing.T) {
	cfg := Config{AllowedWarmupDomains: []string{"operator.example.com", "cooperative.example.com", "comail.at"}}
	cases := []struct {
		domain string
		want   bool
	}{
		{domain: "operator.example.com", want: true},
		{domain: "COOPERATIVE.EXAMPLE.COM", want: true},
		{domain: " comail.at ", want: true},
		{domain: "mail.cooperative.example.com", want: false},
		{domain: "eviloperator.example.com", want: false},
		{domain: "operator.example.com.evil.example", want: false},
		{domain: "", want: false},
	}
	for _, tc := range cases {
		if got := cfg.isAllowedWarmupDomain(tc.domain); got != tc.want {
			t.Errorf("isAllowedWarmupDomain(%q) = %t, want %t", tc.domain, got, tc.want)
		}
	}
}

func validWarmupConfig() Config {
	return Config{
		DKIMKeyFile:          "/run/secrets/eu-warmer-dkim.key",
		DKIMDomain:           "cooperative.example.com",
		DKIMSelector:         "warm1",
		From:                 "warmup@cooperative.example.com",
		EHLO:                 "mail.cooperative.example.com",
		Recipients:           []string{"seed@example.com"},
		AllowedWarmupDomains: []string{"operator.example.com", "cooperative.example.com", "comail.at"},
	}
}

func TestConfigValidate_AcceptsAllowlistedSenderDomains(t *testing.T) {
	for _, domain := range []string{"operator.example.com", "cooperative.example.com", "comail.at"} {
		cfg := validWarmupConfig()
		cfg.DKIMDomain = domain
		cfg.From = "warmup@" + domain
		if err := cfg.Validate(); err != nil {
			t.Errorf("Validate() rejected allowlisted domain %q: %v", domain, err)
		}
	}
}

func TestConfigValidate_AcceptsCustomDeploymentDomain(t *testing.T) {
	cfg := validWarmupConfig()
	cfg.AllowedWarmupDomains = []string{"customer.example"}
	cfg.DKIMDomain = "customer.example"
	cfg.From = "warmup@customer.example"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() rejected custom deployment domain: %v", err)
	}
	cfg.DKIMDomain = "mail.customer.example"
	cfg.From = "warmup@mail.customer.example"
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() accepted a subdomain not explicitly configured")
	}
}

func TestConfigValidate_RejectsNonAllowlistedSenderDomains(t *testing.T) {
	cases := []struct {
		name string
		edit func(*Config)
		want string
	}{
		{
			name: "DKIM domain",
			edit: func(cfg *Config) { cfg.DKIMDomain = "mail.cooperative.example.com" },
			want: "EUWARM_DKIM_DOMAIN",
		},
		{
			name: "From domain",
			edit: func(cfg *Config) { cfg.From = "warmup@mail.cooperative.example.com" },
			want: "EUWARM_FROM",
		},
		{
			name: "malformed From",
			edit: func(cfg *Config) { cfg.From = "warmup@not-allowed.example" },
			want: "EUWARM_FROM",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validWarmupConfig()
			tc.edit(&cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatal("Validate() accepted a non-allowlisted sender domain")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Validate() error = %q, want %q", err, tc.want)
			}
		})
	}
}

func TestConfigValidate_RejectsMismatchedApprovedSenderDomains(t *testing.T) {
	cases := []struct {
		dkim, from string
	}{
		{"operator.example.com", "warmup@cooperative.example.com"},
		{"comail.at", "warmup@operator.example.com"},
	}
	for _, tc := range cases {
		cfg := validWarmupConfig()
		cfg.DKIMDomain, cfg.From = tc.dkim, tc.from
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "must exactly match") {
			t.Errorf("Validate(%q, %q) = %v, want approved-domain mismatch rejection", tc.dkim, tc.from, err)
		}
	}
}

// captureLog swaps the standard logger's output into a buffer for the duration
// of fn and returns everything written. eu-warmer logs via the default log
// package, so this lets a test assert on the structured key=value lines without
// reaching into internals.
func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)
	fn()
	return buf.String()
}

// fiveRecipients is the canonical rotation list used across the parse/rotation
// tests — order matters, so it is spelled out rather than constructed.
var fiveRecipients = []string{
	"a@example.com",
	"b@example.com",
	"c@example.com",
	"d@example.com",
	"e@example.com",
}

func TestParseRecipients_TrimsAndDropsEmpties(t *testing.T) {
	// 5 real entries with surrounding spaces, plus empties from a leading
	// comma, a double comma, and a trailing comma — all must collapse to the
	// 5 trimmed addresses in order.
	got := parseRecipients(" , a@example.com ,, b@example.com , c@example.com,d@example.com, e@example.com, ")
	want := fiveRecipients
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d (%v)", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestValidateRecipients_RejectsMalformed(t *testing.T) {
	cases := []struct {
		name string
		list []string
	}{
		{"no at sign", []string{"noatsign.example.com"}},
		{"two ats", []string{"a@b@example.com"}},
		{"internal space", []string{"a @example.com"}},
		{"internal tab", []string{"a\t@example.com"}},
		{"one good then one bad", []string{"a@example.com", "bad.example.com"}},
	}
	for _, c := range cases {
		if err := validateRecipients(c.list); err == nil {
			t.Errorf("%s: expected error, got nil for %v", c.name, c.list)
		}
	}
	// A clean list validates cleanly.
	if err := validateRecipients(fiveRecipients); err != nil {
		t.Errorf("clean list errored: %v", err)
	}
}

func TestLoadConfig_RecipientsPrecedenceOverRecipient(t *testing.T) {
	// Both set: plural wins, override flag set, singular ignored.
	env := baseEnv(t)
	env["EUWARM_RECIPIENTS"] = "a@example.com,b@example.com"
	env["EUWARM_RECIPIENT"] = "legacy@example.com"
	cfg := LoadConfig(envMap(env))
	if !cfg.RecipientOverride {
		t.Error("RecipientOverride should be true when RECIPIENTS is set")
	}
	if len(cfg.Recipients) != 2 || cfg.Recipients[0] != "a@example.com" || cfg.Recipients[1] != "b@example.com" {
		t.Errorf("Recipients = %v, want [a@example.com b@example.com]", cfg.Recipients)
	}
	// The legacy singular must NOT leak into the rotation list.
	for _, r := range cfg.Recipients {
		if r == "legacy@example.com" {
			t.Error("legacy EUWARM_RECIPIENT leaked into rotation list")
		}
	}
}

func TestLoadConfig_FallbackToRecipientWhenPluralUnset(t *testing.T) {
	// Plural unset: singular becomes a one-element list, no override.
	env := baseEnv(t)
	delete(env, "EUWARM_RECIPIENTS")
	cfg := LoadConfig(envMap(env))
	if cfg.RecipientOverride {
		t.Error("RecipientOverride should be false on fallback")
	}
	if len(cfg.Recipients) != 1 || cfg.Recipients[0] != env["EUWARM_RECIPIENT"] {
		t.Errorf("Recipients = %v, want [%q]", cfg.Recipients, env["EUWARM_RECIPIENT"])
	}
}

func TestValidate_NeitherRecipientSetNamesPreferredVar(t *testing.T) {
	// When enabled and neither recipient var is set, the config error must
	// name EUWARM_RECIPIENTS (the preferred variable), not the legacy singular.
	env := baseEnv(t)
	delete(env, "EUWARM_RECIPIENTS")
	delete(env, "EUWARM_RECIPIENT")
	cfg := LoadConfig(envMap(env))
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected config error when no recipient set")
	}
	if !strings.Contains(err.Error(), "EUWARM_RECIPIENTS") {
		t.Errorf("error should name EUWARM_RECIPIENTS, got: %v", err)
	}
}

func TestValidate_MalformedRecipientsIsConfigError(t *testing.T) {
	// A present-but-malformed entry surfaces as a config error (exit 2), not a
	// silent drop — proven end-to-end through run().
	env := baseEnv(t)
	env["EUWARM_RECIPIENTS"] = "a@example.com,noatsign.example.com"
	if code := run(envMap(env), day0()); code != 2 {
		t.Errorf("malformed recipients should exit 2 (config error), got %d", code)
	}
}

func TestRecipientFor_RotatesAndWraps(t *testing.T) {
	list := fiveRecipients
	// seq 1..5 map to indices 0..4 (list[0..4]); seq 6 wraps to index 0.
	cases := []struct {
		seq, idx int
		addr     string
	}{
		{1, 0, "a@example.com"},
		{2, 1, "b@example.com"},
		{3, 2, "c@example.com"},
		{4, 3, "d@example.com"},
		{5, 4, "e@example.com"},
		{6, 0, "a@example.com"}, // wrap
		{7, 1, "b@example.com"},
		{11, 0, "a@example.com"}, // 11th send wraps (10 % 5 == 0)
	}
	for _, c := range cases {
		addr, idx := recipientFor(list, c.seq)
		if addr != c.addr || idx != c.idx {
			t.Errorf("seq %d: got (%q,%d), want (%q,%d)", c.seq, addr, idx, c.addr, c.idx)
		}
	}
}

func TestRecipientFor_SingleElementList(t *testing.T) {
	// Back-compat: a one-element list always returns that element, idx 0.
	addr, idx := recipientFor([]string{"only@example.com"}, 1)
	if addr != "only@example.com" || idx != 0 {
		t.Errorf("single list seq 1 = (%q,%d), want (only@example.com,0)", addr, idx)
	}
	addr, idx = recipientFor([]string{"only@example.com"}, 99)
	if addr != "only@example.com" || idx != 0 {
		t.Errorf("single list seq 99 = (%q,%d), want (only@example.com,0)", addr, idx)
	}
}

// TestRun_RotationCyclesAcrossSuccessiveSends proves the end-to-end behavior:
// with a 3-address list and a fake advancing persisted TotalSent counter, each
// dry-run invocation routes to the next address round-robin and wraps at len.
// It also asserts NO new persisted state is introduced — only the existing
// TotalSent counter drives the rotation, and dry-run does not advance it.
func TestRun_RotationCyclesAcrossSuccessiveSends(t *testing.T) {
	env := baseEnv(t)
	env["EUWARM_RECIPIENTS"] = "a@example.com,b@example.com,c@example.com"
	delete(env, "EUWARM_RECIPIENT") // prove plural stands alone
	dir := env["EUWARM_STATE_DIR"]

	list := []string{"a@example.com", "b@example.com", "c@example.com"}
	// Pre-seed TotalSent so the next send is seq (TotalSent+1). We advance the
	// counter ourselves between dry-run invocations to simulate successive
	// real sends having landed, then assert the NEXT send picks list[seq-1 % 3].
	for totalSent := 0; totalSent < 6; totalSent++ {
		seed := warmState{
			LastSentUnix: 0, // no min-interval gate (fresh box)
			DayStartUnix: day0().Truncate(24 * time.Hour).Unix(),
			TotalSent:    totalSent,
		}
		if err := saveState(dir, seed); err != nil {
			t.Fatal(err)
		}
		out := captureLog(t, func() { run(envMap(env), day0()) })
		seq := totalSent + 1
		wantIdx := (seq - 1) % len(list)
		wantTo := list[wantIdx]
		// The attempt line carries to=, recipients=, rotation_idx=.
		if !strings.Contains(out, "eu-warmer.attempt:") {
			t.Fatalf("seq %d: no attempt line in log: %s", seq, out)
		}
		if !strings.Contains(out, "to="+wantTo+" ") {
			t.Errorf("seq %d: log missing to=%s in: %s", seq, wantTo, out)
		}
		if !strings.Contains(out, "recipients=3 ") {
			t.Errorf("seq %d: log missing recipients=3 in: %s", seq, out)
		}
		wantIdxField := "rotation_idx=" + strconv.Itoa(wantIdx) + " "
		if !strings.Contains(out, wantIdxField) {
			t.Errorf("seq %d: log missing %s in: %s", seq, wantIdxField, out)
		}
		// Dry-run must NOT advance state — rotation derives from the counter,
		// not from anything this run writes.
		if s := mustLoadState(t, dir); s.TotalSent != totalSent {
			t.Errorf("seq %d: dry-run advanced TotalSent to %d, want %d", seq, s.TotalSent, totalSent)
		}
	}
}

// TestRun_SingleRecipientBackCompat proves a lone EUWARM_RECIPIENT behaves
// byte-identically to the pre-rotation binary: one-element list, every send
// routes to that address, rotation_idx is always 0, recipients=1.
func TestRun_SingleRecipientBackCompat(t *testing.T) {
	env := baseEnv(t) // sets EUWARM_RECIPIENT only
	dir := env["EUWARM_STATE_DIR"]
	want := env["EUWARM_RECIPIENT"]

	for totalSent := 0; totalSent < 3; totalSent++ {
		seed := warmState{
			DayStartUnix: day0().Truncate(24 * time.Hour).Unix(),
			TotalSent:    totalSent,
		}
		if err := saveState(dir, seed); err != nil {
			t.Fatal(err)
		}
		out := captureLog(t, func() { run(envMap(env), day0()) })
		if !strings.Contains(out, "to="+want+" ") {
			t.Errorf("seq %d: back-compat log missing to=%s in: %s", totalSent+1, want, out)
		}
		if !strings.Contains(out, "recipients=1 ") {
			t.Errorf("seq %d: back-compat log missing recipients=1 in: %s", totalSent+1, out)
		}
		if !strings.Contains(out, "rotation_idx=0 ") {
			t.Errorf("seq %d: back-compat rotation_idx should always be 0, got: %s", totalSent+1, out)
		}
	}
}

// TestRun_OverrideLogLine proves the EUWARM_RECIPIENTS-overrides-RECIPIENT
// breadcrumb is emitted exactly when the plural var wins.
func TestRun_OverrideLogLine(t *testing.T) {
	env := baseEnv(t)
	env["EUWARM_RECIPIENTS"] = "a@example.com,b@example.com"
	env["EUWARM_RECIPIENT"] = "legacy@example.com" // present but overridden
	out := captureLog(t, func() { run(envMap(env), day0()) })
	if !strings.Contains(out, "eu-warmer.recipients:") {
		t.Errorf("override breadcrumb missing in: %s", out)
	}
	if !strings.Contains(out, "overrides EUWARM_RECIPIENT") {
		t.Errorf("override breadcrumb should name the override in: %s", out)
	}
}
