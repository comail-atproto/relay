// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// withStagingProbe replaces runtime probes and restores them with t.Cleanup.
func withStagingProbe(t *testing.T, hostnameOK, markerOK bool) {
	t.Helper()
	prevHost := stagingHostnameFn
	prevStat := stagingMarkerStatFn
	t.Cleanup(func() {
		stagingHostnameFn = prevHost
		stagingMarkerStatFn = prevStat
	})
	if hostnameOK {
		stagingHostnameFn = func() (string, error) { return defaultStagingHostname, nil }
	} else {
		stagingHostnameFn = func() (string, error) { return "example-production", nil }
	}
	if markerOK {
		stagingMarkerStatFn = func(string) error { return nil }
	} else {
		stagingMarkerStatFn = func(string) error { return os.ErrNotExist }
	}
}

func fakeStagingChecks(hostname string, markerPresent bool) stagingChecks {
	return stagingChecks{
		hostname: func() (string, error) { return hostname, nil },
		statFile: func(_ string) error {
			if markerPresent {
				return nil
			}
			return os.ErrNotExist
		},
	}
}

func stagingChecksWithHostnameErr(err error) stagingChecks {
	return stagingChecks{
		hostname: func() (string, error) { return "", err },
		statFile: func(_ string) error { return nil },
	}
}

func writeTempConfig(t *testing.T, body string) string {
	t.Helper()
	if !strings.Contains(body, `"accountsDatabasePath"`) {
		body = strings.Replace(body, "{", `{"accountsDatabasePath":"/tmp/accounts.sqlite",`, 1)
		body = strings.Replace(body, `,}`, `}`, 1)
	}
	return writeRawConfig(t, body)
}

func writeRawConfig(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "relay-config.json")
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	return p
}

func setLabelerEnv(t *testing.T) {
	t.Helper()
	t.Setenv("LABELER_URL", "https://labeler.example.test")
}

func TestLoadConfigRequiresAccountsDatabasePath(t *testing.T) {
	setLabelerEnv(t)
	for _, body := range []string{`{}`, `{"accountsDatabasePath":" "}`} {
		_, err := loadConfig(writeRawConfig(t, body))
		if err == nil || !strings.Contains(err.Error(), "accountsDatabasePath is required") {
			t.Fatalf("loadConfig(%s) error = %v, want accountsDatabasePath requirement", body, err)
		}
	}
}

func TestLoadConfig_AcceptsRetiredWebProxyURL(t *testing.T) {
	setLabelerEnv(t)
	if _, err := loadConfig(writeTempConfig(t, `{"webProxyURL":"http://127.0.0.1:8081"}`)); err != nil {
		t.Fatalf("current Infra configuration must remain accepted: %v", err)
	}
}

func TestLoadConfig_OperatorMailRecipientsEnv(t *testing.T) {
	setLabelerEnv(t)
	for _, tc := range []struct {
		name, value string
		wantError   bool
	}{
		{"unset", "", false},
		{"categories", `{"postmaster":"postmaster@example.org","abuse":"abuse@example.org","dmarc":"dmarc@example.org","tls-reports":"tls@example.org","fbl":"abuse@example.org","signups":"ops@example.org"}`, false},
		{"disabled category", `{"dmarc":""}`, false},
		{"malformed", `{`, true},
		{"null", `null`, true},
		{"unknown category", `{"typo":"ops@example.org"}`, true},
		{"invalid recipient", `{"dmarc":"invalid"}`, true},
		{"display name", `{"dmarc":"Reports <reports@example.org>"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("OPERATOR_MAIL_RECIPIENTS", tc.value)
			cfg, err := loadConfig(writeTempConfig(t, `{"operatorForwardTo":"fallback@example.org"}`))
			if tc.wantError {
				if err == nil || !strings.Contains(err.Error(), "OPERATOR_MAIL_RECIPIENTS") {
					t.Fatalf("expected environment validation error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := "fallback@example.org"
			if tc.name == "categories" {
				want = "dmarc@example.org"
			} else if tc.name == "disabled category" {
				want = ""
			}
			if got := cfg.OperatorMailRecipients.Recipient("dmarc", cfg.OperatorForwardTo); got != want {
				t.Fatalf("DMARC destination = %q, want %q", got, want)
			}
		})
	}
}

func TestLoadConfig_OperatorMailRecipientsStaysOutOfJSON(t *testing.T) {
	setLabelerEnv(t)
	_, err := loadConfig(writeTempConfig(t, `{"operatorMailRecipients":{"dmarc":"reports@example.org"}}`))
	if err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("recipient overrides must use the environment, got %v", err)
	}
}

func TestLoadConfig_OperatorIdentityAuthFields(t *testing.T) {
	setLabelerEnv(t)
	withStagingProbe(t, false, false)
	path := writeTempConfig(t, `{
		"labelerURL": "https://labeler.example.test",
		"operatorTailscaleLogins": ["member@example.com", "ops@example.com"],
		"trustedAdminProxyCIDR": "127.0.0.1/32",
		"adminLoopbackAddr": "127.0.0.1:8080"
	}`)

	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if got, want := len(cfg.OperatorTailscaleLogins), 2; got != want {
		t.Fatalf("OperatorTailscaleLogins len = %d, want %d", got, want)
	}
	if cfg.OperatorTailscaleLogins[0] != "member@example.com" {
		t.Errorf("OperatorTailscaleLogins[0] = %q, want member@example.com", cfg.OperatorTailscaleLogins[0])
	}
	if cfg.TrustedAdminProxyCIDR != "127.0.0.1/32" {
		t.Errorf("TrustedAdminProxyCIDR = %q, want 127.0.0.1/32", cfg.TrustedAdminProxyCIDR)
	}
	if cfg.AdminLoopbackAddr != "127.0.0.1:8080" {
		t.Errorf("AdminLoopbackAddr = %q, want 127.0.0.1:8080", cfg.AdminLoopbackAddr)
	}
}

func TestLoadConfig_RejectsUnknownEnvironment(t *testing.T) {
	path := writeTempConfig(t, `{
		"environment": "qa",
		"labelerURL": "https://labeler.example.test"
	}`)

	_, err := loadConfig(path)
	if err == nil {
		t.Fatal("expected error for unknown environment, got nil")
	}
	if !strings.Contains(err.Error(), "invalid environment") {
		t.Errorf("error should mention 'invalid environment'; got: %v", err)
	}
	if !strings.Contains(err.Error(), `"qa"`) {
		t.Errorf("error should echo the bad value; got: %v", err)
	}
}

func TestLoadConfig_AcceptsEmptyEnvironmentAsProd(t *testing.T) {
	setLabelerEnv(t)
	// Empty environment must report not-staging regardless of host shape.
	// Use the most-permissive probe (hostname+marker both green) to prove
	// factor 1 alone is sufficient to disable staging mode.
	withStagingProbe(t, true, true)
	path := writeTempConfig(t, `{
		"labelerURL": "https://labeler.example.test"
	}`)

	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Environment != "" {
		t.Errorf("expected empty Environment, got %q", cfg.Environment)
	}
	if cfg.IsStaging() {
		t.Error("empty Environment must not report as staging even with hostname+marker green")
	}
}

func TestLoadConfig_AcceptsStagingEnvironment(t *testing.T) {
	setLabelerEnv(t)
	withStagingProbe(t, true, true)
	path := writeTempConfig(t, `{
		"environment": "staging",
		"publicHTTPAddr": "127.0.0.1:8090",
		"labelerURL": "https://labeler.example.test"
	}`)

	cfg, err := loadConfigWithChecks(path, fakeStagingChecks(defaultStagingHostname, true))
	if err != nil {
		t.Fatalf("loadConfigWithChecks: %v", err)
	}
	if cfg.Environment != EnvironmentStaging {
		t.Errorf("expected Environment=%q, got %q", EnvironmentStaging, cfg.Environment)
	}
	if !cfg.IsStaging() {
		t.Error("staging Environment with hostname+marker satisfied must report as staging")
	}
	if cfg.StagingHostname != defaultStagingHostname {
		t.Errorf("StagingHostname default not applied: got %q", cfg.StagingHostname)
	}
	if cfg.StagingMarkerPath != defaultStagingMarkerPath {
		t.Errorf("StagingMarkerPath default not applied: got %q", cfg.StagingMarkerPath)
	}
}

func TestLoadConfig_MissingLabelerRequiresTrustedStaging(t *testing.T) {
	t.Setenv("LABELER_URL", "")
	path := writeTempConfig(t, `{"environment":"staging","publicHTTPAddr":"127.0.0.1:8090"}`)
	checks := fakeStagingChecks(defaultStagingHostname, true)
	withStagingProbe(t, true, true)
	cfg, err := loadConfigWithChecks(path, checks)
	if err != nil {
		t.Fatalf("load staging configuration without Labeler: %v", err)
	}
	if cfg.LabelerURL != "" {
		t.Fatal("staging configured a Labeler URL even though none was supplied")
	}

	for _, body := range []string{
		`{"environment":"production","publicHTTPAddr":"127.0.0.1:8090"}`,
		`{"publicHTTPAddr":"127.0.0.1:8090"}`,
	} {
		if _, err := loadConfigWithChecks(writeTempConfig(t, body), checks); err == nil || !strings.Contains(err.Error(), "labelerURL is required") {
			t.Fatalf("load production without Labeler: got %v, want labeler requirement", err)
		}
	}
}

func TestLoadConfig_StagingGate_HostnameMismatch_FailsClosed(t *testing.T) {
	setLabelerEnv(t)
	path := writeTempConfig(t, `{
		"environment": "staging",
		"publicHTTPAddr": "127.0.0.1:8090",
		"labelerURL": "https://labeler.example.test"
	}`)

	// Hostname says "example-production" (prod) but Environment="staging".
	// Must refuse to boot.
	_, err := loadConfigWithChecks(path, fakeStagingChecks("example-production", true))
	if err == nil {
		t.Fatal("expected hostname-mismatch error, got nil")
	}
	if !strings.Contains(err.Error(), "hostname mismatch") {
		t.Errorf("error should mention 'hostname mismatch'; got: %v", err)
	}
	if !strings.Contains(err.Error(), `"example-production"`) {
		t.Errorf("error should echo the actual hostname; got: %v", err)
	}
}

func TestLoadConfig_StagingGate_MarkerMissing_FailsClosed(t *testing.T) {
	setLabelerEnv(t)
	path := writeTempConfig(t, `{
		"environment": "staging",
		"publicHTTPAddr": "127.0.0.1:8090",
		"labelerURL": "https://labeler.example.test"
	}`)

	// A matching hostname alone is insufficient without the marker.
	_, err := loadConfigWithChecks(path, fakeStagingChecks(defaultStagingHostname, false))
	if err == nil {
		t.Fatal("expected marker-missing error, got nil")
	}
	if !strings.Contains(err.Error(), "marker file") {
		t.Errorf("error should mention 'marker file'; got: %v", err)
	}
	if !strings.Contains(err.Error(), defaultStagingMarkerPath) {
		t.Errorf("error should echo the marker path; got: %v", err)
	}
}

func TestLoadConfig_StagingGate_HostnameError_FailsClosed(t *testing.T) {
	setLabelerEnv(t)
	path := writeTempConfig(t, `{
		"environment": "staging",
		"publicHTTPAddr": "127.0.0.1:8090",
		"labelerURL": "https://labeler.example.test"
	}`)

	// Host lookup errors must reject staging startup.
	bogus := errors.New("setns: invalid argument")
	_, err := loadConfigWithChecks(path, stagingChecksWithHostnameErr(bogus))
	if err == nil {
		t.Fatal("expected hostname-read error to surface, got nil")
	}
	if !strings.Contains(err.Error(), "read hostname") {
		t.Errorf("error should mention 'read hostname'; got: %v", err)
	}
}

func TestLoadConfig_StagingGate_DoesNotApplyToProductionMode(t *testing.T) {
	setLabelerEnv(t)
	path := writeTempConfig(t, `{
		"environment": "production",
		"labelerURL": "https://labeler.example.test"
	}`)

	// Staging host checks must not restrict production startup.
	cfg, err := loadConfigWithChecks(path, fakeStagingChecks("anything-else", false))
	if err != nil {
		t.Fatalf("loadConfigWithChecks (prod path): %v", err)
	}
	if cfg.IsStaging() {
		t.Error("production must not report as staging regardless of host facts")
	}
}

func TestLoadConfig_StagingGate_RespectsCustomFields(t *testing.T) {
	setLabelerEnv(t)
	// Override both StagingHostname and StagingMarkerPath. Useful for
	// future deploys that want different naming, and verifies the
	// defaults code path doesn't silently override explicit config.
	path := writeTempConfig(t, `{
		"environment": "staging",
		"stagingHostname": "example-staging-eu",
		"stagingMarkerPath": "/run/example-staging-marker",
		"publicHTTPAddr": "127.0.0.1:8090",
		"labelerURL": "https://labeler.example.test"
	}`)

	cfg, err := loadConfigWithChecks(path, fakeStagingChecks("example-staging-eu", true))
	if err != nil {
		t.Fatalf("loadConfigWithChecks with custom fields: %v", err)
	}
	if cfg.StagingHostname != "example-staging-eu" {
		t.Errorf("custom StagingHostname dropped: got %q", cfg.StagingHostname)
	}
	if cfg.StagingMarkerPath != "/run/example-staging-marker" {
		t.Errorf("custom StagingMarkerPath dropped: got %q", cfg.StagingMarkerPath)
	}
}
func TestLoadConfig_AcceptsProductionEnvironment(t *testing.T) {
	setLabelerEnv(t)
	// Matching host probes cannot enable staging under production config.
	withStagingProbe(t, true, true)
	path := writeTempConfig(t, `{
		"environment": "production",
		"labelerURL": "https://labeler.example.test"
	}`)

	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Environment != EnvironmentProduction {
		t.Errorf("expected Environment=%q, got %q", EnvironmentProduction, cfg.Environment)
	}
	if cfg.IsStaging() {
		t.Error("production Environment must not report as staging")
	}
}

func TestLoadConfig_StagingGate_MissingPublicHTTPAddr_FailsClosed(t *testing.T) {
	setLabelerEnv(t)
	// Staging config that forgot to set publicHTTPAddr. The Serve
	// systemd unit cannot function without this; refuse to boot.
	path := writeTempConfig(t, `{
		"environment": "staging",
		"labelerURL": "https://labeler.example.test"
	}`)

	_, err := loadConfigWithChecks(path, fakeStagingChecks(defaultStagingHostname, true))
	if err == nil {
		t.Fatal("expected missing PublicHTTPAddr error, got nil")
	}
	if !strings.Contains(err.Error(), "PublicHTTPAddr is required") {
		t.Errorf("error should mention 'PublicHTTPAddr is required'; got: %v", err)
	}
}

func TestLoadConfig_StagingGate_PublicHTTPAddrMustBeLiteralLoopback(t *testing.T) {
	setLabelerEnv(t)
	path := writeTempConfig(t, `{
		"environment": "staging",
		"publicHTTPAddr": "0.0.0.0:8090",
		"labelerURL": "https://labeler.example.test"
	}`)

	_, err := loadConfigWithChecks(path, fakeStagingChecks(defaultStagingHostname, true))
	if err == nil {
		t.Fatal("expected wildcard PublicHTTPAddr to fail closed")
	}
	if !strings.Contains(err.Error(), "literal loopback") {
		t.Errorf("error should require a literal loopback address; got: %v", err)
	}
}

func TestLoadConfig_RejectsNetworkHTTPAddr_OutsideStaging(t *testing.T) {
	setLabelerEnv(t)
	// A network-facing plaintext listener remains forbidden.
	path := writeTempConfig(t, `{
		"environment": "production",
		"publicHTTPAddr": "0.0.0.0:8090",
		"labelerURL": "https://labeler.example.test"
	}`)

	_, err := loadConfig(path)
	if err == nil {
		t.Fatal("network-facing plaintext backend accepted")
	}
	if !strings.Contains(err.Error(), "literal loopback") {
		t.Errorf("error should mention 'literal loopback'; got: %v", err)
	}
}

func TestLoadConfig_RejectsNetworkHTTPAddr_WithEmptyEnvironment(t *testing.T) {
	setLabelerEnv(t)
	// The default production environment also refuses network plaintext.
	path := writeTempConfig(t, `{
		"publicHTTPAddr": "0.0.0.0:8090",
		"labelerURL": "https://labeler.example.test"
	}`)

	_, err := loadConfig(path)
	if err == nil {
		t.Fatal("network-facing plaintext backend accepted")
	}
	if !strings.Contains(err.Error(), "literal loopback") {
		t.Errorf("error should mention 'literal loopback'; got: %v", err)
	}
}

func TestLoadConfig_RejectsDualProductionPublicListeners(t *testing.T) {
	setLabelerEnv(t)
	path := writeTempConfig(t, `{
		"environment": "production",
		"publicAddr": ":443",
		"publicHTTPAddr": "127.0.0.1:8090",
		"labelerURL": "https://labeler.example.test"
	}`)
	if _, err := loadConfig(path); err == nil || !strings.Contains(err.Error(), "both public listeners") {
		t.Fatalf("dual public listeners must fail closed: %v", err)
	}
}

func TestIsStaging(t *testing.T) {
	cases := []struct {
		name       string
		env        string
		hostnameOK bool
		markerOK   bool
		want       bool
	}{
		{"all_three_green__staging", EnvironmentStaging, true, true, true},

		// env=staging, one factor missing
		{"env_staging__no_hostname__yes_marker", EnvironmentStaging, false, true, false},
		{"env_staging__yes_hostname__no_marker", EnvironmentStaging, true, false, false},
		{"env_staging__no_hostname__no_marker", EnvironmentStaging, false, false, false},

		// env=production, every host-shape combination
		{"env_prod__yes_hostname__yes_marker", EnvironmentProduction, true, true, false},
		{"env_prod__no_hostname__yes_marker", EnvironmentProduction, false, true, false},
		{"env_prod__yes_hostname__no_marker", EnvironmentProduction, true, false, false},
		{"env_prod__no_hostname__no_marker", EnvironmentProduction, false, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			withStagingProbe(t, tc.hostnameOK, tc.markerOK)
			cfg := &RelayConfig{Environment: tc.env}
			if got := cfg.IsStaging(); got != tc.want {
				t.Errorf("IsStaging(env=%q hostnameOK=%v markerOK=%v) = %v, want %v",
					tc.env, tc.hostnameOK, tc.markerOK, got, tc.want)
			}
		})
	}
}

func TestIsStaging_NilReceiver(t *testing.T) {
	withStagingProbe(t, true, true)
	var cfg *RelayConfig
	if cfg.IsStaging() {
		t.Error("nil *RelayConfig must report not-staging")
	}
}

func TestIsStaging_EmptyEnvironment(t *testing.T) {
	withStagingProbe(t, true, true)
	cfg := &RelayConfig{Environment: ""}
	if cfg.IsStaging() {
		t.Error("empty Environment must not report as staging even with hostname+marker green")
	}
}

func TestIsStaging_HostnameLookupFailure(t *testing.T) {
	t.Cleanup(func() {
		stagingHostnameFn = os.Hostname
		stagingMarkerStatFn = func(p string) error { _, err := os.Stat(p); return err }
	})
	stagingHostnameFn = func() (string, error) { return "", errors.New("no hostname") }
	stagingMarkerStatFn = func(string) error { return nil } // marker present
	cfg := &RelayConfig{Environment: EnvironmentStaging}
	if cfg.IsStaging() {
		t.Error("hostname lookup error must report not-staging (fail-closed)")
	}
}

func TestIsStaging_HostnameCaseInsensitive(t *testing.T) {
	t.Cleanup(func() {
		stagingHostnameFn = os.Hostname
		stagingMarkerStatFn = func(p string) error { _, err := os.Stat(p); return err }
	})
	stagingHostnameFn = func() (string, error) { return "EXAMPLE-STAGING", nil }
	stagingMarkerStatFn = func(string) error { return nil }
	cfg := &RelayConfig{Environment: EnvironmentStaging}
	if !cfg.IsStaging() {
		t.Error("uppercase 'STAGING' in hostname must satisfy factor 2")
	}
}

func TestProductionPublicHTTPBackendRequiresLiteralLoopback(t *testing.T) {
	setLabelerEnv(t)
	for _, address := range []string{"127.0.0.1:8090", "[::1]:8090"} {
		path := writeTempConfig(t, `{"environment":"production","publicHTTPAddr":"`+address+`","labelerURL":"https://labeler.example.test"}`)
		if _, err := loadConfig(path); err != nil {
			t.Fatalf("reviewed loopback backend refused: %v", err)
		}
	}
	for _, address := range []string{"0.0.0.0:8090", "[::]:8090", "192.0.2.1:8090", "localhost:8090", "127.0.0.1:0"} {
		path := writeTempConfig(t, `{"environment":"production","publicHTTPAddr":"`+address+`","labelerURL":"https://labeler.example.test"}`)
		if _, err := loadConfig(path); err == nil {
			t.Fatal("nonliteral/private plaintext surface accepted", address)
		}
	}
}

func TestLoadConfigKafkaCredentials(t *testing.T) {
	setLabelerEnv(t)
	passwordFile := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(passwordFile, []byte("test-secret\n"), 0600); err != nil {
		t.Fatal(err)
	}
	emptyFile := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(emptyFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, config           string
		envUser, envFile       *string
		wantUser, wantPassword string
		wantErr                bool
	}{
		{name: "absent", config: `{}`},
		{name: "file", config: fmt.Sprintf(`{"kafkaUsername":"file-user","kafkaPasswordFile":%q}`, passwordFile), wantUser: "file-user", wantPassword: "test-secret"},
		{name: "missing file", config: `{"kafkaUsername":"file-user"}`, wantErr: true},
		{name: "explicit empty", config: `{"kafkaUsername":"","kafkaPasswordFile":""}`, wantErr: true},
		{name: "null", config: `{"kafkaUsername":null,"kafkaPasswordFile":null}`, wantErr: true},
		{name: "NUL username", config: fmt.Sprintf(`{"kafkaUsername":"user\u0000x","kafkaPasswordFile":%q}`, passwordFile), wantErr: true},
		{name: "missing credential file", config: `{"kafkaUsername":"user","kafkaPasswordFile":"/missing/secret"}`, wantErr: true},
		{name: "empty credential file", config: fmt.Sprintf(`{"kafkaUsername":"user","kafkaPasswordFile":%q}`, emptyFile), wantErr: true},
		{name: "environment", config: `{}`, envUser: strPtr("env-user"), envFile: &passwordFile, wantUser: "env-user", wantPassword: "test-secret"},
		{name: "empty environment override", config: fmt.Sprintf(`{"kafkaUsername":"file-user","kafkaPasswordFile":%q}`, passwordFile), envUser: strPtr(""), wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.envUser != nil {
				t.Setenv("RELAY_KAFKA_USERNAME", *tc.envUser)
			}
			if tc.envFile != nil {
				t.Setenv("RELAY_KAFKA_PASSWORD_FILE", *tc.envFile)
			}
			cfg, err := loadConfig(writeTempConfig(t, tc.config))
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected invalid Kafka credentials to fail")
				}
				if strings.Contains(err.Error(), "test-secret") {
					t.Fatal("error exposed a password")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.KafkaUsername != tc.wantUser || cfg.kafkaPassword != tc.wantPassword {
				t.Fatal("Kafka credentials differ from configuration")
			}
		})
	}
}

func strPtr(s string) *string { return &s }
