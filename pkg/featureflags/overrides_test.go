// SPDX-License-Identifier: AGPL-3.0-or-later

package featureflags

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/open-feature/go-sdk/openfeature"
)

func boolPtr(b bool) *bool { return &b }
func intPtr(i int) *int    { return &i }

// withDynamicTestFlag adds an isolated dynamic flag and restores the registry
// on cleanup. These tests mutate global state and must not run in parallel.
func withDynamicTestFlag(t *testing.T, key string) {
	t.Helper()
	orig := Registry
	Registry = append(append([]Flag{}, orig...), Flag{
		Key: key, EnvVar: EnvPrefix + "TEST_DYN", Description: "test", Binaries: []Binary{BinaryRelay}, Dynamic: true,
	})
	t.Cleanup(func() { Registry = orig })
}

func TestParseOverrides_DropsNonDynamicAndUnknown(t *testing.T) {
	withDynamicTestFlag(t, "test_dyn")
	doc := `{
		"test_dyn":      {"value": true},
		"test_dynamic":    {"rollout": 50},
		"bogus_unknown": {"value": true}
	}`
	ov, err := ParseOverrides([]byte(doc))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if _, ok := ov.get("test_dyn", time.Now()); !ok {
		t.Error("test_dyn (Dynamic) should be kept")
	}
	if _, ok := ov.byKey["test_dynamic"]; !ok {
		t.Error("test_dynamic is Dynamic; should be kept")
	}
	if _, ok := ov.byKey["bogus_unknown"]; ok {
		t.Error("unknown flag should be dropped")
	}
}

func TestRegistry_DynamicFixtureAcceptsOverrides(t *testing.T) {
	if !IsDynamic(testDynamicFlag) {
		t.Error("test_dynamic should be Dynamic")
	}
	// Retired flags cannot receive live overrides.
	if IsDynamic("oauth_encryption") {
		t.Error("oauth_encryption is retired and must not be Dynamic")
	}
}

func TestParseOverrides_RejectsUnknownFields(t *testing.T) {
	withDynamicTestFlag(t, "test_dyn")
	// "rollouts" is a typo for "rollout" — must fail loudly, not silently no-op.
	if _, err := ParseOverrides([]byte(`{"test_dyn":{"rollouts":50}}`)); err == nil {
		t.Error("expected error for unknown field in override object")
	}
}

func TestParseOverrides_ClampsRollout(t *testing.T) {
	withDynamicTestFlag(t, "test_dyn")
	ov, err := ParseOverrides([]byte(`{"test_dyn":{"rollout":150}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := ov.byKey["test_dyn"]; got.Rollout == nil || *got.Rollout != 100 {
		t.Errorf("rollout = %v, want clamped 100", got.Rollout)
	}
}

func TestLoadOverridesFile_MissingIsEmptyNoError(t *testing.T) {
	ov, err := LoadOverridesFile(filepath.Join(t.TempDir(), "does-not-exist.json"))
	if err != nil {
		t.Fatalf("missing file should not error: %v", err)
	}
	if ov.Len() != 0 {
		t.Errorf("missing file should yield empty overrides, got %d", ov.Len())
	}
}

func TestLoadOverridesFile_MalformedErrors(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(p, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOverridesFile(p); err == nil {
		t.Error("malformed file should error (so caller keeps last-good)")
	}
}

// Provider overlay mechanics — constructed directly (no global, no filter).

func TestProvider_Override_EnvBoolWins(t *testing.T) {
	p := NewEnvProvider(Features{"f": false}) // explicit env false
	p.SetOverrides(&Overrides{byKey: map[string]Override{"f": {Value: boolPtr(true)}}})
	// Explicit env bool is the hard kill switch — override must NOT win.
	got := p.BooleanEvaluation(context.Background(), "f", false, nil)
	if got.Value || got.Reason != openfeature.StaticReason {
		t.Errorf("env false vs override true: value=%v reason=%q, want false/STATIC", got.Value, got.Reason)
	}
}

func TestProvider_Override_ValueAppliesWhenEnvUnset(t *testing.T) {
	p := NewEnvProvider(nil) // env unset
	p.SetOverrides(&Overrides{byKey: map[string]Override{"f": {Value: boolPtr(true)}}})
	if got := p.BooleanEvaluation(context.Background(), "f", false, nil); !got.Value {
		t.Error("override value=true should apply when env unset")
	}
}

func TestProvider_Override_RolloutAndAllowlist(t *testing.T) {
	ctx := context.Background()
	p := NewEnvProvider(nil)
	p.SetOverrides(&Overrides{byKey: map[string]Override{
		"f": {Rollout: intPtr(100), DIDs: []string{"did:plc:pin"}},
	}})
	if got := p.BooleanEvaluation(ctx, "f", false, ctxWith("did:plc:pin")); !got.Value || got.Reason != openfeature.TargetingMatchReason {
		t.Errorf("allowlisted via override: value=%v reason=%q, want true/TARGETING_MATCH", got.Value, got.Reason)
	}
	if got := p.BooleanEvaluation(ctx, "f", false, ctxWith("did:plc:other")); !got.Value || got.Reason != openfeature.SplitReason {
		t.Errorf("rollout 100 via override: value=%v reason=%q, want true/SPLIT", got.Value, got.Reason)
	}
}

func TestProvider_Override_ExpiredIgnored(t *testing.T) {
	p := NewEnvProvider(nil)
	p.SetOverrides(&Overrides{byKey: map[string]Override{
		"f": {Value: boolPtr(true), ExpiresAt: time.Now().Add(-time.Minute)},
	}})
	// Expired override must be ignored -> falls through to default (false).
	if got := p.BooleanEvaluation(context.Background(), "f", false, nil); got.Value || got.Reason != openfeature.DefaultReason {
		t.Errorf("expired override: value=%v reason=%q, want false/DEFAULT", got.Value, got.Reason)
	}
}

func TestProvider_ExpiredOverrideFallsThroughToEnvAllowlist(t *testing.T) {
	ctx := context.Background()
	const op = "did:plc:operator"
	// Env targeting allowlist (the ATMOS_FEATURE_<NAME>_DIDS pin): plain bool
	// unset, so the flag is Dynamic and an override can still layer on top.
	p := NewEnvProviderWithTargeting(nil, map[string]Targeting{
		"inbox": {Allowlist: []string{op}},
	})
	// An expired override must fall back to environment targeting.
	p.SetOverrides(&Overrides{byKey: map[string]Override{
		"inbox": {DIDs: []string{op}, ExpiresAt: time.Now().Add(-time.Minute)},
	}})

	got := p.BooleanEvaluation(ctx, "inbox", false, ctxWith(op))
	if !got.Value || got.Reason != openfeature.TargetingMatchReason {
		t.Fatalf("expired override + env allowlist for pinned DID: value=%v reason=%q, want true/TARGETING_MATCH (env _DIDS backstop must catch the fallthrough)", got.Value, got.Reason)
	}
	// A DID NOT in the allowlist still resolves off (hide-existence): the env
	// pin does not widen the surface to anyone but the operator.
	other := p.BooleanEvaluation(ctx, "inbox", false, ctxWith("did:plc:other"))
	if other.Value || other.Reason != openfeature.DefaultReason {
		t.Fatalf("expired override + env allowlist for non-pinned DID: value=%v reason=%q, want false/DEFAULT", other.Value, other.Reason)
	}
}

func TestProvider_NilOverrides_NoChange(t *testing.T) {
	p := NewEnvProviderWithTargeting(Features{"on": true}, map[string]Targeting{"ramp": {Rollout: 100}})
	if !p.BooleanEvaluation(context.Background(), "on", false, nil).Value {
		t.Error("env true unaffected by nil overrides")
	}
	if !p.BooleanEvaluation(context.Background(), "ramp", false, ctxWith("did:plc:x")).Value {
		t.Error("env targeting unaffected by nil overrides")
	}
}

func TestSetOverrides_NilIsEmptyNoPanic(t *testing.T) {
	p := NewEnvProvider(nil)
	p.SetOverrides(nil) // must not panic; treated as empty
	if got := p.BooleanEvaluation(context.Background(), "f", false, nil); got.Value {
		t.Error("nil overrides should resolve to default")
	}
}

func TestStartOverridesWatcher_LiveReloadAndRevert(t *testing.T) {
	withDynamicTestFlag(t, "test_dyn")
	dir := t.TempDir()
	path := filepath.Join(dir, "flag-overrides.json")

	Init(nil) // sets pkgProvider; env unset
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	StartOverridesWatcher(ctx, path, 10*time.Millisecond)

	resolve := func() bool {
		return pkgProvider.BooleanEvaluation(context.Background(), "test_dyn", false, nil).Value
	}
	if resolve() {
		t.Fatal("no file yet -> should be false")
	}

	// Write an override turning test_dyn on.
	if err := os.WriteFile(path, []byte(`{"test_dyn":{"value":true}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !eventually(t, resolve, true) {
		t.Fatal("override file written but provider never flipped to true")
	}

	// Remove the file -> revert to env base (false).
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if !eventually(t, func() bool { return !resolve() }, true) {
		t.Fatal("file removed but provider never reverted to false")
	}
}

func TestStartOverridesWatcher_DoesNotRestoreLegacyBounceOptIn(t *testing.T) {
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	path := filepath.Join(t.TempDir(), "flag-overrides.json")
	Init(nil)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	loading := make(chan struct{})
	release := make(chan struct{})
	enabled := make(chan bool, 1)
	startOverridesWatcher(ctx, path, 10*time.Millisecond, func(path string) (*Overrides, error) {
		ov, err := LoadOverridesFile(path)
		select {
		case <-release:
			enabled <- OnFor(ctx, ApplicationBounces, did)
		default:
			close(loading)
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
		return ov, err
	})

	on := Override{Rollout: intPtr(0), DIDs: []string{did}}
	if err := WriteSingleOverride(path, ApplicationBounces, on); err != nil {
		t.Fatal(err)
	}
	ApplyOverrides(OverridesFromMap(map[string]Override{ApplicationBounces: on}))
	select {
	case <-loading:
	case <-ctx.Done():
		t.Fatal("watcher did not read the old allowlist")
	}

	if err := WriteSingleOverride(path, ApplicationBounces, Override{Rollout: intPtr(0)}); err != nil {
		t.Fatal(err)
	}
	off, err := LoadOverridesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ApplyOverrides(off)
	close(release)
	select {
	case got := <-enabled:
		if got {
			t.Fatal("watcher restored the account's legacy opt-in")
		}
	case <-ctx.Done():
		t.Fatal("watcher did not check the updated allowlist")
	}
}

// eventually polls until the expected result or a two-second deadline.
func eventually(t *testing.T, cond func() bool, want bool) bool {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() == want {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return cond() == want
}
