// SPDX-License-Identifier: AGPL-3.0-or-later

package featureflags

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/fsprivacy"
)

func TestValidateOverride(t *testing.T) {
	withDynamicTestFlag(t, "td")
	ok := Override{Value: boolPtr(true)}

	// Retired / unknown flag is rejected.
	if err := ValidateOverride("oauth_encryption", ok); err == nil {
		t.Error("retired oauth_encryption flag must be rejected as unknown")
	}
	if err := ValidateOverride("unknown_flag", ok); err == nil {
		t.Error("unknown flag must be rejected")
	}
	// Empty (no directives) rejected.
	if err := ValidateOverride("td", Override{}); err == nil {
		t.Error("empty override must be rejected")
	}
	// Out-of-range rollout rejected.
	if err := ValidateOverride("td", Override{Rollout: intPtr(101)}); err == nil {
		t.Error("rollout 101 must be rejected")
	}
	// Malformed DID rejected.
	if err := ValidateOverride("td", Override{DIDs: []string{"notadid"}}); err == nil {
		t.Error("non-DID allowlist entry must be rejected")
	}
	// Valid dynamic override accepted.
	if err := ValidateOverride("td", ok); err != nil {
		t.Errorf("valid override rejected: %v", err)
	}
}

func TestWriteLoadOverrides_RoundTripAndPerms(t *testing.T) {
	withDynamicTestFlag(t, "td")
	path := filepath.Join(t.TempDir(), "flag-overrides.json")
	exp := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	m := map[string]Override{"td": {Value: boolPtr(true), ExpiresAt: exp}}

	if err := WriteOverrideFile(path, m); err != nil {
		t.Fatalf("write: %v", err)
	}
	// 0600 perms.
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); fsprivacy.ModeBitsObservable && perm != 0o600 {
		t.Errorf("file perms = %o, want 600", perm)
	}
	// Round-trips.
	got, err := LoadOverridesFile(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	ov, ok := got.get("td", time.Now())
	if !ok || ov.Value == nil || !*ov.Value {
		t.Fatalf("round-trip lost the override: %+v", got.SnapshotMap())
	}
}

func TestWriteOverrideFile_RejectsNonDynamic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "f.json")
	// Even by direct call, an unknown/non-dynamic key cannot be persisted.
	err := WriteOverrideFile(path, map[string]Override{"oauth_encryption": {Value: boolPtr(true)}})
	if err == nil {
		t.Error("SECURITY: WriteOverrideFile must reject an unknown/non-dynamic key")
	}
	if _, statErr := os.Stat(path); statErr == nil {
		t.Error("no file should be written on validation failure")
	}
}

func TestParseOverrides_EnforcesMaxOverrides(t *testing.T) {
	// A file with more than MaxOverrides entries must error (caller keeps
	// last-good / env base) rather than load an unbounded set.
	b := []byte("{")
	for i := 0; i < MaxOverrides+5; i++ {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, []byte(`"k`+strconv.Itoa(i)+`":{"value":true}`)...)
	}
	b = append(b, '}')
	if _, err := ParseOverrides(b); err == nil {
		t.Error("ParseOverrides must reject a file exceeding MaxOverrides")
	}
}

func TestParseOverrides_EnforcesAllowlistCap(t *testing.T) {
	withDynamicTestFlag(t, "td")
	dids := make([]string, MaxAllowlistPerFlag+1)
	for i := range dids {
		dids[i] = `"did:plc:` + strconv.Itoa(i) + `"`
	}
	doc := `{"td":{"dids":[` + strings.Join(dids, ",") + `]}}`
	if _, err := ParseOverrides([]byte(doc)); err == nil {
		t.Error("ParseOverrides must reject an over-long allowlist")
	}
}

func TestSnapshotResolved_OverrideReflectedAndEnvWins(t *testing.T) {
	// test_dynamic is Dynamic. Env unset + override value=true -> reflected.
	ov := &Overrides{byKey: map[string]Override{testDynamicFlag: {Value: boolPtr(true)}}}
	res := SnapshotResolved(BinaryRelay, Features{}, nil, ov)
	r := findRes(t, res, testDynamicFlag)
	if !r.Value || !r.Override {
		t.Errorf("override on env-unset flag: value=%v override=%v, want true/true", r.Value, r.Override)
	}

	// Explicit env bool present -> override IGNORED (env is the hard kill switch).
	res = SnapshotResolved(BinaryRelay, Features{testDynamicFlag: false}, nil, ov)
	r = findRes(t, res, testDynamicFlag)
	if r.Value || r.Override {
		t.Errorf("env-present flag: value=%v override=%v, want false/false (env wins)", r.Value, r.Override)
	}
}

func TestSnapshotResolved_ExpiredOverrideIgnored(t *testing.T) {
	ov := &Overrides{byKey: map[string]Override{
		testDynamicFlag: {Value: boolPtr(true), ExpiresAt: time.Now().Add(-time.Minute)},
	}}
	r := findRes(t, SnapshotResolved(BinaryRelay, Features{}, nil, ov), testDynamicFlag)
	if r.Value || r.Override {
		t.Errorf("expired override: value=%v override=%v, want false/false", r.Value, r.Override)
	}
}

func TestOverride_PersistentNeverExpires(t *testing.T) {
	// Persistent: zero ExpiresAt.
	persistent := &Overrides{byKey: map[string]Override{
		testDynamicFlag: {Value: boolPtr(true)}, // ExpiresAt zero
	}}
	// Round-trip through the file format (as the watcher + relay->web pull do).
	data, err := json.Marshal(persistent.SnapshotMap())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	roundTripped, err := ParseOverrides(data)
	if err != nil {
		t.Fatalf("reparse: %v", err)
	}
	if got := roundTripped.SnapshotMap()[testDynamicFlag].ExpiresAt; !got.IsZero() {
		t.Fatalf("round-trip must keep ExpiresAt zero, got %v", got)
	}
	// Active now and +8d (well past the 7d finite cap) — never expires.
	now := time.Now().UTC()
	if r := findRes(t, SnapshotResolvedAt(BinaryRelay, Features{}, nil, roundTripped, now), testDynamicFlag); !r.Override || !r.Value {
		t.Errorf("persistent now: Override=%v Value=%v, want true/true", r.Override, r.Value)
	}
	if r := findRes(t, SnapshotResolvedAt(BinaryRelay, Features{}, nil, roundTripped, now.Add(8*24*time.Hour)), testDynamicFlag); !r.Override || !r.Value {
		t.Errorf("persistent +8d: Override=%v Value=%v, want true/true (never expires)", r.Override, r.Value)
	}

	// Finite: a real ExpiresAt still expires after its time (unchanged).
	finite := &Overrides{byKey: map[string]Override{
		testDynamicFlag: {Value: boolPtr(true), ExpiresAt: now.Add(time.Hour)},
	}}
	if r := findRes(t, SnapshotResolvedAt(BinaryRelay, Features{}, nil, finite, now.Add(30*time.Minute)), testDynamicFlag); !r.Override || !r.Value {
		t.Errorf("finite before expiry: Override=%v Value=%v, want true/true", r.Override, r.Value)
	}
	if r := findRes(t, SnapshotResolvedAt(BinaryRelay, Features{}, nil, finite, now.Add(2*time.Hour)), testDynamicFlag); r.Override || r.Value {
		t.Errorf("finite after expiry: Override=%v Value=%v, want false/false", r.Override, r.Value)
	}
}

func findRes(t *testing.T, rs []Resolution, key string) Resolution {
	t.Helper()
	for _, r := range rs {
		if r.Key == key {
			return r
		}
	}
	t.Fatalf("resolution %q not found", key)
	return Resolution{}
}
