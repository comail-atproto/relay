// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/featureflags"
)

func overridePaths(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	return filepath.Join(dir, flagOverridesFilename), filepath.Join(dir, flagOverridesAuditFilename)
}

func postOverride(t *testing.T, h http.Handler, body, reason, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/admin/flags/override", strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if reason != "" {
		req.Header.Set("X-Comail-Reason", reason)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestFlagOverride_SetWritesFileAndAudit(t *testing.T) {
	path, audit := overridePaths(t)
	h := flagOverrideHandler(path, audit, []string{"tok"})

	rec := postOverride(t, h, `{"key":"test_dynamic","value":true}`, "smoke test", "tok")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("set override: code = %d, want 204 (body %q)", rec.Code, rec.Body.String())
	}

	// File written + override active.
	ov, err := featureflags.LoadOverridesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := ov.SnapshotMap()["test_dynamic"]; got.Value == nil || !*got.Value {
		t.Errorf("override not persisted: %+v", ov.SnapshotMap())
	}
	// Durable by default (chainlink #1395): omitting ttl_seconds writes a
	// PERSISTENT override (zero ExpiresAt, never expires).
	if !ov.SnapshotMap()["test_dynamic"].ExpiresAt.IsZero() {
		t.Error("default override should be persistent (zero ExpiresAt), not carry a TTL")
	}
	// Audit line written with the reason and the "until-cleared" label.
	data, err := os.ReadFile(audit)
	if err != nil {
		t.Fatalf("audit log not written: %v", err)
	}
	if !strings.Contains(string(data), "smoke test") || !strings.Contains(string(data), `"action":"set"`) {
		t.Errorf("audit line missing reason/action: %s", data)
	}
	if !strings.Contains(string(data), `"ttl":"until-cleared"`) {
		t.Errorf("audit line missing persistent ttl label: %s", data)
	}
}

func TestFlagOverride_RequiresReason(t *testing.T) {
	path, audit := overridePaths(t)
	h := flagOverrideHandler(path, audit, []string{"tok"})
	rec := postOverride(t, h, `{"key":"test_dynamic","value":true}`, "", "tok")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("missing X-Comail-Reason: code = %d, want 400", rec.Code)
	}
}

func TestFlagOverride_RejectsNonDynamicFlag(t *testing.T) {
	path, audit := overridePaths(t)
	h := flagOverrideHandler(path, audit, []string{"tok"})
	// oauth_encryption is retired/unknown -> non-dynamic -> must be rejected.
	rec := postOverride(t, h, `{"key":"oauth_encryption","value":true}`, "attempt", "tok")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("SECURITY: retired oauth_encryption override code = %d, want 400", rec.Code)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("SECURITY: no file should be written for a rejected non-dynamic flag")
	}
}

func TestFlagOverride_Unauthorized(t *testing.T) {
	path, audit := overridePaths(t)
	h := flagOverrideHandler(path, audit, []string{"tok"})
	rec := postOverride(t, h, `{"key":"test_dynamic","value":true}`, "x", "wrong-token")
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("bad token: code = %d, want 401", rec.Code)
	}
}

// Rate-limit boundary is covered deterministically in
// TestOverrideWriteLimiter_Allow (flags_ratelimit_test.go) — no wall-clock
// sleeps here, which flaked under CI load.

func TestFlagOverride_DeleteRemoves(t *testing.T) {
	path, audit := overridePaths(t)
	h := flagOverrideHandler(path, audit, []string{"tok"})
	if rec := postOverride(t, h, `{"key":"test_dynamic","value":true}`, "set", "tok"); rec.Code != http.StatusNoContent {
		t.Fatalf("set code = %d", rec.Code)
	}
	time.Sleep(minOverrideWriteInterval) // clear the rate limiter

	req := httptest.NewRequest(http.MethodDelete, "/admin/flags/override?key=test_dynamic", nil)
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("X-Comail-Reason", "revert")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete code = %d, want 204 (body %q)", rec.Code, rec.Body.String())
	}
	ov, _ := featureflags.LoadOverridesFile(path)
	if _, ok := ov.SnapshotMap()["test_dynamic"]; ok {
		t.Error("override should be gone after delete")
	}
}

func TestFlagOverride_RejectsMalformedAndOversized(t *testing.T) {
	path, audit := overridePaths(t)
	h := flagOverrideHandler(path, audit, []string{"tok"})

	// Unknown field (typo) -> 400 (DisallowUnknownFields).
	if rec := postOverride(t, h, `{"key":"test_dynamic","rollouts":5}`, "typo", "tok"); rec.Code != http.StatusBadRequest {
		t.Errorf("unknown-field body code = %d, want 400", rec.Code)
	}
	time.Sleep(minOverrideWriteInterval)

	// Oversized body -> 400 (MaxBytesReader).
	big := `{"key":"test_dynamic","dids":["` + strings.Repeat("did:plc:aaaaaaaaaa,", 2000) + `"]}`
	if rec := postOverride(t, h, big, "huge", "tok"); rec.Code != http.StatusBadRequest {
		t.Errorf("oversized body code = %d, want 400", rec.Code)
	}
}

func TestFlagOverride_ClearAll(t *testing.T) {
	path, audit := overridePaths(t)
	h := flagOverrideHandler(path, audit, []string{"tok"})
	if rec := postOverride(t, h, `{"key":"test_dynamic","value":true}`, "set", "tok"); rec.Code != http.StatusNoContent {
		t.Fatalf("set code = %d", rec.Code)
	}
	time.Sleep(minOverrideWriteInterval)

	req := httptest.NewRequest(http.MethodDelete, "/admin/flags/override?all=true", nil)
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("X-Comail-Reason", "clear all")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("clear-all code = %d, want 204 (body %q)", rec.Code, rec.Body.String())
	}
	ov, _ := featureflags.LoadOverridesFile(path)
	if ov.Len() != 0 {
		t.Errorf("clear-all left %d overrides, want 0", ov.Len())
	}
}

func TestFlagOverridesGet_ReturnsSnapshot(t *testing.T) {
	path, audit := overridePaths(t)
	writeH := flagOverrideHandler(path, audit, []string{"tok"})
	if rec := postOverride(t, writeH, `{"key":"test_dynamic","rollout":25}`, "ramp", "tok"); rec.Code != http.StatusNoContent {
		t.Fatalf("set code = %d", rec.Code)
	}

	getH := flagOverridesGetHandler(path, []string{"tok"})
	req := httptest.NewRequest(http.MethodGet, "/admin/flags/overrides", nil)
	req.Header.Set("Authorization", "Bearer tok")
	rec := httptest.NewRecorder()
	getH.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("get code = %d, want 200", rec.Code)
	}
	var m map[string]featureflags.Override
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode snapshot: %v", err)
	}
	if got := m["test_dynamic"]; got.Rollout == nil || *got.Rollout != 25 {
		t.Errorf("snapshot rollout = %v, want 25", got.Rollout)
	}
	// Unauthorized GET rejected.
	req2 := httptest.NewRequest(http.MethodGet, "/admin/flags/overrides", nil)
	rec2 := httptest.NewRecorder()
	getH.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusUnauthorized {
		t.Errorf("unauth GET code = %d, want 401", rec2.Code)
	}
}

// TestFlagOverride_TTLPolicy pins the durable-by-default write policy
// (chainlink #1395) for the bearer API:
//
//   - ttl_seconds omitted OR 0  -> PERSISTENT (zero ExpiresAt, never expires),
//     audit label "until-cleared".
//   - ttl_seconds positive      -> finite ExpiresAt, active before / inactive
//     after; still capped at maxOverrideTTL (7d).
//   - ttl_seconds > 7d          -> capped to 7d (finite, not rejected).
//   - ttl_seconds negative      -> 400 error, nothing written.
//
// Eval semantics are unchanged (a zero ExpiresAt already meant never-expire);
// only the write policy changed.
func TestFlagOverride_TTLPolicy(t *testing.T) {
	t.Run("omitted_is_persistent", func(t *testing.T) {
		path, audit := overridePaths(t)
		h := flagOverrideHandler(path, audit, []string{"tok"})
		rec := postOverride(t, h, `{"key":"test_dynamic","value":true}`, "persistent", "tok")
		if rec.Code != http.StatusNoContent {
			t.Fatalf("omitted ttl: code = %d, want 204 (body %q)", rec.Code, rec.Body.String())
		}
		ov, _ := featureflags.LoadOverridesFile(path)
		entry := ov.SnapshotMap()["test_dynamic"]
		if !entry.ExpiresAt.IsZero() {
			t.Errorf("omitted ttl: ExpiresAt = %v, want zero (persistent)", entry.ExpiresAt)
		}
		assertAuditTTL(t, audit, "until-cleared")
		assertActiveAt(t, ov, "test_dynamic", true, time.Now().UTC().Add(8*24*time.Hour))
	})

	t.Run("zero_is_persistent", func(t *testing.T) {
		path, audit := overridePaths(t)
		h := flagOverrideHandler(path, audit, []string{"tok"})
		// Explicit ttl_seconds:0 means the same as omitted: persistent.
		rec := postOverride(t, h, `{"key":"test_dynamic","value":true,"ttl_seconds":0}`, "persistent", "tok")
		if rec.Code != http.StatusNoContent {
			t.Fatalf("ttl 0: code = %d, want 204 (body %q)", rec.Code, rec.Body.String())
		}
		ov, _ := featureflags.LoadOverridesFile(path)
		if !ov.SnapshotMap()["test_dynamic"].ExpiresAt.IsZero() {
			t.Errorf("ttl 0: ExpiresAt must be zero (persistent), got %v", ov.SnapshotMap()["test_dynamic"].ExpiresAt)
		}
		assertAuditTTL(t, audit, "until-cleared")
	})

	t.Run("positive_is_finite_and_expires", func(t *testing.T) {
		path, audit := overridePaths(t)
		h := flagOverrideHandler(path, audit, []string{"tok"})
		before := time.Now().UTC()
		// 1h finite lifetime.
		rec := postOverride(t, h, `{"key":"test_dynamic","value":true,"ttl_seconds":3600}`, "1h test", "tok")
		if rec.Code != http.StatusNoContent {
			t.Fatalf("ttl 3600: code = %d, want 204 (body %q)", rec.Code, rec.Body.String())
		}
		ov, _ := featureflags.LoadOverridesFile(path)
		entry := ov.SnapshotMap()["test_dynamic"]
		if entry.ExpiresAt.IsZero() {
			t.Fatal("finite ttl: ExpiresAt must not be zero")
		}
		wantMin := before.Add(time.Hour - 5*time.Second)
		wantMax := before.Add(time.Hour + 5*time.Second)
		if entry.ExpiresAt.Before(wantMin) || entry.ExpiresAt.After(wantMax) {
			t.Errorf("finite ttl: ExpiresAt = %v, want ~1h", entry.ExpiresAt)
		}
		// Active before expiry, inactive after.
		assertActiveAt(t, ov, "test_dynamic", true, before.Add(30*time.Minute))
		assertActiveAt(t, ov, "test_dynamic", false, before.Add(2*time.Hour))
		// Audit records the finite duration (1h0m0s).
		assertAuditTTLMentions(t, audit, "1h")
	})

	t.Run("over_cap_is_capped_to_7d", func(t *testing.T) {
		path, audit := overridePaths(t)
		h := flagOverrideHandler(path, audit, []string{"tok"})
		before := time.Now().UTC()
		// 30d is well over the 7d cap; must be capped, not rejected.
		rec := postOverride(t, h, `{"key":"test_dynamic","value":true,"ttl_seconds":2592000}`, "over cap", "tok")
		if rec.Code != http.StatusNoContent {
			t.Fatalf("over-cap ttl: code = %d, want 204 (capped, not rejected)", rec.Code)
		}
		ov, _ := featureflags.LoadOverridesFile(path)
		entry := ov.SnapshotMap()["test_dynamic"]
		wantMin := before.Add(7*24*time.Hour - 5*time.Second)
		wantMax := before.Add(7*24*time.Hour + 5*time.Second)
		if entry.ExpiresAt.Before(wantMin) || entry.ExpiresAt.After(wantMax) {
			t.Errorf("over-cap ttl: ExpiresAt = %v, want ~7d (capped from 30d)", entry.ExpiresAt)
		}
	})

	t.Run("negative_is_rejected", func(t *testing.T) {
		path, audit := overridePaths(t)
		h := flagOverrideHandler(path, audit, []string{"tok"})
		rec := postOverride(t, h, `{"key":"test_dynamic","value":true,"ttl_seconds":-60}`, "negative", "tok")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("negative ttl: code = %d, want 400", rec.Code)
		}
		if _, err := os.Stat(path); err == nil {
			t.Error("negative ttl must not write an override file")
		}
	})
}

// TestFlagOverride_PersistentSurvivesRoundTrip verifies a persistent override
// (zero ExpiresAt) survives a file write/read round-trip and the relay->web
// snapshot pull (GET /admin/flags/overrides), staying zero and active far in
// the future (eval semantics unchanged).
func TestFlagOverride_PersistentSurvivesRoundTrip(t *testing.T) {
	path, audit := overridePaths(t)
	writeH := flagOverrideHandler(path, audit, []string{"tok"})
	if rec := postOverride(t, writeH, `{"key":"test_dynamic","value":true}`, "persistent", "tok"); rec.Code != http.StatusNoContent {
		t.Fatalf("set: code = %d", rec.Code)
	}

	// File round-trip: ExpiresAt stays zero.
	fileOv, _ := featureflags.LoadOverridesFile(path)
	entry := fileOv.SnapshotMap()["test_dynamic"]
	if !entry.ExpiresAt.IsZero() {
		t.Fatalf("file round-trip: ExpiresAt must stay zero, got %v", entry.ExpiresAt)
	}

	// relay->web snapshot pull: marshal (as GET does) -> reparse -> still zero.
	getH := flagOverridesGetHandler(path, []string{"tok"})
	getReq := httptest.NewRequest(http.MethodGet, "/admin/flags/overrides", nil)
	getReq.Header.Set("Authorization", "Bearer tok")
	rec := httptest.NewRecorder()
	getH.ServeHTTP(rec, getReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("get snapshot: code = %d", rec.Code)
	}
	reparsed, err := featureflags.ParseOverrides(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("reparse snapshot: %v", err)
	}
	snap := reparsed.SnapshotMap()["test_dynamic"]
	if !snap.ExpiresAt.IsZero() {
		t.Errorf("snapshot round-trip: ExpiresAt must stay zero, got %v", snap.ExpiresAt)
	}

	// Still active + applied at +8d (well past the old 7d finite cap).
	future := featureflags.OverridesFromMap(map[string]featureflags.Override{
		testDynamicFlag: snap,
	})
	for _, r := range featureflags.SnapshotResolvedAt(featureflags.BinaryRelay, featureflags.Features{}, nil, future, time.Now().UTC().Add(8*24*time.Hour)) {
		if r.Key == testDynamicFlag {
			if !r.Override || !r.Value {
				t.Errorf("persistent at +8d after round-trip: Override=%v Value=%v, want true/true", r.Override, r.Value)
			}
			return
		}
	}
	t.Error("test_dynamic not found in resolved snapshot")
}

// assertActiveAt checks whether the stored override for key resolves as
// Override-applied at instant now via SnapshotResolvedAt (env unset).
func assertActiveAt(t *testing.T, ov *featureflags.Overrides, key string, wantActive bool, now time.Time) {
	t.Helper()
	for _, r := range featureflags.SnapshotResolvedAt(featureflags.BinaryRelay, featureflags.Features{}, nil, ov, now) {
		if r.Key == key {
			if r.Override != wantActive {
				t.Errorf("active@%v for %q: Override=%v, want %v", now, key, r.Override, wantActive)
			}
			return
		}
	}
	t.Errorf("key %q not found in resolved snapshot", key)
}

// assertAuditTTL asserts the audit log's latest "set" entry carries exactly
// the given ttl label.
func assertAuditTTL(t *testing.T, audit, want string) {
	t.Helper()
	data, err := os.ReadFile(audit)
	if err != nil {
		t.Fatalf("audit read: %v", err)
	}
	wantField := `"ttl":"` + want + `"`
	if !strings.Contains(string(data), wantField) {
		t.Errorf("audit ttl label: want %q, not found in %s", wantField, data)
	}
}

// assertAuditTTLMentions asserts the audit log's ttl field contains substr
// (used for finite durations, where the exact label is the duration string).
func assertAuditTTLMentions(t *testing.T, audit, substr string) {
	t.Helper()
	data, err := os.ReadFile(audit)
	if err != nil {
		t.Fatalf("audit read: %v", err)
	}
	if !strings.Contains(string(data), `"ttl":"`+substr) {
		t.Errorf("audit ttl label: want substring %q, not found in %s", substr, data)
	}
}
