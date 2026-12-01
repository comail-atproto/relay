// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/featureflags"
)

// TestFlagFlipUI_TTL24h verifies the explicit ttl=24h form value maps to an
// ExpiresAt roughly 24h from now (within a 5s tolerance for test execution).
func TestFlagFlipUI_TTL24h(t *testing.T) {
	h, path, _ := testFlipHandler(t)
	before := time.Now().UTC()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=on", "reason=ttl24h+test&ttl=24h"))
	if rec.Code != 200 {
		t.Fatalf("TTL 24h flip: code = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	ov, err := featureflags.LoadOverridesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	exp := ov.SnapshotMap()["test_dynamic"].ExpiresAt
	if exp.IsZero() {
		t.Fatal("TTL 24h: ExpiresAt must not be zero")
	}
	wantMin := before.Add(24*time.Hour - 5*time.Second)
	wantMax := before.Add(24*time.Hour + 5*time.Second)
	if exp.Before(wantMin) || exp.After(wantMax) {
		t.Errorf("TTL 24h: ExpiresAt = %v, want ~%v", exp, before.Add(24*time.Hour))
	}
}

// TestFlagFlipUI_TTL7d verifies the 7d TTL option sets ExpiresAt ~7 days out.
func TestFlagFlipUI_TTL7d(t *testing.T) {
	h, path, _ := testFlipHandler(t)
	before := time.Now().UTC()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=on", "reason=ttl7d+test&ttl=7d"))
	if rec.Code != 200 {
		t.Fatalf("TTL 7d flip: code = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	ov, err := featureflags.LoadOverridesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	exp := ov.SnapshotMap()["test_dynamic"].ExpiresAt
	if exp.IsZero() {
		t.Fatal("TTL 7d: ExpiresAt must not be zero")
	}
	wantMin := before.Add(7*24*time.Hour - 5*time.Second)
	wantMax := before.Add(7*24*time.Hour + 5*time.Second)
	if exp.Before(wantMin) || exp.After(wantMax) {
		t.Errorf("TTL 7d: ExpiresAt = %v, want ~%v", exp, before.Add(7*24*time.Hour))
	}
}

// TestFlagFlipUI_TTL30d verifies the 30d TTL option sets ExpiresAt ~30 days out.
func TestFlagFlipUI_TTL30d(t *testing.T) {
	h, path, _ := testFlipHandler(t)
	before := time.Now().UTC()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=on", "reason=ttl30d+test&ttl=30d"))
	if rec.Code != 200 {
		t.Fatalf("TTL 30d flip: code = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	ov, err := featureflags.LoadOverridesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	exp := ov.SnapshotMap()["test_dynamic"].ExpiresAt
	if exp.IsZero() {
		t.Fatal("TTL 30d: ExpiresAt must not be zero")
	}
	wantMin := before.Add(30*24*time.Hour - 5*time.Second)
	wantMax := before.Add(30*24*time.Hour + 5*time.Second)
	if exp.Before(wantMin) || exp.After(wantMax) {
		t.Errorf("TTL 30d: ExpiresAt = %v, want ~%v", exp, before.Add(30*24*time.Hour))
	}
}

// TestFlagFlipUI_TTLUntilCleared verifies that ttl=until-cleared writes a zero
// ExpiresAt (no expiry) so the override lives until manually cleared.
func TestFlagFlipUI_TTLUntilCleared(t *testing.T) {
	h, path, _ := testFlipHandler(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=on", "reason=permanent+test&ttl=until-cleared"))
	if rec.Code != 200 {
		t.Fatalf("TTL until-cleared flip: code = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	ov, err := featureflags.LoadOverridesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	exp := ov.SnapshotMap()["test_dynamic"].ExpiresAt
	if !exp.IsZero() {
		t.Errorf("TTL until-cleared: ExpiresAt must be zero (no expiry), got %v", exp)
	}
}

// TestFlagFlipUI_TTLInvalidRejects verifies that an arbitrary/unknown ttl
// value is rejected with a 400 and nothing is written.
func TestFlagFlipUI_TTLInvalidRejects(t *testing.T) {
	h, path, _ := testFlipHandler(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=on", "reason=x&ttl=999d"))
	if rec.Code != 400 {
		t.Errorf("invalid ttl: code = %d, want 400", rec.Code)
	}
	if _, err := os.Stat(path); err == nil {
		t.Error("invalid ttl must not write an override file")
	}
}

// TestFlagFlipUI_TTLEmptyDefaultsToPersistent verifies that omitting the ttl
// field writes a PERSISTENT override (zero ExpiresAt, never expires) — the
// durable-by-default policy (chainlink #1395). A finite 24h/7d/30d lifetime is
// opt-in via the Override duration selector.
func TestFlagFlipUI_TTLEmptyDefaultsToPersistent(t *testing.T) {
	h, path, _ := testFlipHandler(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=on", "reason=default+persistent"))
	if rec.Code != 200 {
		t.Fatalf("default TTL flip: code = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	ov, err := featureflags.LoadOverridesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	exp := ov.SnapshotMap()["test_dynamic"].ExpiresAt
	if !exp.IsZero() {
		t.Errorf("default TTL: ExpiresAt must be zero (persistent), got %v", exp)
	}
	// A persistent override stays ACTIVE well past any finite TTL window
	// (eval semantics unchanged: zero ExpiresAt => never expires).
	futureOverrides := featureflags.OverridesFromMap(map[string]featureflags.Override{
		testDynamicFlag: ov.SnapshotMap()[testDynamicFlag],
	})
	futureTime := time.Now().UTC().Add(8 * 24 * time.Hour) // +8d, past the old 7d cap
	for _, r := range featureflags.SnapshotResolvedAt(featureflags.BinaryRelay, featureflags.Features{}, nil, futureOverrides, futureTime) {
		if r.Key == testDynamicFlag {
			if !r.Override || !r.Value {
				t.Errorf("default persistent at +8d: Override=%v Value=%v, want true/true (never expires)", r.Override, r.Value)
			}
			break
		}
	}
}

// TestFlagFlipUI_TTLAuditIncludesChoice verifies the audit log records the
// chosen TTL so the audit trail shows the lifetime at the time of the flip.
func TestFlagFlipUI_TTLAuditIncludesChoice(t *testing.T) {
	h, _, audit := testFlipHandler(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=on", "reason=audit+ttl+test&ttl=7d"))
	if rec.Code != 200 {
		t.Fatalf("TTL 7d audit flip: code = %d, want 200", rec.Code)
	}
	data, err := os.ReadFile(audit)
	if err != nil {
		t.Fatalf("audit log not written: %v", err)
	}
	if !strings.Contains(string(data), "7d") {
		t.Errorf("audit log missing ttl=7d: %s", data)
	}
}

// TestFlagFlipUI_TTLUntilClearedSurvivesClockAdvance verifies that an
// until-cleared override (zero ExpiresAt) remains active even >24h later by
// using SnapshotResolved with a future time seam (SnapshotResolvedAt).
func TestFlagFlipUI_TTLUntilClearedSurvivesClockAdvance(t *testing.T) {
	h, path, _ := testFlipHandler(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, flipReq("key=test_dynamic&action=on", "reason=permanent&ttl=until-cleared"))
	if rec.Code != 200 {
		t.Fatalf("until-cleared: code = %d", rec.Code)
	}
	ov, err := featureflags.LoadOverridesFile(path)
	if err != nil {
		t.Fatal(err)
	}
	snap := ov.SnapshotMap()
	entry := snap[testDynamicFlag]
	if !entry.ExpiresAt.IsZero() {
		t.Fatalf("until-cleared: ExpiresAt must be zero, got %v", entry.ExpiresAt)
	}
	b, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal overrides: %v", err)
	}
	reparsed, err := featureflags.ParseOverrides(b)
	if err != nil {
		t.Fatalf("reparse overrides: %v", err)
	}
	futureOverrides := featureflags.OverridesFromMap(map[string]featureflags.Override{
		testDynamicFlag: reparsed.SnapshotMap()[testDynamicFlag],
	})
	futureTime := time.Now().UTC().Add(48 * time.Hour)
	res := featureflags.SnapshotResolvedAt(featureflags.BinaryRelay, featureflags.Features{}, nil, futureOverrides, futureTime)
	for _, r := range res {
		if r.Key == testDynamicFlag {
			if !r.Override || !r.Value {
				t.Errorf("until-cleared at +48h: Override=%v Value=%v, want true/true", r.Override, r.Value)
			}
			return
		}
	}
	t.Error("test_dynamic not found in resolved snapshot")
}

// TestFlagFlipUI_TTLAllActions verifies TTL parsing applies uniformly to
// all four actions: on / off / rollout / dids.
func TestFlagFlipUI_TTLAllActions(t *testing.T) {
	const did = "did:plc:aaaaaaaaaaaaaaaaokii5cqx"
	tests := []struct {
		name     string
		query    string
		body     string
		wantZero bool
	}{
		{"on-30d", "key=test_dynamic&action=on", "reason=test&ttl=30d", false},
		{"off-7d", "key=test_dynamic&action=off", "reason=test&ttl=7d", false},
		{"rollout-7d", "key=test_dynamic&action=rollout", "reason=test&ttl=7d&rollout=50", false},
		{"dids-until-cleared", "key=test_dynamic&action=dids", "reason=test&ttl=until-cleared&dids=" + did, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, path, _ := testFlipHandler(t)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, flipReq(tc.query, tc.body))
			if rec.Code != 200 {
				t.Fatalf("%s: code = %d, want 200 (body %q)", tc.name, rec.Code, rec.Body.String())
			}
			ov, err := featureflags.LoadOverridesFile(path)
			if err != nil {
				t.Fatal(err)
			}
			exp := ov.SnapshotMap()["test_dynamic"].ExpiresAt
			if tc.wantZero {
				if !exp.IsZero() {
					t.Errorf("%s: ExpiresAt must be zero for until-cleared, got %v", tc.name, exp)
				}
			} else {
				if exp.IsZero() {
					t.Errorf("%s: ExpiresAt must not be zero", tc.name)
				}
			}
		})
	}
}
