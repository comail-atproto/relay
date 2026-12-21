// SPDX-License-Identifier: AGPL-3.0-or-later
package relay

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestOspreyLabelExpiryAndEvidence(t *testing.T) {
	for _, tc := range []struct {
		name    string
		reasons map[string]any
		blocked bool
	}{
		{"expired", map[string]any{"warming": map[string]any{"created_at": "2026-01-01T00:00:00Z", "expires_at": "2026-01-02T00:00:00Z"}}, false},
		{"nonexpiring reason wins", map[string]any{"warming": map[string]any{"expires_at": "2026-01-02T00:00:00Z"}, "bounce": map[string]any{"created_at": "2026-01-01T00:00:00Z", "description": "bounce threshold"}}, true},
		{"malformed expiry stays enforced", map[string]any{"warming": map[string]any{"expires_at": "invalid"}}, true},
		{"legacy reasonless label stays enforced", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				json.NewEncoder(w).Encode(map[string]any{"revision": "42", "labels": map[string]any{"auto_suspended": map[string]any{"status": 1, "reasons": tc.reasons}}})
			}))
			defer srv.Close()
			e := NewOspreyEnforcer(srv.URL, srv.Client())
			p, err := e.GetPolicy(t.Context(), "did:plc:test")
			if err != nil || p.Suspended != tc.blocked {
				t.Fatalf("expired policy=%+v %v", p, err)
			}
			snapshot, err := e.GetReviewSnapshot(t.Context(), "did:plc:test", true)
			if err != nil || (len(snapshot.ActiveLabels) > 0) != tc.blocked {
				t.Fatalf("review contradicts policy: %+v %v", snapshot, err)
			}
			if tc.name == "nonexpiring reason wins" && p.LabelDetails["auto_suspended"].StartedAt != "2026-01-01T00:00:00Z" {
				t.Fatalf("missing actual start time: %+v", p)
			}
		})
	}
}

func TestOspreyContentSprayReportsKnownExpiryToOwner(t *testing.T) {
	expiresAt := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	expires := expiresAt.Format(time.RFC3339)
	// Osprey expiry carries a five-second clock grace in reported times.
	wantExpires := expiresAt.Add(5 * time.Second).Format(time.RFC3339)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"labels": map[string]any{
			"content_spray_extreme": map[string]any{"status": 1, "reasons": map[string]any{
				"spray": map[string]any{"created_at": "2026-01-01T00:00:00Z", "expires_at": expires, "description": "internal evidence"},
			}},
		}})
	}))
	defer srv.Close()
	e := NewOspreyEnforcer(srv.URL, srv.Client())
	p, err := e.GetPolicy(t.Context(), "did:plc:test")
	if err != nil || !p.ContentSpraySuspended {
		t.Fatalf("policy = %+v, %v", p, err)
	}
	detail, ok := p.LabelDetails["content_spray_extreme"]
	if !ok {
		t.Fatalf("content_spray_extreme missing from owner-safe details: %+v", p.LabelDetails)
	}
	if detail.ExpiresAt != wantExpires || detail.RecoveryMode != "automatic_retry" {
		t.Fatalf("owner-safe expiry not reported: %+v", detail)
	}
	if detail.Reason != "" {
		t.Fatalf("operator evidence leaked to owner: %+v", detail)
	}
}

func TestOspreyCacheRefreshesAtReasonExpiry(t *testing.T) {
	expires := time.Now().Add(-4 * time.Second)
	body := map[string]any{"labels": map[string]any{"burst_warming": map[string]any{"status": 1, "reasons": map[string]any{"warming": map[string]any{"expires_at": expires.UTC().Format(time.RFC3339Nano)}}}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(body) }))
	defer srv.Close()
	e := NewOspreyEnforcer(srv.URL, srv.Client())
	first, err := e.GetPolicy(t.Context(), "did:plc:test")
	if err != nil || first.HourlyLimitMultiplier != 0.5 {
		t.Fatalf("warming missing before expiry: %+v %v", first, err)
	}
	time.Sleep(time.Until(expires.Add(5*time.Second)) + 50*time.Millisecond)
	after, err := e.GetPolicy(t.Context(), "did:plc:test")
	if err != nil || after.HourlyLimitMultiplier != 1 {
		t.Fatalf("expired warming retained by fresh cache: %+v %v", after, err)
	}
}

func TestOspreyExpiredEntryDefersWhenUnreachable(t *testing.T) {
	expires := time.Now().Add(-4900 * time.Millisecond)
	body := map[string]any{"labels": map[string]any{"auto_suspended": map[string]any{"status": 1, "reasons": map[string]any{"temp": map[string]any{"expires_at": expires.UTC().Format(time.RFC3339Nano)}}}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(body) }))
	e := NewOspreyEnforcer(srv.URL, srv.Client())
	first, err := e.GetPolicy(t.Context(), "did:plc:test")
	if err != nil || !first.Suspended {
		srv.Close()
		t.Fatalf("suspension missing before expiry: %+v %v", first, err)
	}
	srv.Close()
	time.Sleep(time.Until(expires.Add(5*time.Second)) + 50*time.Millisecond)
	after, err := e.GetPolicy(t.Context(), "did:plc:test")
	if !errors.Is(err, ErrOspreyColdCache) {
		t.Fatalf("GetPolicy after expiry with Osprey unreachable = (%+v, %v), want ErrOspreyColdCache deferral", after, err)
	}
}

// Observation-only and positive labels carry finite expiries that do not
// change sending policy. Their expiry must not force a refresh or a cold-cache
// rejection while Osprey is unreachable.
func TestOspreyNonRestrictiveExpiryServedFromStaleCache(t *testing.T) {
	expires := time.Now().Add(-4500 * time.Millisecond).UTC().Format(time.RFC3339Nano)
	body := map[string]any{"labels": map[string]any{
		"new_member_suspicious": map[string]any{"status": 1, "reasons": map[string]any{"velocity": map[string]any{"expires_at": expires}}},
		"rate_limited":          map[string]any{"status": 1, "reasons": map[string]any{"rate": map[string]any{"expires_at": expires}}},
		"highly_trusted":        map[string]any{"status": 1, "reasons": map[string]any{"trust": map[string]any{"expires_at": expires}}},
	}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(body) }))
	e := NewOspreyEnforcer(srv.URL, srv.Client())
	first, err := e.GetPolicy(t.Context(), "did:plc:test")
	if err != nil || first.Suspended || first.HourlyLimitMultiplier != 1 {
		srv.Close()
		t.Fatalf("initial policy = %+v, %v", first, err)
	}
	srv.Close()
	time.Sleep(700 * time.Millisecond)
	after, err := e.GetPolicy(t.Context(), "did:plc:test")
	if err != nil {
		t.Fatalf("non-restrictive expiry forced a cold-cache rejection: %v", err)
	}
	if after.Suspended || after.HourlyLimitMultiplier != 1 {
		t.Fatalf("after = %+v, want clear policy from stale cache", after)
	}
}

// An expired restriction is not served from stale cache: the default
// fail-closed policy rejects the send, and configured fail-open still applies.
func TestOspreyExpiredRestrictionRespectsFailClosedSetting(t *testing.T) {
	expires := time.Now().Add(-4500 * time.Millisecond).UTC().Format(time.RFC3339Nano)
	body := map[string]any{"labels": map[string]any{"auto_suspended": map[string]any{"status": 1, "reasons": map[string]any{"temp": map[string]any{"expires_at": expires}}}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(body) }))
	e := NewOspreyEnforcer(srv.URL, srv.Client())
	first, err := e.GetPolicy(t.Context(), "did:plc:test")
	if err != nil || !first.Suspended {
		srv.Close()
		t.Fatalf("suspension missing before expiry: %+v %v", first, err)
	}
	srv.Close()
	time.Sleep(700 * time.Millisecond)
	if after, err := e.GetPolicy(t.Context(), "did:plc:test"); !errors.Is(err, ErrOspreyColdCache) {
		t.Fatalf("expired restriction with default fail-closed = (%+v, %v), want ErrOspreyColdCache", after, err)
	}
	e.SetFailClosedOnColdCache(false)
	after, err := e.GetPolicy(t.Context(), "did:plc:test")
	if err != nil || after.Suspended {
		t.Fatalf("expired restriction with configured fail-open = (%+v, %v), want allowed", after, err)
	}
}

// Codex review: an indefinite auto_suspended must survive a finite
// burst_warming expiring during an Osprey outage. The expired warming label
// drops, but the sender stays suspended (never a 451 deferral, never fail-open).
func TestOspreyFiniteBurstExpiryKeepsIndefiniteSuspensionWhileUnreachable(t *testing.T) {
	expires := time.Now().Add(-4500 * time.Millisecond).UTC().Format(time.RFC3339Nano)
	body := map[string]any{"labels": map[string]any{
		"auto_suspended": map[string]any{"status": 1},
		"burst_warming":  map[string]any{"status": 1, "reasons": map[string]any{"warming": map[string]any{"expires_at": expires}}},
	}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(body) }))
	e := NewOspreyEnforcer(srv.URL, srv.Client())
	first, err := e.GetPolicy(t.Context(), "did:plc:test")
	if err != nil || !first.Suspended || first.HourlyLimitMultiplier != 0.5 {
		srv.Close()
		t.Fatalf("initial policy = %+v, %v", first, err)
	}
	srv.Close()
	time.Sleep(700 * time.Millisecond)
	for _, failClosed := range []bool{true, false} {
		e.SetFailClosedOnColdCache(failClosed)
		after, err := e.GetPolicy(t.Context(), "did:plc:test")
		if err != nil {
			t.Fatalf("failClosed=%v: burst_warming expiry during outage dropped the suspension: %v", failClosed, err)
		}
		if !after.Suspended || after.HourlyLimitMultiplier != 1 {
			t.Fatalf("failClosed=%v: after = %+v, want suspended with expired warming dropped", failClosed, after)
		}
		if _, ok := after.LabelDetails["burst_warming"]; ok {
			t.Fatalf("failClosed=%v: expired burst_warming still in owner details: %+v", failClosed, after.LabelDetails)
		}
	}
}

// Codex review: highly_trusted is read by policyFromLabels (SkipWarming), so
// its expiry must bound the cache like a restrictive label. While reachable it
// refreshes at expiry; while unreachable the stale entry drops it without a
// cold-cache deferral.
func TestOspreyHighlyTrustedExpiryRefreshesAndDropsWhileUnreachable(t *testing.T) {
	newBody := func() map[string]any {
		expires := time.Now().Add(-4500 * time.Millisecond).UTC().Format(time.RFC3339Nano)
		return map[string]any{"labels": map[string]any{
			"highly_trusted": map[string]any{"status": 1, "reasons": map[string]any{"trust": map[string]any{"expires_at": expires}}},
		}}
	}
	t.Run("reachable refreshes at expiry", func(t *testing.T) {
		body := newBody()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(body) }))
		defer srv.Close()
		e := NewOspreyEnforcer(srv.URL, srv.Client())
		first, err := e.GetPolicy(t.Context(), "did:plc:test")
		if err != nil || !first.SkipWarming {
			t.Fatalf("initial policy = %+v, %v", first, err)
		}
		time.Sleep(700 * time.Millisecond)
		after, err := e.GetPolicy(t.Context(), "did:plc:test")
		if err != nil || after.SkipWarming {
			t.Fatalf("expired highly_trusted kept bypassing warming: %+v, %v", after, err)
		}
	})
	t.Run("unreachable drops at expiry without cold cache", func(t *testing.T) {
		body := newBody()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(body) }))
		e := NewOspreyEnforcer(srv.URL, srv.Client())
		first, err := e.GetPolicy(t.Context(), "did:plc:test")
		if err != nil || !first.SkipWarming {
			srv.Close()
			t.Fatalf("initial policy = %+v, %v", first, err)
		}
		srv.Close()
		time.Sleep(700 * time.Millisecond)
		after, err := e.GetPolicy(t.Context(), "did:plc:test")
		if err != nil {
			t.Fatalf("highly_trusted expiry forced a cold-cache rejection: %v", err)
		}
		if after.SkipWarming {
			t.Fatalf("expired highly_trusted kept bypassing warming from stale cache: %+v", after)
		}
	})
}

func TestOspreySubSecondExpiryPreservedInCache(t *testing.T) {
	expires := time.Now().UTC().Truncate(time.Second).Add(10*time.Second + 850*time.Millisecond)
	body := map[string]any{"labels": map[string]any{"burst_warming": map[string]any{"status": 1, "reasons": map[string]any{"warming": map[string]any{"expires_at": expires.Format(time.RFC3339Nano)}}}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(body) }))
	defer srv.Close()
	e := NewOspreyEnforcer(srv.URL, srv.Client())
	if _, err := e.GetPolicy(t.Context(), "did:plc:test"); err != nil {
		t.Fatal(err)
	}
	e.mu.RLock()
	cachedExpiry := e.cache["did:plc:test"].expiresAt
	e.mu.RUnlock()
	want := expires.Add(5 * time.Second)
	if !cachedExpiry.Equal(want) {
		t.Fatalf("cached expiresAt = %s, want full precision %s", cachedExpiry.Format(time.RFC3339Nano), want.Format(time.RFC3339Nano))
	}
}
