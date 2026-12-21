// SPDX-License-Identifier: AGPL-3.0-or-later
package admincontrol

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

// A tier removed between listing and assignment is a stale choice, not a
// service fault: the operator client must see invalid rather than internal.
func TestAssignSupportTierMapsUnconfiguredTierToInvalid(t *testing.T) {
	store, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	api := admin.New(store, "operator-token", "example.com")
	if err := api.SetSupportPolicies([]relaystore.SupportPolicy{{Tier: "priority"}}); err != nil {
		t.Fatal(err)
	}
	runtime := NewRuntime(RuntimeOptions{Store: store, API: api})
	err = runtime.AssignSupportTier(t.Context(), "did:plc:test", "retired-tier", "stale tier choice", "operator")
	if !errors.Is(err, appcontrol.ErrInvalid) {
		t.Fatalf("unconfigured tier = %v, want appcontrol.ErrInvalid", err)
	}
	err = runtime.AssignSupportTier(t.Context(), "did:plc:test", "priority", "paid plan", "operator")
	if !errors.Is(err, appcontrol.ErrNotFound) {
		t.Fatalf("unknown member = %v, want appcontrol.ErrNotFound", err)
	}
}

func TestOspreyReviewRejectsUnsupportedLabel(t *testing.T) {
	runtime := NewRuntime(RuntimeOptions{
		Osprey: relay.NewOspreyEnforcer("http://127.0.0.1:0", nil), OspreyReviewToken: strings.Repeat("a", 32),
	})
	if _, err := runtime.ReviewOspreyLabel(t.Context(), "did:plc:test", "highly_trusted", "42", "reason", "operator"); !errors.Is(err, appcontrol.ErrInvalid) {
		t.Fatalf("unsupported label = %v, want appcontrol.ErrInvalid", err)
	}
}

func TestOspreyReviewAppearsInOperatorAudit(t *testing.T) {
	store, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			fmt.Fprint(w, `{"changed":true}`)
		} else {
			fmt.Fprint(w, `{"labels":{}}`)
		}
	}))
	defer srv.Close()
	runtime := NewRuntime(RuntimeOptions{Store: store, Osprey: relay.NewOspreyEnforcer(srv.URL, srv.Client()), OspreyReviewToken: strings.Repeat("a", 32)})
	if _, err = runtime.ReviewOspreyLabel(t.Context(), "did:plc:test", "auto_suspended", "42", "approved campaign", "operator"); err != nil {
		t.Fatal(err)
	}
	entries, err := store.ListOperatorActions(t.Context(), 10)
	if err != nil || len(entries) != 1 || entries[0].Actor != "operator" || !strings.Contains(entries[0].Detail, "revision=42") {
		t.Fatalf("provider review missing from operator audit: %+v %v", entries, err)
	}
}

// The first operator's audit write can fail after label-api commits. A second
// operator's retry gets the stored receipt (changed=false); the audit must
// name the original reviewer, reason and prior label, not the retry caller.
func TestOspreyReviewReplayAuditsOriginalReviewer(t *testing.T) {
	store, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			fmt.Fprint(w, `{"changed":false,"actor":"original-operator","reason":"confirmed false campaign","reviewedAt":"2026-12-01T10:00:00Z","priorLabel":{"status":1,"reasons":{"rule":{"description":"spray"}}}}`)
		} else {
			fmt.Fprint(w, `{"labels":{}}`)
		}
	}))
	defer srv.Close()
	runtime := NewRuntime(RuntimeOptions{Store: store, Osprey: relay.NewOspreyEnforcer(srv.URL, srv.Client()), OspreyReviewToken: strings.Repeat("a", 32)})
	changed, err := runtime.ReviewOspreyLabel(t.Context(), "did:plc:test", "auto_suspended", "42", "second reason", "second-operator")
	if err != nil || changed {
		t.Fatalf("replay changed=%v err=%v", changed, err)
	}
	entries, err := store.ListOperatorActions(t.Context(), 10)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries = %+v, %v", entries, err)
	}
	entry := entries[0]
	if entry.Actor != "original-operator" {
		t.Fatalf("audit actor = %q, want original reviewer", entry.Actor)
	}
	for _, want := range []string{"confirmed false campaign", "2026-12-01T10:00:00Z", "priorLabel"} {
		if !strings.Contains(entry.Detail, want) {
			t.Fatalf("audit detail missing %q: %q", want, entry.Detail)
		}
	}
	if strings.Contains(entry.Detail, "second reason") || strings.Contains(entry.Detail, "second-operator") {
		t.Fatalf("audit overwrote original receipt with retry caller: %q", entry.Detail)
	}
}

// The review receipt is committed in PostgreSQL before Relay refreshes policy.
// If that trailing refresh fails, the replayed receipt (changed=false) must
// still be audited under the original reviewer.
func TestOspreyReviewReplayAuditsOriginalReviewerWhenRefreshFails(t *testing.T) {
	store, err := relaystoretest.OpenPath(t, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			fmt.Fprint(w, `{"changed":false,"actor":"alice","reason":"false positive","reviewedAt":"2026-12-12T00:00:00Z","priorLabel":{"status":1}}`)
		} else {
			http.Error(w, "labels unavailable", http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()
	runtime := NewRuntime(RuntimeOptions{Store: store, Osprey: relay.NewOspreyEnforcer(srv.URL, srv.Client()), OspreyReviewToken: strings.Repeat("a", 32)})
	changed, err := runtime.ReviewOspreyLabel(t.Context(), "did:plc:test", "auto_suspended", "42", "retry reason", "retry-operator")
	if err == nil || changed {
		t.Fatalf("trailing refresh failure changed=%v err=%v, want error with changed=false", changed, err)
	}
	entries, err := store.ListOperatorActions(t.Context(), 10)
	if err != nil || len(entries) != 1 {
		t.Fatalf("entries = %+v, %v, want alice's replay audit despite refresh failure", entries, err)
	}
	entry := entries[0]
	if entry.Actor != "alice" || entry.Action != "osprey.review" {
		t.Fatalf("audit = %+v, want alice osprey.review", entry)
	}
	for _, want := range []string{"false positive", "2026-12-12T00:00:00Z"} {
		if !strings.Contains(entry.Detail, want) {
			t.Fatalf("audit detail missing %q: %q", want, entry.Detail)
		}
	}
}
