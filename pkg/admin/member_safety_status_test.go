// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

// jsonEscapedAmpersand is how encoding/json's default HTML escaping writes
// an ampersand.
const jsonEscapedAmpersand = "\\u0026"

// TestSelfStatusResponseBytesAreStable pins the exact /member/status body
// for each effective-safety branch. The console reuses the same decision,
// so any refactor of that decision must leave the
// API-key status response byte-for-byte unchanged.
func TestSelfStatusResponseBytesAreStable(t *testing.T) {
	tests := []struct {
		name     string
		provider SafetyPolicyProvider
		prepare  func(*testing.T, *relaystore.Store, string)
		want     string
	}{
		{
			name: "no provider",
			want: `"safety":{"state":"clear","sending_allowed":true,"temporary":false,"source":"relay","hourly_limit_multiplier":1,"skip_warming":false}`,
		},
		{
			name:     "osprey auto suspended",
			provider: fakeSafetyPolicyProvider{policy: &relay.LabelPolicy{Suspended: true, SuspendReason: "auto_suspended by T&S rules", HourlyLimitMultiplier: 1}},
			want:     `"safety":{"state":"blocked","sending_allowed":false,"temporary":false,"reason_code":"osprey_auto_suspended","reason":"auto_suspended by T` + jsonEscapedAmpersand + `S rules","source":"osprey","hourly_limit_multiplier":1,"skip_warming":false}`,
		},
		{
			name:     "osprey throttled",
			provider: fakeSafetyPolicyProvider{policy: &relay.LabelPolicy{HourlyLimitMultiplier: 0.5, SkipWarming: true}},
			want:     `"safety":{"state":"throttled","sending_allowed":true,"temporary":false,"reason_code":"osprey_burst_warming","reason":"A temporary safety policy has reduced the effective hourly limit.","source":"osprey","hourly_limit_multiplier":0.5,"skip_warming":true}`,
		},
		{
			name:     "osprey unavailable",
			provider: fakeSafetyPolicyProvider{err: relay.ErrOspreyColdCache},
			want:     `"safety":{"state":"unavailable","sending_allowed":false,"temporary":true,"reason_code":"osprey_unavailable","reason":"The safety service is temporarily unavailable; submissions are deferred.","source":"osprey","hourly_limit_multiplier":1,"skip_warming":false}`,
		},
		{
			name:     "relay suspended",
			provider: fakeSafetyPolicyProvider{policy: &relay.LabelPolicy{HourlyLimitMultiplier: 1}},
			prepare: func(t *testing.T, store *relaystore.Store, did string) {
				if err := relaystoretest.UpdateMemberStatus(t.Context(), store, did, relaystore.StatusSuspended, "operator note"); err != nil {
					t.Fatalf("UpdateMemberStatus: %v", err)
				}
			},
			want: `"safety":{"state":"blocked","sending_allowed":false,"temporary":false,"reason_code":"account_suspended","reason":"operator note","source":"relay","hourly_limit_multiplier":1,"skip_warming":false}`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			api, store := testAdminAPI(t)
			did := "did:plc:bytesaaaaaaaaaaaaaaaaaaa"
			apiKey := enrollWithAPIKey(t, store, did, "bytes.example")
			if tc.prepare != nil {
				tc.prepare(t, store, did)
			}
			if tc.provider != nil {
				api.SetSafetyPolicyProvider(tc.provider)
			}
			member, err := store.GetMember(context.Background(), did)
			if err != nil {
				t.Fatalf("GetMember: %v", err)
			}
			status, reason := "active", ""
			if tc.prepare != nil {
				status, reason = "suspended", `"suspend_reason":"operator note",`
			}

			w := httptest.NewRecorder()
			api.ServeHTTP(w, selfStatusReq(did, apiKey))
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
			}
			want := `{"did":"` + did + `","status":"` + status + `",` + reason +
				`"domains":["bytes.example"],"send_count":0,"hourly_limit":100,"daily_limit":1000,` +
				`"created_at":"` + member.CreatedAt.Format(time.RFC3339) + `",` + tc.want + "}\n"
			if got := w.Body.String(); got != want {
				t.Fatalf("body mismatch\n got: %s\nwant: %s", got, want)
			}
		})
	}
}

// countingSafetyPolicyProvider records which DIDs were asked about and
// whether the cached or the authoritative query was used.
type countingSafetyPolicyProvider struct {
	policy        *relay.LabelPolicy
	err           error
	authoritative []string
	cached        []string
}

func (p *countingSafetyPolicyProvider) GetPolicyAuthoritative(_ context.Context, did string) (*relay.LabelPolicy, error) {
	p.authoritative = append(p.authoritative, did)
	return p.policy, p.err
}

func (p *countingSafetyPolicyProvider) GetPolicy(_ context.Context, did string) (*relay.LabelPolicy, error) {
	p.cached = append(p.cached, did)
	return p.policy, p.err
}

func TestMemberSendingSafetyReportsOspreyBlockWithoutInternalReason(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:consoleaaaaaaaaaaaaaaaaa"
	enrollWithAPIKey(t, store, did, "console.example")
	provider := &countingSafetyPolicyProvider{policy: &relay.LabelPolicy{
		Suspended: true, SuspendReason: "auto_suspended by T&S rules", HourlyLimitMultiplier: 1,
	}}
	api.SetSafetyPolicyProvider(provider)

	got := api.MemberSendingSafety(context.Background(), did)
	if got == nil {
		t.Fatal("MemberSendingSafety = nil, want blocked status")
	}
	if got.State != "blocked" || got.SendingAllowed || got.ReasonCode != "osprey_auto_suspended" || got.Source != "osprey" {
		t.Fatalf("MemberSendingSafety = %+v, want osprey block", got)
	}
	if strings.Contains(got.Reason, "auto_suspended") || strings.Contains(got.Reason, "T&S") || got.Reason == "" {
		t.Fatalf("Reason = %q, want plain-language copy without internal label names", got.Reason)
	}
	// The console is a display surface hit on every page view: it must use
	// the TTL-cached policy read (the same one SMTP uses at MAIL FROM), not
	// the cache-bypassing authoritative query /member/status rate-limits.
	if len(provider.authoritative) != 0 || len(provider.cached) != 1 || provider.cached[0] != did {
		t.Fatalf("provider calls cached=%v authoritative=%v, want one cached read for %s", provider.cached, provider.authoritative, did)
	}
}

func TestMemberSendingSafetyHidesOperatorSuspendReason(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:operatornoteaaaaaaaaaaaa"
	enrollWithAPIKey(t, store, did, "note.example")
	if err := relaystoretest.UpdateMemberStatus(context.Background(), store, did, relaystore.StatusSuspended, "internal ticket 42: abuse report"); err != nil {
		t.Fatalf("UpdateMemberStatus: %v", err)
	}

	got := api.MemberSendingSafety(context.Background(), did)
	if got == nil || got.SendingAllowed || got.ReasonCode != "account_suspended" {
		t.Fatalf("MemberSendingSafety = %+v, want relay account block", got)
	}
	if strings.Contains(got.Reason, "ticket") || got.Reason == "" {
		t.Fatalf("Reason = %q, want fixed copy without the operator note", got.Reason)
	}
}

func TestMemberSendingSafetyFallsBackToAuthoritativeProvider(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:fallbackaaaaaaaaaaaaaaaa"
	enrollWithAPIKey(t, store, did, "fallback.example")
	api.SetSafetyPolicyProvider(fakeSafetyPolicyProvider{policy: &relay.LabelPolicy{
		DomainSpraySuspended: true, SuspendReason: "recipient-domain-spray safety rule", HourlyLimitMultiplier: 1,
	}})

	got := api.MemberSendingSafety(context.Background(), did)
	if got == nil || got.SendingAllowed || got.ReasonCode != "osprey_domain_spray_suspended" {
		t.Fatalf("MemberSendingSafety = %+v, want domain-spray block", got)
	}
	if strings.Contains(got.Reason, "safety rule") {
		t.Fatalf("Reason = %q, want console copy instead of the enforcer string", got.Reason)
	}
}

func TestMemberSendingSafetyContentSprayAndComplaint(t *testing.T) {
	for _, label := range []string{"content_spray_extreme", "complaint_received"} {
		for _, class := range []string{relaystore.AccountClassStandard, relaystore.AccountClassEnterprise} {
			t.Run(label+"/"+class, func(t *testing.T) {
				api, store := testAdminAPI(t)
				const did = "did:plc:spraystatus"
				enrollWithAPIKey(t, store, did, "spray.example")
				if _, err := relaystoretest.SetMemberAccountClassAudited(t.Context(), store, did, class, "test-operator", "test", "test traffic policy"); err != nil {
					t.Fatal(err)
				}
				api.SetSafetyPolicyProvider(fakeSafetyPolicyProvider{policy: &relay.LabelPolicy{
					ContentSpraySuspended: label == "content_spray_extreme", ComplaintReceived: label == "complaint_received",
					SuspendReason: "same-content-spray safety rule", HourlyLimitMultiplier: 1,
				}})
				got := api.MemberSendingSafety(t.Context(), did)
				wantAllowed := label == "complaint_received" || class == relaystore.AccountClassEnterprise
				if got == nil || got.SendingAllowed != wantAllowed {
					t.Fatalf("safety = %+v, want sending allowed=%v", got, wantAllowed)
				}
				if label == "content_spray_extreme" && (got.ReasonCode != "osprey_content_spray_extreme" || got.Reason == "" || strings.Contains(got.Reason, "recipient domains")) {
					t.Fatalf("content spray status has the wrong reason: %+v", got)
				}
			})
		}
	}
}

func TestMemberSendingSafetyUnavailableIsNeverGreen(t *testing.T) {
	api, store := testAdminAPI(t)
	did := "did:plc:unavailableaaaaaaaaaaaaa"
	enrollWithAPIKey(t, store, did, "unavailable-console.example")
	api.SetSafetyPolicyProvider(&countingSafetyPolicyProvider{err: errors.New("osprey down")})

	got := api.MemberSendingSafety(context.Background(), did)
	if got == nil || got.SendingAllowed || got.State != "unavailable" || !got.Temporary || got.ReasonCode != "osprey_unavailable" {
		t.Fatalf("MemberSendingSafety = %+v, want honest unavailable state", got)
	}
}

func TestMemberSendingSafetyNilSafe(t *testing.T) {
	var api *API
	if got := api.MemberSendingSafety(context.Background(), "did:plc:x"); got != nil {
		t.Fatalf("nil API MemberSendingSafety = %+v, want nil", got)
	}
	adminAPI, _ := testAdminAPI(t)
	if got := adminAPI.MemberSendingSafety(context.Background(), ""); got != nil {
		t.Fatalf("empty DID MemberSendingSafety = %+v, want nil", got)
	}
}

func TestMemberSendingSafetyMultiBlockExpiry(t *testing.T) {
	t.Run("finite_plus_permanent_reports_no_deadline", func(t *testing.T) {
		api, store := testAdminAPI(t)
		const did = "did:plc:multiblockstd00000000000"
		enrollWithAPIKey(t, store, did, "multiblock.example")
		api.SetSafetyPolicyProvider(fakeSafetyPolicyProvider{policy: &relay.LabelPolicy{
			Suspended:             true,
			DomainSpraySuspended:  true,
			HourlyLimitMultiplier: 1,
			LabelDetails: map[string]relay.OspreyLabelDetail{
				"auto_suspended":         {StartedAt: "2026-01-01T00:00:00Z", ExpiresAt: "2026-01-02T01:00:00Z", RecoveryMode: "automatic_retry"},
				"domain_spray_suspended": {StartedAt: "2026-01-01T02:00:00Z"},
			},
		}})
		got := api.MemberSendingSafety(t.Context(), did)
		if got == nil || got.ExpiresAt != "" || got.RecoveryMode != "operator_review" {
			t.Fatalf("got = %+v, want empty ExpiresAt and operator_review when a permanent block is also active", got)
		}
	})

	t.Run("all_finite_reports_latest_deadline", func(t *testing.T) {
		api, store := testAdminAPI(t)
		const did = "did:plc:multiblockfin00000000000"
		enrollWithAPIKey(t, store, did, "multifinite.example")
		api.SetSafetyPolicyProvider(fakeSafetyPolicyProvider{policy: &relay.LabelPolicy{
			Suspended:             true,
			ContentSpraySuspended: true,
			HourlyLimitMultiplier: 1,
			LabelDetails: map[string]relay.OspreyLabelDetail{
				"auto_suspended":        {StartedAt: "2026-01-01T00:00:00Z", ExpiresAt: "2026-01-02T01:00:00Z", RecoveryMode: "automatic_retry"},
				"content_spray_extreme": {StartedAt: "2026-01-01T03:00:00Z", ExpiresAt: "2026-01-05T00:00:00Z", RecoveryMode: "automatic_retry"},
			},
		}})
		got := api.MemberSendingSafety(t.Context(), did)
		if got == nil || got.ExpiresAt != "2026-01-05T00:00:00Z" || got.RecoveryMode != "automatic_retry" {
			t.Fatalf("got = %+v, want latest ExpiresAt 2026-01-05T00:00:00Z and automatic_retry", got)
		}
	})

	t.Run("enterprise_exempt_permanent_spray_keeps_finite_auto_suspend_deadline", func(t *testing.T) {
		api, store := testAdminAPI(t)
		const did = "did:plc:multiblockent00000000000"
		enrollWithAPIKey(t, store, did, "multient.example")
		if _, err := relaystoretest.SetMemberAccountClassAudited(t.Context(), store, did, relaystore.AccountClassEnterprise, "test-operator", "test", "enterprise"); err != nil {
			t.Fatal(err)
		}
		api.SetSafetyPolicyProvider(fakeSafetyPolicyProvider{policy: &relay.LabelPolicy{
			Suspended:             true,
			DomainSpraySuspended:  true,
			HourlyLimitMultiplier: 1,
			LabelDetails: map[string]relay.OspreyLabelDetail{
				"auto_suspended":         {StartedAt: "2026-01-01T00:00:00Z", ExpiresAt: "2026-01-02T01:00:00Z", RecoveryMode: "automatic_retry"},
				"domain_spray_suspended": {StartedAt: "2026-01-01T02:00:00Z"},
			},
		}})
		got := api.MemberSendingSafety(t.Context(), did)
		if got == nil || got.ExpiresAt != "2026-01-02T01:00:00Z" || got.RecoveryMode != "automatic_retry" {
			t.Fatalf("got = %+v, want finite auto_suspended ExpiresAt when enterprise exempts domain spray", got)
		}
	})
}
