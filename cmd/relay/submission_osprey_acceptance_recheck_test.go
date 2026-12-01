// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"

	"github.com/emersion/go-smtp"
)

func TestAcceptWithOutcomesRejectsOspreyBlockAppliedAfterCheck(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	var blocked atomic.Bool
	var requests atomic.Int64
	ospreyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if blocked.Load() {
			_, _ = w.Write([]byte(`{"labels":{"auto_suspended":{"status":1}}}`))
			return
		}
		_, _ = w.Write([]byte(`{"labels":{}}`))
	}))
	t.Cleanup(ospreyAPI.Close)
	rig.h.ospreyEnforcer = relay.NewOspreyEnforcer(ospreyAPI.URL, &http.Client{Timeout: time.Second})

	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])
	from := "alice@" + rig.domain
	to := []string{"bob@example.test"}
	if err := rig.h.Check(t.Context(), member, from, to[0]); err != nil {
		t.Fatalf("initial Check: %v", err)
	}

	if got := requests.Load(); got != 1 {
		t.Fatalf("Osprey requests after Check = %d, want 1", got)
	}
	blocked.Store(true)

	_, err = rig.h.AcceptWithOutcomes(t.Context(), member, from, to, []byte("Subject: hi\r\n\r\nhello\r\n"))
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
		t.Fatalf("acceptance-time policy change error = %v, want SMTP 550", err)
	}
	if depth := rig.h.queue.Depth(); depth != 0 {
		t.Fatalf("queue depth = %d, want 0 after acceptance-time Osprey block", depth)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("Osprey requests after final acceptance = %d, want 2 authoritative checks", got)
	}
}

func TestAcceptWithOutcomesRejectsDomainSprayAfterEnterpriseExemptionIsRevoked(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	if _, err := relaystoretest.SetMemberAccountClassAudited(t.Context(), rig.store, rig.did,
		relaystore.AccountClassEnterprise, "test-operator", "test", "grant test exemption"); err != nil {
		t.Fatalf("grant enterprise class: %v", err)
	}
	var requests atomic.Int64
	ospreyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 2 {
			if _, err := relaystoretest.SetMemberAccountClassAudited(t.Context(), rig.store, rig.did,
				relaystore.AccountClassStandard, "test-operator", "test", "revoke test exemption"); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"labels":{"domain_spray_suspended":{"status":1}}}`))
	}))
	t.Cleanup(ospreyAPI.Close)
	rig.h.ospreyEnforcer = relay.NewOspreyEnforcer(ospreyAPI.URL, &http.Client{Timeout: time.Second})

	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])
	from := "alice@" + rig.domain
	to := []string{"bob@example.test"}
	if err := rig.h.Check(t.Context(), member, from, to[0]); err != nil {
		t.Fatalf("enterprise Check: %v", err)
	}

	_, err = rig.h.AcceptWithOutcomes(t.Context(), member, from, to, []byte("Subject: hi\r\n\r\nhello\r\n"))
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
		t.Fatalf("acceptance after enterprise downgrade error = %v, want SMTP 550", err)
	}
	if depth := rig.h.queue.Depth(); depth != 0 {
		t.Fatalf("queue depth = %d, want 0 after enterprise exemption revocation", depth)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("Osprey requests = %d, want Check plus final authoritative refresh", got)
	}
}

func TestAcceptWithOutcomesRejectsAccountSuspendedAfterCheck(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	ospreyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"labels":{}}`))
	}))
	t.Cleanup(ospreyAPI.Close)
	rig.h.ospreyEnforcer = relay.NewOspreyEnforcer(ospreyAPI.URL, &http.Client{Timeout: time.Second})

	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])
	from := "alice@" + rig.domain
	to := []string{"bob@example.test"}
	if err := rig.h.Check(t.Context(), member, from, to[0]); err != nil {
		t.Fatalf("initial Check: %v", err)
	}

	if err := relaystoretest.UpdateMemberStatus(t.Context(), rig.store, rig.did, relaystore.StatusSuspended, "test"); err != nil {
		t.Fatalf("suspend member: %v", err)
	}

	_, err = rig.h.AcceptWithOutcomes(t.Context(), member, from, to, []byte("Subject: hi\r\n\r\nhello\r\n"))
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
		t.Fatalf("acceptance after account suspension error = %v, want SMTP 550", err)
	}
	if depth := rig.h.queue.Depth(); depth != 0 {
		t.Fatalf("queue depth = %d, want 0 after account suspension", depth)
	}
}

func TestAcceptWithOutcomesRejectsRelayGateChangesWhenOspreyDisabled(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*testing.T, *sendAPITestRig)
	}{
		{
			name: "account suspended",
			mutate: func(t *testing.T, rig *sendAPITestRig) {
				if err := relaystoretest.UpdateMemberStatus(t.Context(), rig.store, rig.did, relaystore.StatusSuspended, "test suspension"); err != nil {
					t.Fatalf("suspend member: %v", err)
				}
			},
		},
		{
			name: "deletion requested",
			mutate: func(t *testing.T, rig *sendAPITestRig) {
				if _, err := relaystoretest.CreateDeletionRequest(t.Context(), rig.store, rig.did, "member request", time.Now().UTC(), 24*time.Hour); err != nil {
					t.Fatalf("request deletion: %v", err)
				}
			},
		},
		{
			name: "domain paused",
			mutate: func(t *testing.T, rig *sendAPITestRig) {
				if err := rig.store.PauseDomain(t.Context(), rig.domain, "test reputation pause"); err != nil {
					t.Fatalf("pause domain: %v", err)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rig := newSendAPITestRig(t).withPipeline(t)
			if rig.h.ospreyEnforcer != nil {
				t.Fatal("test requires Osprey to be disabled")
			}
			mwd, err := rig.h.Lookup(t.Context(), rig.did)
			if err != nil {
				t.Fatalf("Lookup: %v", err)
			}
			member := buildSendAuthMember(mwd, &mwd.Domains[0])
			from := "alice@" + rig.domain
			to := []string{"bob@example.test"}
			if err := rig.h.Check(t.Context(), member, from, to[0]); err != nil {
				t.Fatalf("initial Check: %v", err)
			}

			tc.mutate(t, rig)
			_, err = rig.h.AcceptWithOutcomes(t.Context(), member, from, to, []byte("Subject: hi\r\n\r\nhello\r\n"))
			var smtpErr *smtp.SMTPError
			if !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
				t.Fatalf("acceptance after %s = %v, want SMTP 550", tc.name, err)
			}
			if depth := rig.h.queue.Depth(); depth != 0 {
				t.Fatalf("queue depth = %d, want 0 after %s", depth, tc.name)
			}
		})
	}
}

func TestAcceptWithOutcomesRejectsDomainRemovedFromStaleSMTPSession(t *testing.T) {
	for _, ospreyEnabled := range []bool{false, true} {
		for _, keyScope := range []string{"domain-pinned", "all-domains"} {
			for _, mutation := range []string{"deleted", "reassigned"} {
				name := fmt.Sprintf("osprey=%t/key=%s/domain=%s", ospreyEnabled, keyScope, mutation)
				t.Run(name, func(t *testing.T) {
					rig := newSendAPITestRig(t).withPipeline(t)
					if ospreyEnabled {
						ospreyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
							w.Header().Set("Content-Type", "application/json")
							_, _ = w.Write([]byte(`{"labels":{}}`))
						}))
						t.Cleanup(ospreyAPI.Close)
						rig.h.ospreyEnforcer = relay.NewOspreyEnforcer(ospreyAPI.URL, ospreyAPI.Client())
					}

					mwd, err := rig.h.Lookup(t.Context(), rig.did)
					if err != nil {
						t.Fatalf("Lookup: %v", err)
					}
					// Both SMTP key scopes materialize this same AuthMember before
					// DATA. It deliberately remains stale across domain removal.
					member := buildSendAuthMember(mwd, &mwd.Domains[0])
					from := "alice@" + rig.domain
					to := []string{"bob@example.test"}
					if err := rig.h.Check(t.Context(), member, from, to[0]); err != nil {
						t.Fatalf("initial Check: %v", err)
					}
					if err := relaystoretest.DeleteMemberDomain(t.Context(), rig.store, rig.did, rig.domain); err != nil {
						t.Fatalf("DeleteMemberDomain: %v", err)
					}
					if mutation == "reassigned" {
						const newDID = "did:plc:domainreassigned234567abc"
						if err := relaystoretest.InsertMember(t.Context(), rig.store, &relaystore.Member{
							DID: newDID, Status: relaystore.StatusActive, HourlyLimit: 100, DailyLimit: 1000,
							CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
						}); err != nil {
							t.Fatalf("InsertMember(new owner): %v", err)
						}
						if err := relaystoretest.InsertMemberDomain(t.Context(), rig.store, &relaystore.MemberDomain{
							DID: newDID, Domain: rig.domain, APIKeyHash: []byte("new-owner-hash"),
							DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), DKIMSelector: "selector",
							CreatedAt: time.Now().UTC(),
						}); err != nil {
							t.Fatalf("InsertMemberDomain(new owner): %v", err)
						}
					}

					_, err = rig.h.AcceptWithOutcomes(t.Context(), member, from, to, []byte("Subject: hi\r\n\r\nhello\r\n"))
					var smtpErr *smtp.SMTPError
					if !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
						t.Fatalf("acceptance with stale %s session after domain %s = %v, want SMTP 550", keyScope, mutation, err)
					}
					if depth := rig.h.queue.Depth(); depth != 0 {
						t.Fatalf("queue depth = %d, want 0", depth)
					}
				})
			}
		}
	}
}

func TestAcceptWithOutcomesRejectsDomainPausedDuringFinalOspreyRefresh(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	var requests atomic.Int64
	ospreyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 2 {
			if err := rig.store.PauseDomain(t.Context(), rig.domain, "test reputation pause"); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"labels":{}}`))
	}))
	t.Cleanup(ospreyAPI.Close)
	rig.h.ospreyEnforcer = relay.NewOspreyEnforcer(ospreyAPI.URL, &http.Client{Timeout: time.Second})

	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])
	from := "alice@" + rig.domain
	to := []string{"bob@example.test"}
	if err := rig.h.Check(t.Context(), member, from, to[0]); err != nil {
		t.Fatalf("initial Check: %v", err)
	}

	_, err = rig.h.AcceptWithOutcomes(t.Context(), member, from, to, []byte("Subject: hi\r\n\r\nhello\r\n"))
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
		t.Fatalf("acceptance after domain pause error = %v, want SMTP 550", err)
	}
	if depth := rig.h.queue.Depth(); depth != 0 {
		t.Fatalf("queue depth = %d, want 0 after final domain pause", depth)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("Osprey requests = %d, want Check plus final authoritative refresh", got)
	}
}

func TestAcceptWithOutcomesDefersWhenFinalAccountPolicyCannotBeRead(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	var ospreyRequests atomic.Int64
	ospreyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		ospreyRequests.Add(1)
		// Fail the store after the early suppression check, just before the
		// final account policy read.
		if err := rig.store.Close(); err != nil {
			t.Errorf("close store: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"labels":{}}`))
	}))
	t.Cleanup(ospreyAPI.Close)
	rig.h.ospreyEnforcer = relay.NewOspreyEnforcer(ospreyAPI.URL, &http.Client{Timeout: time.Second})

	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])
	_, err = rig.h.AcceptWithOutcomes(t.Context(), member, "alice@"+rig.domain,
		[]string{"bob@example.test"},
		[]byte("X-Atmos-Category: mfa-otp\r\nSubject: hi\r\n\r\nhello\r\n"))
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 451 {
		t.Fatalf("acceptance with unavailable account policy = %v, want SMTP 451", err)
	}
	if depth := rig.h.queue.Depth(); depth != 0 {
		t.Fatalf("queue depth = %d, want 0 when final account policy is unavailable", depth)
	}
	if got := ospreyRequests.Load(); got != 1 {
		t.Fatalf("Osprey requests = %d, want 1 authoritative check before account policy read fails", got)
	}
}

func TestSendAPIFinalAccountGateErrorsAreStable(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(*sendAPITestRig) error
		wantStatus int
		wantCode   string
	}{
		{
			name: "account becomes inactive",
			mutate: func(rig *sendAPITestRig) error {
				return relaystoretest.UpdateMemberStatus(t.Context(), rig.store, rig.did, relaystore.StatusSuspended, "test suspension")
			},
			wantStatus: http.StatusForbidden,
			wantCode:   "SUSPENDED",
		},
		{
			name: "account policy store becomes unavailable",
			mutate: func(rig *sendAPITestRig) error {
				return rig.store.Close()
			},
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   "TEMPORARILY_UNAVAILABLE",
		},
		{
			name: "domain becomes paused",
			mutate: func(rig *sendAPITestRig) error {
				return rig.store.PauseDomain(t.Context(), rig.domain, "test reputation pause")
			},
			wantStatus: http.StatusForbidden,
			wantCode:   "SUSPENDED",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rig := newSendAPITestRig(t).withPipeline(t)
			var requests atomic.Int64
			ospreyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if requests.Add(1) == 2 {
					if err := tc.mutate(rig); err != nil {
						http.Error(w, err.Error(), http.StatusInternalServerError)
						return
					}
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"labels":{}}`))
			}))
			t.Cleanup(ospreyAPI.Close)
			rig.h.ospreyEnforcer = relay.NewOspreyEnforcer(ospreyAPI.URL, &http.Client{Timeout: time.Second})

			rec := httptest.NewRecorder()
			rig.h.HandleSendAPI(rec, authedRequest(rig, validBody(rig)))
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body=%q", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if got := decodeError(rec.Body.Bytes()); got.Code != tc.wantCode {
				t.Fatalf("error code = %q, want %q; body=%q", got.Code, tc.wantCode, rec.Body.String())
			}
			if depth := rig.h.queue.Depth(); depth != 0 {
				t.Fatalf("queue depth = %d, want 0", depth)
			}
		})
	}
}
