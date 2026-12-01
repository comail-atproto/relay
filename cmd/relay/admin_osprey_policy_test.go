// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestAuthoritativeOspreySafetyPolicyCheckBypassesFreshClearAndFailsClosed(t *testing.T) {
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatalf("preparedCommandStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	const did = "did:plc:warmuppolicycheck12345"
	const domain = "warmup-policy.example"
	now := time.Now().UTC()
	if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassStandard,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(t.Context(), store, &relaystore.MemberDomain{
		DID: did, Domain: domain, APIKeyHash: []byte("hash"), DKIMRSAPriv: []byte("rsa"),
		DKIMEdPriv: []byte("ed"), DKIMSelector: "selector", CreatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}
	var mode atomic.Int32
	var requests atomic.Int64
	ospreyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		switch mode.Load() {
		case 0:
			_, _ = w.Write([]byte(`{"labels":{}}`))
		case 1:
			_, _ = w.Write([]byte(`{"labels":{"auto_suspended":{"status":1}}}`))
		default:
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(ospreyAPI.Close)

	check := authoritativeMemberSafetyPolicyCheck(store, relay.NewOspreyEnforcer(ospreyAPI.URL, ospreyAPI.Client()))
	if err := check(t.Context(), did, domain); err != nil {
		t.Fatalf("initial clear check: %v", err)
	}
	mode.Store(1)
	if err := check(context.Background(), did, domain); err == nil {
		t.Fatal("fresh cached clear policy admitted a newly suspended warmup send")
	}
	mode.Store(2)
	if err := check(context.Background(), did, domain); err == nil {
		t.Fatal("warmup safety check served stale policy during an Osprey outage")
	}
	if got := requests.Load(); got != 3 {
		t.Fatalf("Osprey requests = %d, want one live query per warmup check", got)
	}
}

func TestRelayOriginatedMemberSendLanesUseAuthoritativeOspreyPolicy(t *testing.T) {
	tests := []struct {
		name string
		run  func(*relay.WarmupSender) error
	}{
		{name: "scheduled warmup", run: func(w *relay.WarmupSender) error {
			_, err := w.SendOne(context.Background(), "did:plc:warmup", 0)
			return err
		}},
		{name: "manual warmup batch", run: func(w *relay.WarmupSender) error {
			_, err := w.SendBatch(context.Background(), "did:plc:warmup")
			return err
		}},
		{name: "dashboard test send", run: func(w *relay.WarmupSender) error {
			_, err := w.SendTestEmail(context.Background(), "did:plc:warmup", "forum.example", "admin@example.test")
			return err
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store, err := preparedCommandStore(t)
			if err != nil {
				t.Fatalf("preparedCommandStore: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			now := time.Now().UTC()
			if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{
				DID: "did:plc:warmup", Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassStandard,
				CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatalf("InsertMember: %v", err)
			}
			if err := relaystoretest.InsertMemberDomain(t.Context(), store, &relaystore.MemberDomain{
				DID: "did:plc:warmup", Domain: "forum.example", APIKeyHash: []byte("hash"),
				DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), DKIMSelector: "selector", CreatedAt: now,
			}); err != nil {
				t.Fatalf("InsertMemberDomain: %v", err)
			}
			var mode atomic.Int32
			var requests atomic.Int64
			ospreyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				switch mode.Load() {
				case 0:
					_, _ = w.Write([]byte(`{"labels":{}}`))
				case 1:
					_, _ = w.Write([]byte(`{"labels":{"auto_suspended":{"status":1}}}`))
				default:
					http.Error(w, "unavailable", http.StatusServiceUnavailable)
				}
			}))
			t.Cleanup(ospreyAPI.Close)
			enforcer := relay.NewOspreyEnforcer(ospreyAPI.URL, ospreyAPI.Client())
			if policy, err := enforcer.GetPolicy(t.Context(), "did:plc:warmup"); err != nil || relay.PolicyBlocksAccount(policy, relaystore.AccountClassStandard) {
				t.Fatalf("prime clear cache: policy=%+v err=%v", policy, err)
			}
			sender := relay.NewWarmupSender(relay.WarmupConfig{
				SeedAddresses:      []string{"seed@example.test"},
				OwnedSenderDomains: []string{"forum.example"},
				MemberLookup: func(context.Context, string) (*relay.MemberWithDomains, error) {
					return &relay.MemberWithDomains{
						DID: "did:plc:warmup", Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassStandard,
						Domains: []relay.DomainInfo{{Domain: "forum.example"}},
					}, nil
				},
				SafetyPolicyCheck: authoritativeMemberSafetyPolicyCheck(store, enforcer),
			})

			mode.Store(1)
			if err := tt.run(sender); err == nil {
				t.Fatal("fresh cached clear policy admitted send after live suspension")
			}
			mode.Store(2)
			if err := tt.run(sender); err == nil {
				t.Fatal("send lane served stale policy during Osprey outage")
			}
			if got := requests.Load(); got != 3 {
				t.Fatalf("Osprey requests = %d, want priming query plus two live lane checks", got)
			}
		})
	}
}

func TestRelayOriginatedMemberSendLanesReloadRelayStateWithoutOsprey(t *testing.T) {
	tests := []struct {
		name string
		run  func(*relay.WarmupSender) error
	}{
		{name: "scheduled warmup", run: func(w *relay.WarmupSender) error {
			_, err := w.SendOne(context.Background(), "did:plc:warmup", 0)
			return err
		}},
		{name: "manual warmup batch", run: func(w *relay.WarmupSender) error {
			_, err := w.SendBatch(context.Background(), "did:plc:warmup")
			return err
		}},
		{name: "dashboard test send", run: func(w *relay.WarmupSender) error {
			_, err := w.SendTestEmail(context.Background(), "did:plc:warmup", "forum.example", "admin@example.test")
			return err
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store, err := preparedCommandStore(t)
			if err != nil {
				t.Fatalf("preparedCommandStore: %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			now := time.Now().UTC()
			if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{
				DID: "did:plc:warmup", Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassStandard,
				CreatedAt: now, UpdatedAt: now,
			}); err != nil {
				t.Fatalf("InsertMember: %v", err)
			}
			if err := relaystoretest.InsertMemberDomain(t.Context(), store, &relaystore.MemberDomain{
				DID: "did:plc:warmup", Domain: "forum.example", APIKeyHash: []byte("hash"),
				DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"), DKIMSelector: "selector", CreatedAt: now,
			}); err != nil {
				t.Fatalf("InsertMemberDomain: %v", err)
			}
			if err := relaystoretest.UpdateMemberStatus(t.Context(), store, "did:plc:warmup", relaystore.StatusSuspended, "concurrent suspension"); err != nil {
				t.Fatalf("UpdateMemberStatus: %v", err)
			}
			sender := relay.NewWarmupSender(relay.WarmupConfig{
				SeedAddresses:      []string{"seed@example.test"},
				OwnedSenderDomains: []string{"forum.example"},
				MemberLookup: func(context.Context, string) (*relay.MemberWithDomains, error) {
					return &relay.MemberWithDomains{
						DID: "did:plc:warmup", Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassStandard,
						Domains: []relay.DomainInfo{{Domain: "forum.example"}},
					}, nil
				},
				SafetyPolicyCheck: authoritativeMemberSafetyPolicyCheck(store, nil),
			})
			if err := tt.run(sender); err == nil {
				t.Fatal("stale member lookup admitted send after live account suspension")
			}
		})
	}
}

func TestRelayOriginatedPolicyUsesAccountClassReloadedAfterOsprey(t *testing.T) {
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatalf("preparedCommandStore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	const did = "did:plc:warmupclassreload1234"
	const domain = "warmup-class.example"
	now := time.Now().UTC()
	if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive, AccountClass: relaystore.AccountClassEnterprise,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(t.Context(), store, &relaystore.MemberDomain{
		DID: did, Domain: domain, APIKeyHash: []byte("hash"), DKIMRSAPriv: []byte("rsa"),
		DKIMEdPriv: []byte("ed"), DKIMSelector: "selector", CreatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}
	ospreyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, err := relaystoretest.SetMemberAccountClassAudited(t.Context(), store, did, relaystore.AccountClassStandard, "test", "test", "revoke exception"); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"labels":{"domain_spray_suspended":{"status":1}}}`))
	}))
	t.Cleanup(ospreyAPI.Close)
	check := authoritativeMemberSafetyPolicyCheck(store, relay.NewOspreyEnforcer(ospreyAPI.URL, ospreyAPI.Client()))
	if err := check(t.Context(), did, domain); err == nil {
		t.Fatal("stale enterprise class admitted domain-spray-blocked send after live downgrade")
	}
}
