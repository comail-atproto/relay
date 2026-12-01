// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestWarmupSeedSource_MemberUsesActiveStoredSeeds(t *testing.T) {
	store := newMemberWarmupTestStore(t)
	for _, seed := range []string{"seed@example.com", "active@receiver.test"} {
		if err := store.InsertWarmupSeed(t.Context(), seed); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.UpdateWarmupSeedActive(t.Context(), "seed@example.com", false); err != nil {
		t.Fatal(err)
	}
	w := memberWarmupTestSender(t, store, "did:plc:seed-source", "operator.example.com")
	member, err := w.memberLookup(t.Context(), "did:plc:seed-source")
	if err != nil {
		t.Fatal(err)
	}
	domain := member.Domains[0]
	keys := domain.DKIMKeys
	serveTestDKIMRecords(t, map[string]string{
		keys.RSASelectorName() + "._domainkey." + domain.Domain + ".": keys.RSADNSRecord(),
		keys.EdSelectorName() + "._domainkey." + domain.Domain + ".":  keys.EdDNSRecord(),
	})
	for _, configured := range [][]string{{"seed@example.com"}, nil} {
		w.seedAddresses = configured
		for _, send := range []func() (*WarmupResult, error){
			func() (*WarmupResult, error) { return w.SendOne(t.Context(), "did:plc:seed-source", 0) },
			func() (*WarmupResult, error) { return w.SendBatch(t.Context(), "did:plc:seed-source") },
		} {
			result, err := send()
			if err != nil || result == nil || result.Sent != 1 {
				t.Errorf("stored seed with config %v: result=%+v error=%v", configured, result, err)
			}
		}
	}
	sends, err := store.ListOperatorWarmupSends(t.Context(), 10, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(sends) != 4 {
		t.Errorf("recorded sends = %d, want 4", len(sends))
	}
	for _, send := range sends {
		if send.Recipient != "active@receiver.test" {
			t.Errorf("sent to %q, want the active stored seed", send.Recipient)
		}
	}
	seeds, err := store.ListWarmupSeeds(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(seeds) != 2 {
		t.Fatalf("stored seeds = %d, want active and inactive rows", len(seeds))
	}
	for _, seed := range seeds {
		if seed.Email == "seed@example.com" && seed.Active {
			t.Error("disabled seed was reactivated")
		}
	}
}

func TestWarmupSeedSource_EmptyOrUnavailableStoreStopsAllLanes(t *testing.T) {
	store := newMemberWarmupTestStore(t)
	if err := store.InsertWarmupSeed(t.Context(), "seed@example.com"); err != nil {
		t.Fatal(err)
	}
	w := memberWarmupTestSender(t, store, "did:plc:seed-source", "operator.example.com")
	lookups := 0
	w.ownedSenderDomains["comail.at"] = struct{}{}
	w.memberLookup = func(ctx context.Context, did string) (*MemberWithDomains, error) {
		lookups++
		return nil, errors.New("member lookup reached before seed selection")
	}
	if err := store.UpdateWarmupSeedActive(t.Context(), "seed@example.com", false); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"inactive", "deleted", "unavailable"} {
		t.Run(state, func(t *testing.T) {
			switch state {
			case "deleted":
				if err := store.DeleteWarmupSeed(t.Context(), "seed@example.com"); err != nil {
					t.Fatal(err)
				}
			case "unavailable":
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
			}
			before := w.queue.Depth()
			for _, lane := range []struct {
				name string
				run  func() (*WarmupResult, error)
			}{
				{"member drip", func() (*WarmupResult, error) { return w.SendOne(t.Context(), "did:plc:seed-source", 0) }},
				{"member batch", func() (*WarmupResult, error) { return w.SendBatch(t.Context(), "did:plc:seed-source") }},
				{"platform batch", func() (*WarmupResult, error) { return w.SendOperatorBatch(t.Context()) }},
			} {
				result, err := lane.run()
				if err == nil || result != nil {
					t.Errorf("%s accepted unavailable seeds: result=%+v error=%v", lane.name, result, err)
				}
			}
			if lookups != 0 || w.queue.Depth() != before || w.SeedCount() != 0 {
				t.Errorf("unavailable seeds caused lookups=%d, queue=%d (was %d), count=%d",
					lookups, w.queue.Depth(), before, w.SeedCount())
			}
		})
	}
}
