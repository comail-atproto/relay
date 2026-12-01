// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
)

func TestProviderDeliveryHoldLifecycle(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	hold, opened, err := s.EnsureInitialProviderDeliveryHold(ctx, "microsoft", "active S3150 incident")
	if err != nil {
		t.Fatalf("EnsureInitialProviderDeliveryHold: %v", err)
	}
	if !opened || !hold.Active || hold.Provider != "microsoft" {
		t.Fatalf("initial hold = %+v, opened=%t; want active microsoft hold", hold, opened)
	}

	// Initial deployment configuration is one-shot. Once an incident has
	// history, restarts must not create another hold behind the operator's back.
	if _, opened, err := s.EnsureInitialProviderDeliveryHold(ctx, "microsoft", "restart"); err != nil || opened {
		t.Fatalf("second EnsureInitialProviderDeliveryHold opened=%t err=%v, want false/nil", opened, err)
	}

	holdID, held, probe, reason, err := s.CheckProviderDeliveryHold(ctx, "microsoft")
	if err != nil {
		t.Fatalf("CheckProviderDeliveryHold: %v", err)
	}
	if holdID != hold.ID || !held || probe || reason != "active S3150 incident" {
		t.Fatalf("decision = id=%d held=%t probe=%t reason=%q, want active hold %d", holdID, held, probe, reason, hold.ID)
	}

	if granted, err := s.GrantProviderDeliveryProbe(ctx, hold.ID); err != nil || !granted {
		t.Fatalf("GrantProviderDeliveryProbe granted=%t err=%v", granted, err)
	}
	holdID, held, probe, _, err = s.CheckProviderDeliveryHold(ctx, "microsoft")
	if err != nil {
		t.Fatalf("probe CheckProviderDeliveryHold: %v", err)
	}
	if holdID != hold.ID || held || !probe {
		t.Fatalf("probe decision = id=%d held=%t probe=%t, want one allowed probe", holdID, held, probe)
	}
	if err := s.RecordProviderDeliveryProbeResult(ctx, hold.ID, "sent", 250); err != nil {
		t.Fatalf("RecordProviderDeliveryProbeResult: %v", err)
	}

	// The allowance is single-use and a successful probe does not silently
	// release the circuit breaker.
	_, held, probe, _, err = s.CheckProviderDeliveryHold(ctx, "microsoft")
	if err != nil || !held || probe {
		t.Fatalf("post-probe decision held=%t probe=%t err=%v, want held", held, probe, err)
	}

	released, err := s.ReleaseProviderDeliveryHold(ctx, hold.ID, "did:plc:operator", "Microsoft confirmed delisting")
	if err != nil || !released {
		t.Fatalf("ReleaseProviderDeliveryHold released=%t err=%v", released, err)
	}
	_, held, probe, _, err = s.CheckProviderDeliveryHold(ctx, "microsoft")
	if err != nil || held || probe {
		t.Fatalf("released decision held=%t probe=%t err=%v, want unrestricted", held, probe, err)
	}

	rows, err := s.ListProviderDeliveryHolds(ctx, 20)
	if err != nil {
		t.Fatalf("ListProviderDeliveryHolds: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("hold history len=%d, want 1", len(rows))
	}
	got := rows[0]
	if got.Active || got.PreventedCount != 2 || got.LastProbeStatus != "sent" || got.LastProbeSMTPCode != 250 {
		t.Errorf("hold history = %+v, want released with two preventions and successful probe", got)
	}
}

func TestRecordProviderPolicyBlockOpensAndUpdatesOneActiveIncident(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	first, opened, err := s.RecordProviderPolicyBlock(ctx, "microsoft", "s3150", 550)
	if err != nil || !opened {
		t.Fatalf("first block opened=%t err=%v", opened, err)
	}
	second, opened, err := s.RecordProviderPolicyBlock(ctx, "microsoft", "banned_ip", 550)
	if err != nil || opened {
		t.Fatalf("second block opened=%t err=%v, want update", opened, err)
	}
	if second.ID != first.ID || second.BlockCount != 2 || second.Reason != "banned_ip" {
		t.Fatalf("updated hold = %+v, first=%+v", second, first)
	}

	rows, err := s.ListProviderDeliveryHolds(ctx, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || !rows[0].Active {
		t.Fatalf("rows = %+v, want one active incident", rows)
	}
}

func TestProviderDeliveryHoldRejectsUnknownProvider(t *testing.T) {
	s := testStore(t)
	if _, _, err := s.OpenProviderDeliveryHold(context.Background(), "arbitrary-label", "test", "admin"); err == nil {
		t.Fatal("OpenProviderDeliveryHold accepted an unknown provider")
	}
}
