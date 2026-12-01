// SPDX-License-Identifier: AGPL-3.0-or-later

package admincontrol

import (
	"context"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestProviderControlEffectsStayWithCommittedAuthorityState(t *testing.T) {
	database := relaystoretest.New(t)
	var wakes []string
	states := make(map[string]bool)
	store := &OperatorStore{Store: database, WakeProvider: func(provider string) { wakes = append(wakes, provider) }, ProviderStateChanged: func(provider string, active bool) { states[provider] = active }}
	hold, _, err := store.OpenProviderDeliveryHold(context.Background(), "microsoft", "test", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if !states["microsoft"] || len(wakes) != 0 {
		t.Fatal("opening a hold lost its state or woke deliveries")
	}
	if ok, err := store.GrantProviderDeliveryProbe(context.Background(), hold.ID); err != nil || !ok {
		t.Fatalf("probe=%t %v", ok, err)
	}
	if len(wakes) != 1 || wakes[0] != "microsoft" {
		t.Fatalf("probe wakes=%v", wakes)
	}
	if ok, err := store.ReleaseProviderDeliveryHold(context.Background(), hold.ID, "did:plc:admin", "test"); err != nil || !ok {
		t.Fatalf("release=%t %v", ok, err)
	}
	if states["microsoft"] || len(wakes) != 2 {
		t.Fatal("release effects did not match committed state")
	}
	_, _ = store.GrantProviderDeliveryProbe(context.Background(), -1)
	if len(wakes) != 2 {
		t.Fatal("failed mutation woke a queue")
	}
}
