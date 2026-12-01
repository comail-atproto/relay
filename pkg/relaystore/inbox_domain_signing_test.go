// SPDX-License-Identifier: AGPL-3.0-or-later
package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"testing"
)

func TestInboxDomainSigningKeysAreScopedAndIdempotent(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	generated := 0
	generate := func() (DomainSigningKeys, error) {
		generated++
		return DomainSigningKeys{Selector: "selector", RSA: []byte("rsa"), Ed: []byte("ed")}, nil
	}
	first, err := s.ProvisionInboxDomain(ctx, "did:plc:owner", "example.test", "claim", generate)
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.ProvisionInboxDomain(ctx, "did:plc:owner", "example.test", "claim", generate)
	if err != nil || generated != 1 || again.Selector != first.Selector || string(again.RSA) != "rsa" {
		t.Fatalf("replay: %+v, generated=%d, err=%v", again, generated, err)
	}
	if _, err := s.ProvisionInboxDomain(ctx, "did:plc:other", "example.test", "claim", generate); !errors.Is(err, ErrAccountHandoffConflict) {
		t.Fatalf("other owner: %v", err)
	}
	if _, err := s.ProvisionInboxDomain(ctx, "did:plc:owner", "example.test", "other-claim", generate); !errors.Is(err, ErrAccountHandoffConflict) {
		t.Fatalf("other claim: %v", err)
	}
	if _, err := s.GetInboxDomainSigningKeys(ctx, "did:plc:other", "example.test", "claim"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("other owner read: %v", err)
	}
	if _, err := s.GetInboxDomainSigningKeys(ctx, "did:plc:owner", "example.test", "old-claim"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("stale claim read: %v", err)
	}
	if _, err := s.ProvisionDomain(ctx, "did:plc:other", "example.test", "legacy-claim", generate); !errors.Is(err, ErrAccountHandoffConflict) {
		t.Fatalf("legacy provisioning replaced Inbox keys: %v", err)
	}
	insertTestMemberWithDomain(t, s, "did:plc:legacy", "legacy.example")
	if _, err := s.ProvisionInboxDomain(ctx, "did:plc:owner", "legacy.example", "claim", generate); !errors.Is(err, ErrAccountHandoffConflict) {
		t.Fatalf("Inbox provisioning replaced legacy keys: %v", err)
	}
}
