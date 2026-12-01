// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"testing"
	"time"
)

// Reads hide historical customer rows without deleting them on store startup.
func TestWarmupQueriesExcludeLegacyMislabeledDomainAuthTests(t *testing.T) {
	ctx := context.Background()
	s, err := newLegacyTestStoreWithOptions(t, "file::memory:?mode=memory&cache=shared", nil, StoreOptions{OperatorWarmupDomains: []string{"operator.example.com", "cooperative.example.com", "comail.at"}})
	if err != nil {
		t.Fatalf("create database: %v", err)
	}
	defer s.Close()
	now := time.Now().UTC()
	for _, send := range []*OperatorWarmupSend{
		{MessageID: "<legacy.test-send@atmos.email>", Recipient: "seed@example.com", RecipientDomain: "example.com", SenderDomain: "customer.example", FromAddr: "test@customer.example", Status: OpWarmupSent, CreatedAt: now, Kind: OpWarmupOurDomain, SenderDID: "did:plc:customer"},
		{MessageID: "<real.warmup@atmos.email>", Recipient: "seed@example.com", RecipientDomain: "example.com", SenderDomain: "operator.example.com", FromAddr: "operator@operator.example.com", Status: OpWarmupSent, CreatedAt: now, Kind: OpWarmupOurDomain, SenderDID: "did:plc:operator"},
	} {
		if send.SenderDomain == "customer.example" {
			insertLegacyOperatorWarmupSend(t, s, send)
		} else if _, err := s.InsertOperatorWarmupSend(ctx, send); err != nil {
			t.Fatalf("insert fixture send %s: %v", send.MessageID, err)
		}
	}
	rows, err := s.ListOperatorWarmupSends(ctx, 100, time.Time{})
	if err != nil {
		t.Fatalf("list warmup sends: %v", err)
	}
	if len(rows) != 1 || rows[0].MessageID != "<real.warmup@atmos.email>" {
		t.Fatalf("warmup rows = %+v, want only genuine warmup", rows)
	}
	total, sent, _, err := s.CountOperatorWarmupSends(ctx, time.Time{})
	if err != nil {
		t.Fatalf("count warmup sends: %v", err)
	}
	if total != 1 || sent != 1 {
		t.Fatalf("warmup counts = total %d sent %d, want 1/1", total, sent)
	}
	var retained int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM operator_warmup_sends WHERE message_id = ?`, "<legacy.test-send@atmos.email>").Scan(&retained); err != nil {
		t.Fatalf("count retained historical row: %v", err)
	}
	if retained != 1 {
		t.Fatalf("historical row count = %d, want 1 (read filtering must not delete)", retained)
	}
}

func TestWarmupQueriesExcludeNonOwnedWarmupDomain(t *testing.T) {
	ctx := context.Background()
	s, err := newLegacyTestStoreWithOptions(t, "file::memory:?mode=memory&cache=shared", nil, StoreOptions{OperatorWarmupDomains: []string{"operator.example.com", "cooperative.example.com", "comail.at"}})
	if err != nil {
		t.Fatalf("create database: %v", err)
	}
	defer s.Close()
	now := time.Now().UTC()
	for _, send := range []*OperatorWarmupSend{
		{MessageID: "<owned.warmup@atmos.email>", Recipient: "seed@example.com", RecipientDomain: "example.com", SenderDomain: "operator.example.com", FromAddr: "operator@operator.example.com", Status: OpWarmupSent, CreatedAt: now, Kind: OpWarmupOurDomain, SenderDID: "did:plc:operator"},
		{MessageID: "<customer.warmup@atmos.email>", Recipient: "seed@example.com", RecipientDomain: "example.com", SenderDomain: "customer.example", FromAddr: "operator@customer.example", Status: OpWarmupSent, CreatedAt: now, Kind: OpWarmupOurDomain, SenderDID: "did:plc:customer"},
	} {
		if send.SenderDomain == "customer.example" {
			insertLegacyOperatorWarmupSend(t, s, send)
		} else if _, err := s.InsertOperatorWarmupSend(ctx, send); err != nil {
			t.Fatalf("insert fixture send %s: %v", send.MessageID, err)
		}
	}
	rows, err := s.ListOperatorWarmupSends(ctx, 100, time.Time{})
	if err != nil {
		t.Fatalf("list warmup sends: %v", err)
	}
	if len(rows) != 1 || rows[0].SenderDomain != "operator.example.com" {
		t.Fatalf("warmup rows = %+v, want only owned domain", rows)
	}
	ourDomains, err := s.ListWarmupOurDomains(ctx)
	if err != nil {
		t.Fatalf("list our-domain warmup rows: %v", err)
	}
	if len(ourDomains) != 1 || ourDomains[0].Domain != "operator.example.com" {
		t.Fatalf("our-domain rows = %+v, want only owned domain", ourDomains)
	}
}

func TestWarmupStore_CustomDeploymentDomainBoundary(t *testing.T) {
	ctx := context.Background()
	s, err := newLegacyTestStoreWithOptions(t, "file::memory:?mode=memory&cache=shared", nil, StoreOptions{
		OperatorWarmupDomains: []string{"customer.example"},
	})
	if err != nil {
		t.Fatalf("create custom deployment database: %v", err)
	}
	defer s.Close()
	if _, err := s.InsertOperatorWarmupSend(ctx, &OperatorWarmupSend{
		MessageID: "<custom.warmup@atmos.email>", Recipient: "seed@example.com", RecipientDomain: "example.com",
		SenderDomain: "CUSTOMER.EXAMPLE", FromAddr: "operator@customer.example", Status: OpWarmupQueued,
		CreatedAt: time.Now().UTC(), Kind: OpWarmupOurDomain,
	}); err != nil {
		t.Fatalf("custom deployment sender rejected: %v", err)
	}
	if _, err := s.InsertOperatorWarmupSend(ctx, &OperatorWarmupSend{
		MessageID: "<subdomain.warmup@atmos.email>", Recipient: "seed@example.com", RecipientDomain: "example.com",
		SenderDomain: "mail.customer.example", FromAddr: "operator@mail.customer.example", Status: OpWarmupQueued,
		CreatedAt: time.Now().UTC(), Kind: OpWarmupOurDomain,
	}); err == nil {
		t.Fatal("subdomain unexpectedly accepted by exact custom deployment allowlist")
	}
	rows, err := s.ListOperatorWarmupSends(ctx, 100, time.Time{})
	if err != nil {
		t.Fatalf("list custom deployment warmup sends: %v", err)
	}
	if len(rows) != 1 || rows[0].SenderDomain != "customer.example" {
		t.Fatalf("custom deployment rows = %+v, want one exact domain", rows)
	}
}

func TestWarmupStore_EmptyDeploymentAllowlistFailsClosed(t *testing.T) {
	ctx := context.Background()
	s, err := newLegacyTestStoreWithOptions(t, "file::memory:?mode=memory&cache=shared", nil, StoreOptions{
		OperatorWarmupDomains: []string{},
	})
	if err != nil {
		t.Fatalf("create empty deployment database: %v", err)
	}
	defer s.Close()
	if _, err := s.InsertOperatorWarmupSend(ctx, &OperatorWarmupSend{
		MessageID: "<disabled.warmup@atmos.email>", Recipient: "seed@example.com", RecipientDomain: "example.com",
		SenderDomain: "operator.example.com", FromAddr: "operator@operator.example.com", Status: OpWarmupQueued,
		CreatedAt: time.Now().UTC(), Kind: OpWarmupOurDomain,
	}); err == nil {
		t.Fatal("empty deployment allowlist accepted a warmup write")
	}
	rows, err := s.ListOperatorWarmupSends(ctx, 100, time.Time{})
	if err != nil {
		t.Fatalf("list empty deployment warmup sends: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("empty deployment dashboard rows = %+v, want none", rows)
	}
}
