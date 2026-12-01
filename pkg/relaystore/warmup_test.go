// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func testWarmupStore(t *testing.T) *Store {
	t.Helper()
	s, err := newLegacyTestStoreWithOptions(t, filepath.Join(t.TempDir(), "warmup.db"), nil, StoreOptions{
		OperatorWarmupDomains: []string{"operator.example.com", "cooperative.example.com", "comail.at"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestStoreWithoutWarmupDomainsRejectsWrites(t *testing.T) {
	s, err := newLegacyTestStore(t, filepath.Join(t.TempDir(), "unconfigured.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if got := s.WarmupSenderDomains(); len(got) != 0 {
		t.Fatalf("unconfigured domains = %#v, want no approved domains", got)
	}
	_, err = s.InsertOperatorWarmupSend(context.Background(), &OperatorWarmupSend{
		MessageID: "<unconfigured@relay.test>", Recipient: "seed@example.com",
		SenderDomain: "comail.at", FromAddr: "operator@comail.at", Status: OpWarmupQueued,
		CreatedAt: time.Now().UTC(), Kind: OpWarmupOurDomain,
	})
	if !errors.Is(err, ErrOperatorWarmupDomainNotOwned) {
		t.Fatalf("unconfigured warmup write = %v, want ErrOperatorWarmupDomainNotOwned", err)
	}
}

func TestNormalizeWarmupSenderDomains_CustomDeployment(t *testing.T) {
	got := NormalizeWarmupSenderDomains([]string{" Customer.Example ", "customer.example", "mail.customer.example"})
	want := []string{"customer.example", "mail.customer.example"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("custom warmup domains = %#v, want %#v", got, want)
	}
}

func TestInsertOperatorWarmupSend_RejectsNonOwnedWarmupDomain(t *testing.T) {
	s := testWarmupStore(t)
	_, err := s.InsertOperatorWarmupSend(context.Background(), &OperatorWarmupSend{
		MessageID:    "<customer.warmup@relay.test>",
		Recipient:    "seed@example.com",
		SenderDomain: "customer.example",
		FromAddr:     "operator@customer.example",
		Status:       OpWarmupQueued,
		CreatedAt:    time.Now().UTC(),
		Kind:         OpWarmupOurDomain,
	})
	if !errors.Is(err, ErrOperatorWarmupDomainNotOwned) {
		t.Fatalf("InsertOperatorWarmupSend error = %v, want ErrOperatorWarmupDomainNotOwned", err)
	}
}

func TestInsertOperatorWarmupSend_RejectsDomainAuthTest(t *testing.T) {
	s := testWarmupStore(t)
	_, err := s.InsertOperatorWarmupSend(context.Background(), &OperatorWarmupSend{
		MessageID: "<test.test-send@relay.test>", Recipient: "seed@example.com",
		SenderDomain: "customer.example", FromAddr: "test@customer.example",
		Status: OpWarmupQueued, CreatedAt: time.Now().UTC(), Kind: OpDomainAuthTest,
	})
	if !errors.Is(err, ErrDomainAuthTestWarmupLedger) {
		t.Fatalf("InsertOperatorWarmupSend error = %v, want ErrDomainAuthTestWarmupLedger", err)
	}
}

func TestWarmupSeeds_CRUD(t *testing.T) {
	s := testWarmupStore(t)
	ctx := context.Background()

	seeds, err := s.ListWarmupSeeds(ctx)
	if err != nil {
		t.Fatalf("ListWarmupSeeds empty: %v", err)
	}
	if len(seeds) != 0 {
		t.Fatalf("expected 0 seeds, got %d", len(seeds))
	}

	if err := s.InsertWarmupSeed(ctx, "member@example.com"); err != nil {
		t.Fatalf("InsertWarmupSeed: %v", err)
	}

	if err := s.InsertWarmupSeed(ctx, "member@example.com"); err == nil {
		t.Fatalf("expected duplicate insert to fail")
	}

	seeds, err = s.ListWarmupSeeds(ctx)
	if err != nil {
		t.Fatalf("ListWarmupSeeds after insert: %v", err)
	}
	if len(seeds) != 1 {
		t.Fatalf("expected 1 seed, got %d", len(seeds))
	}
	if seeds[0].Email != "member@example.com" || !seeds[0].Active {
		t.Fatalf("unexpected seed: %+v", seeds[0])
	}

	active, err := s.ListActiveWarmupSeeds(ctx)
	if err != nil {
		t.Fatalf("ListActiveWarmupSeeds: %v", err)
	}
	if len(active) != 1 || active[0] != "member@example.com" {
		t.Fatalf("unexpected active seeds: %v", active)
	}

	if err := s.UpdateWarmupSeedActive(ctx, "member@example.com", false); err != nil {
		t.Fatalf("UpdateWarmupSeedActive false: %v", err)
	}
	seeds, err = s.ListWarmupSeeds(ctx)
	if err != nil {
		t.Fatalf("ListWarmupSeeds after deactivate: %v", err)
	}
	if seeds[0].Active {
		t.Fatalf("expected seed to be inactive")
	}
	active, err = s.ListActiveWarmupSeeds(ctx)
	if err != nil {
		t.Fatalf("ListActiveWarmupSeeds after deactivate: %v", err)
	}
	if len(active) != 0 {
		t.Fatalf("expected 0 active seeds, got %d", len(active))
	}

	if err := s.UpdateWarmupSeedActive(ctx, "missing@example.com", true); err == nil {
		t.Fatalf("expected update of missing seed to fail")
	}

	if err := s.DeleteWarmupSeed(ctx, "member@example.com"); err != nil {
		t.Fatalf("DeleteWarmupSeed: %v", err)
	}
	seeds, err = s.ListWarmupSeeds(ctx)
	if err != nil {
		t.Fatalf("ListWarmupSeeds after delete: %v", err)
	}
	if len(seeds) != 0 {
		t.Fatalf("expected 0 seeds after delete, got %d", len(seeds))
	}

	if err := s.DeleteWarmupSeed(ctx, "missing@example.com"); err == nil {
		t.Fatalf("expected delete of missing seed to fail")
	}
}

func TestWarmupSeeds_Bootstrap(t *testing.T) {
	s := testWarmupStore(t)
	ctx := context.Background()

	if err := s.BootstrapWarmupSeeds(ctx, []string{"a@x.test", "b@y.test", ""}); err != nil {
		t.Fatalf("BootstrapWarmupSeeds first: %v", err)
	}
	seeds, err := s.ListWarmupSeeds(ctx)
	if err != nil {
		t.Fatalf("ListWarmupSeeds after bootstrap: %v", err)
	}
	if len(seeds) != 2 {
		t.Fatalf("expected 2 seeds after bootstrap, got %d", len(seeds))
	}

	if err := s.UpdateWarmupSeedActive(ctx, "a@x.test", false); err != nil {
		t.Fatal(err)
	}
	before, err := s.ListWarmupSeeds(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BootstrapWarmupSeeds(ctx, []string{"c@z.test"}); err != nil {
		t.Fatalf("BootstrapWarmupSeeds second: %v", err)
	}
	seeds, err = s.ListWarmupSeeds(ctx)
	if err != nil {
		t.Fatalf("ListWarmupSeeds after second bootstrap: %v", err)
	}
	if len(seeds) != 2 || seeds[0].Email != "a@x.test" || seeds[0].Active {
		t.Fatalf("bootstrap restored a disabled seed: %+v", seeds)
	}
	if !reflect.DeepEqual(seeds, before) {
		t.Fatalf("bootstrap changed existing active/inactive rows: before=%+v after=%+v", before, seeds)
	}
}

func TestOperatorWarmupSends_RecordAndUpdate(t *testing.T) {
	s := testWarmupStore(t)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Second)
	id, err := s.InsertOperatorWarmupSend(ctx, &OperatorWarmupSend{
		MessageID:       "<abc.opwarmup@relay.test>",
		Recipient:       "member@example.com",
		RecipientDomain: "example.com",
		SenderDomain:    "comail.at",
		FromAddr:        "operator@cooperative.example.com",
		Status:          OpWarmupQueued,
		CreatedAt:       now,
	})
	if err != nil {
		t.Fatalf("InsertOperatorWarmupSend: %v", err)
	}
	if id <= 0 {
		t.Fatalf("expected positive id, got %d", id)
	}

	sends, err := s.ListOperatorWarmupSends(ctx, 10, time.Time{})
	if err != nil {
		t.Fatalf("ListOperatorWarmupSends: %v", err)
	}
	if len(sends) != 1 {
		t.Fatalf("expected 1 send, got %d", len(sends))
	}
	if sends[0].Status != OpWarmupQueued {
		t.Fatalf("expected queued status, got %q", sends[0].Status)
	}

	if err := s.UpdateOperatorWarmupSendStatus(ctx, "<abc.opwarmup@relay.test>", OpWarmupSent, 250, ""); err != nil {
		t.Fatalf("UpdateOperatorWarmupSendStatus sent: %v", err)
	}
	sends, err = s.ListOperatorWarmupSends(ctx, 10, time.Time{})
	if err != nil {
		t.Fatalf("ListOperatorWarmupSends after update: %v", err)
	}
	if sends[0].Status != OpWarmupSent || sends[0].SMTPCode != 250 || sends[0].DeliveredAt.IsZero() {
		t.Fatalf("unexpected sent row: %+v", sends[0])
	}

	if err := s.UpdateOperatorWarmupSendStatus(ctx, "<missing@relay.test>", OpWarmupBounced, 550, ""); err == nil {
		t.Fatalf("expected update of missing send to fail")
	}
}

func TestCountOperatorWarmupSends(t *testing.T) {
	s := testWarmupStore(t)
	ctx := context.Background()

	now := time.Now().UTC()
	insertSend := func(status string, created time.Time) {
		t.Helper()
		if _, err := s.InsertOperatorWarmupSend(ctx, &OperatorWarmupSend{
			MessageID:    "<" + status + "-" + created.Format(time.RFC3339Nano) + "@relay.test>",
			Recipient:    "member@example.com",
			SenderDomain: "comail.at",
			FromAddr:     "operator@cooperative.example.com",
			Status:       status,
			CreatedAt:    created,
		}); err != nil {
			t.Fatalf("InsertOperatorWarmupSend %s: %v", status, err)
		}
	}

	insertSend(OpWarmupSent, now.Add(-30*24*time.Hour))
	insertSend(OpWarmupSent, now.Add(-12*time.Hour))
	insertSend(OpWarmupBounced, now.Add(-12*time.Hour))
	insertSend(OpWarmupQueued, now)

	total, sent, bounced, err := s.CountOperatorWarmupSends(ctx, time.Time{})
	if err != nil {
		t.Fatalf("CountOperatorWarmupSends all-time: %v", err)
	}
	if total != 4 || sent != 2 || bounced != 1 {
		t.Fatalf("all-time counts = (%d, %d, %d), want (4, 2, 1)", total, sent, bounced)
	}

	since24h := now.Add(-24 * time.Hour)
	total, sent, bounced, err = s.CountOperatorWarmupSends(ctx, since24h)
	if err != nil {
		t.Fatalf("CountOperatorWarmupSends 24h: %v", err)
	}
	if total != 3 || sent != 1 || bounced != 1 {
		t.Fatalf("24h counts = (%d, %d, %d), want (3, 1, 1)", total, sent, bounced)
	}
}

func TestCountOperatorWarmupSendsByDomain(t *testing.T) {
	s := testWarmupStore(t)
	ctx := context.Background()

	now := time.Now().UTC()
	insertSend := func(recipient, recipientDomain, status string, created time.Time) {
		t.Helper()
		if _, err := s.InsertOperatorWarmupSend(ctx, &OperatorWarmupSend{
			MessageID:       "<" + status + "-" + recipient + "-" + created.Format(time.RFC3339Nano) + "@relay.test>",
			Recipient:       recipient,
			RecipientDomain: recipientDomain,
			SenderDomain:    "comail.at",
			FromAddr:        "operator@cooperative.example.com",
			Status:          status,
			CreatedAt:       created,
		}); err != nil {
			t.Fatalf("InsertOperatorWarmupSend %s: %v", status, err)
		}
	}

	insertSend("member@example.com", "example.com", OpWarmupSent, now.Add(-12*time.Hour))
	insertSend("alex@example.com", "example.com", OpWarmupBounced, now.Add(-6*time.Hour))
	insertSend("kim@example.com", "example.com", OpWarmupSent, now.Add(-1*time.Hour))
	insertSend("member@fastmail.com", "fastmail.com", OpWarmupSent, now.Add(-8*time.Hour))
	insertSend("alex@fastmail.com", "fastmail.com", OpWarmupQueued, now.Add(-30*time.Minute))

	stats, err := s.CountOperatorWarmupSendsByDomain(ctx, time.Time{})
	if err != nil {
		t.Fatalf("CountOperatorWarmupSendsByDomain: %v", err)
	}
	if len(stats) != 2 {
		t.Fatalf("expected 2 domains, got %d: %+v", len(stats), stats)
	}

	if stats[0].Domain != "example.com" || stats[0].Total != 3 || stats[0].Sent != 2 || stats[0].Bounced != 1 {
		t.Fatalf("example.com stat = %+v, want {example.com total=3 sent=2 bounced=1}", stats[0])
	}
	if stats[1].Domain != "fastmail.com" || stats[1].Total != 2 || stats[1].Sent != 1 || stats[1].Bounced != 0 {
		t.Fatalf("fastmail.com stat = %+v, want {fastmail.com total=2 sent=1 bounced=0}", stats[1])
	}

	// LastSend uses enqueue time, including queued sends.
	if stats[0].LastSend.IsZero() || !stats[0].LastSend.After(now.Add(-2*time.Hour)) {
		t.Fatalf("example.com LastSend = %v, want ~1h ago", stats[0].LastSend)
	}

	recent, err := s.CountOperatorWarmupSendsByDomain(ctx, now.Add(-2*time.Hour))
	if err != nil {
		t.Fatalf("CountOperatorWarmupSendsByDomain 2h: %v", err)
	}
	if len(recent) != 2 {
		t.Fatalf("2h window expected 2 domains, got %d: %+v", len(recent), recent)
	}
	if recent[0].Total != 1 || recent[1].Total != 1 {
		t.Fatalf("2h window totals = %d/%d, want 1/1", recent[0].Total, recent[1].Total)
	}

	fresh := testWarmupStore(t)
	empty, err := fresh.CountOperatorWarmupSendsByDomain(ctx, time.Time{})
	if err != nil {
		t.Fatalf("CountOperatorWarmupSendsByDomain empty: %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("empty table expected 0 domains, got %d", len(empty))
	}
}

func TestOperatorWarmupSends_SubjectKindSenderDID(t *testing.T) {
	s := testWarmupStore(t)
	ctx := context.Background()

	now := time.Now().UTC().Truncate(time.Second)

	opID, err := s.InsertOperatorWarmupSend(ctx, &OperatorWarmupSend{
		MessageID:    "<op.warmup@relay.test>",
		Recipient:    "seed@example.com",
		SenderDomain: "comail.at",
		FromAddr:     "operator@cooperative.example.com",
		Status:       OpWarmupQueued,
		CreatedAt:    now,
		Subject:      "Thursday lunch spot",
		Kind:         OpWarmupSharedPlatform,
	})
	if err != nil {
		t.Fatalf("insert shared_platform: %v", err)
	}
	if opID <= 0 {
		t.Fatalf("expected positive op id, got %d", opID)
	}

	memberDID := "did:plc:ourdomain123"
	ourID, err := s.InsertOperatorWarmupSend(ctx, &OperatorWarmupSend{
		MessageID:    "<mem.warmup@relay.test>",
		Recipient:    "seed@example.com",
		SenderDomain: "operator.example.com",
		FromAddr:     "operator@operator.example.com",
		Status:       OpWarmupQueued,
		CreatedAt:    now,
		Subject:      "Re: that article you sent",
		Kind:         OpWarmupOurDomain,
		SenderDID:    memberDID,
	})
	if err != nil {
		t.Fatalf("insert our_domain: %v", err)
	}
	if ourID <= 0 {
		t.Fatalf("expected positive our id, got %d", ourID)
	}

	sends, err := s.ListOperatorWarmupSends(ctx, 10, time.Time{})
	if err != nil {
		t.Fatalf("ListOperatorWarmupSends: %v", err)
	}
	if len(sends) != 2 {
		t.Fatalf("expected 2 sends, got %d", len(sends))
	}

	byID := map[string]OperatorWarmupSend{}
	for _, s := range sends {
		byID[s.MessageID] = s
	}
	op := byID["<op.warmup@relay.test>"]
	if op.Subject != "Thursday lunch spot" {
		t.Errorf("shared_platform subject = %q, want template subject", op.Subject)
	}
	if op.Kind != OpWarmupSharedPlatform {
		t.Errorf("shared_platform kind = %q, want %q", op.Kind, OpWarmupSharedPlatform)
	}
	if op.SenderDID != "" {
		t.Errorf("shared_platform sender_did = %q, want empty", op.SenderDID)
	}

	our := byID["<mem.warmup@relay.test>"]
	if our.Subject != "Re: that article you sent" {
		t.Errorf("our_domain subject = %q, want template subject", our.Subject)
	}
	if our.Kind != OpWarmupOurDomain {
		t.Errorf("our_domain kind = %q, want %q", our.Kind, OpWarmupOurDomain)
	}
	if our.SenderDID != memberDID {
		t.Errorf("our_domain sender_did = %q, want %q", our.SenderDID, memberDID)
	}
}

func TestOperatorWarmupSends_KindDefaultsToSharedPlatform(t *testing.T) {
	s := testWarmupStore(t)
	ctx := context.Background()

	if _, err := s.InsertOperatorWarmupSend(ctx, &OperatorWarmupSend{
		MessageID:    "<legacy@relay.test>",
		Recipient:    "seed@example.com",
		SenderDomain: "comail.at",
		FromAddr:     "operator@cooperative.example.com",
		Status:       OpWarmupQueued,
		CreatedAt:    time.Now().UTC(),
		// Kind intentionally unset.
	}); err != nil {
		t.Fatalf("insert legacy: %v", err)
	}

	sends, err := s.ListOperatorWarmupSends(ctx, 10, time.Time{})
	if err != nil {
		t.Fatalf("ListOperatorWarmupSends: %v", err)
	}
	if len(sends) != 1 {
		t.Fatalf("expected 1 send, got %d", len(sends))
	}
	if sends[0].Kind != OpWarmupSharedPlatform {
		t.Errorf("default kind = %q, want %q", sends[0].Kind, OpWarmupSharedPlatform)
	}
}

func TestWarmupSendsByKindAndSeed(t *testing.T) {
	s := testWarmupStore(t)
	ctx := context.Background()

	now := time.Now().UTC()
	insert := func(msgID, recipient, kind string, created time.Time) {
		t.Helper()
		senderDomain := "comail.at"
		if kind == OpWarmupOurDomain {
			senderDomain = "operator.example.com"
		}
		if _, err := s.InsertOperatorWarmupSend(ctx, &OperatorWarmupSend{
			MessageID:    msgID,
			Recipient:    recipient,
			SenderDomain: senderDomain,
			FromAddr:     "member@" + senderDomain,
			Status:       OpWarmupSent,
			CreatedAt:    created,
			Kind:         kind,
			SenderDID:    "did:plc:x",
		}); err != nil {
			t.Fatalf("insert %s: %v", msgID, err)
		}
	}

	insert("<a@r>", "seed-a@example.com", OpWarmupSharedPlatform, now.Add(-1*time.Hour))
	insert("<b@r>", "seed-a@example.com", OpWarmupSharedPlatform, now.Add(-30*time.Minute))
	insert("<c@r>", "seed-b@example.com", OpWarmupOurDomain, now.Add(-15*time.Minute))

	kinds, err := s.CountWarmupSendsByKind(ctx, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatalf("CountWarmupSendsByKind: %v", err)
	}
	if len(kinds) != 2 {
		t.Fatalf("expected 2 kinds, got %d: %+v", len(kinds), kinds)
	}
	got := map[string]int64{}
	for _, k := range kinds {
		got[k.Kind] = k.Total
	}
	if got[OpWarmupSharedPlatform] != 2 {
		t.Errorf("shared_platform total = %d, want 2", got[OpWarmupSharedPlatform])
	}
	if got[OpWarmupOurDomain] != 1 {
		t.Errorf("our_domain total = %d, want 1", got[OpWarmupOurDomain])
	}

	seeds, err := s.CountWarmupSendsBySeed(ctx, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatalf("CountWarmupSendsBySeed: %v", err)
	}
	if len(seeds) != 2 {
		t.Fatalf("expected 2 seeds, got %d: %+v", len(seeds), seeds)
	}
	if seeds[0].Recipient != "seed-a@example.com" || seeds[0].Total != 2 {
		t.Errorf("seed[0] = %+v, want seed-a total=2", seeds[0])
	}
	if seeds[1].Recipient != "seed-b@example.com" || seeds[1].Total != 1 {
		t.Errorf("seed[1] = %+v, want seed-b total=1", seeds[1])
	}
}

func TestListWarmupOurDomains(t *testing.T) {
	s := testWarmupStore(t)
	ctx := context.Background()

	now := time.Now().UTC()
	insert := func(msgID, domain, did, kind, status string, created time.Time) {
		t.Helper()
		if _, err := s.InsertOperatorWarmupSend(ctx, &OperatorWarmupSend{
			MessageID:    msgID,
			Recipient:    "seed@example.com",
			SenderDomain: domain,
			FromAddr:     "member@" + domain,
			Status:       status,
			CreatedAt:    created,
			Kind:         kind,
			SenderDID:    did,
		}); err != nil {
			t.Fatalf("insert %s: %v", msgID, err)
		}
	}

	insert("<1@r>", "operator.example.com", "did:plc:scott", OpWarmupOurDomain, OpWarmupSent, now.Add(-2*time.Hour))
	insert("<2@r>", "operator.example.com", "did:plc:scott", OpWarmupOurDomain, OpWarmupSent, now.Add(-1*time.Hour))
	insert("<3@r>", "operator.example.com", "did:plc:scott", OpWarmupOurDomain, OpWarmupBounced, now.Add(-30*time.Minute))
	insert("<4@r>", "cooperative.example.com", "did:plc:coop", OpWarmupOurDomain, OpWarmupSent, now.Add(-45*time.Minute))
	insert("<5@r>", "comail.at", "", OpWarmupSharedPlatform, OpWarmupSent, now.Add(-10*time.Minute))
	// The legacy fixture bypasses the writer to test exclusion of historical customer rows.
	insertLegacyOperatorWarmupSend(t, s, &OperatorWarmupSend{
		MessageID:    "<6.test-send@r>",
		Recipient:    "seed@example.com",
		SenderDomain: "customer.example",
		FromAddr:     "test@customer.example",
		Status:       OpWarmupQueued,
		CreatedAt:    now.Add(-5 * time.Minute),
		Kind:         OpDomainAuthTest,
		SenderDID:    "did:plc:customer",
	})

	rows, err := s.ListWarmupOurDomains(ctx)
	if err != nil {
		t.Fatalf("ListWarmupOurDomains: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 our-domain rows, got %d: %+v", len(rows), rows)
	}
	if rows[0].Domain != "operator.example.com" || rows[0].Total != 3 || rows[0].Sent != 2 || rows[0].Bounced != 1 {
		t.Errorf("operator.example.com row = %+v, want {total=3 sent=2 bounced=1}", rows[0])
	}
	if rows[1].Domain != "cooperative.example.com" || rows[1].Total != 1 || rows[1].Sent != 1 {
		t.Errorf("cooperative.example.com row = %+v, want {total=1 sent=1}", rows[1])
	}
	for _, r := range rows {
		if r.SenderDID == "" {
			t.Errorf("our-domain row %q has empty sender_did", r.Domain)
		}
	}
}

func TestUpdateWarmupSendStatusByMessageIDBestEffort(t *testing.T) {
	s := testWarmupStore(t)
	ctx := context.Background()

	if _, err := s.InsertOperatorWarmupSend(ctx, &OperatorWarmupSend{
		MessageID:    "<mem.warmup@relay.test>",
		Recipient:    "seed@example.com",
		SenderDomain: "operator.example.com",
		FromAddr:     "operator@operator.example.com",
		Status:       OpWarmupQueued,
		CreatedAt:    time.Now().UTC(),
		Kind:         OpWarmupOurDomain,
		SenderDID:    "did:plc:mem",
	}); err != nil {
		t.Fatalf("insert: %v", err)
	}

	if err := s.UpdateWarmupSendStatusByMessageIDBestEffort(ctx, "<mem.warmup@relay.test>", OpWarmupSent, 250, ""); err != nil {
		t.Fatalf("update matching: %v", err)
	}
	sends, err := s.ListOperatorWarmupSends(ctx, 10, time.Time{})
	if err != nil {
		t.Fatalf("ListOperatorWarmupSends: %v", err)
	}
	if sends[0].Status != OpWarmupSent || sends[0].SMTPCode != 250 || sends[0].DeliveredAt.IsZero() {
		t.Fatalf("row after update = %+v, want sent/250/delivered_at set", sends[0])
	}

	if err := s.UpdateWarmupSendStatusByMessageIDBestEffort(ctx, "<nonexistent@relay.test>", OpWarmupBounced, 550, "nope"); err != nil {
		t.Errorf("update non-matching: want nil (best-effort), got %v", err)
	}
}

func TestWarmupSeeds_BootstrapFailureRetriesAfterReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bootstrap.db")
	store, err := newLegacyTestStore(t, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if store != nil {
			_ = store.Close()
		}
	})
	if _, err := store.db.Exec(`CREATE TRIGGER reject_second_seed
		BEFORE INSERT ON warmup_seed_addresses WHEN NEW.email = 'b@seed.test'
		BEGIN SELECT RAISE(ABORT, 'test seed insert failure'); END`); err != nil {
		t.Fatal(err)
	}
	input := []string{" a@seed.test ", "", "b@seed.test"}
	if err := store.BootstrapWarmupSeeds(t.Context(), input); err == nil {
		t.Fatal("bootstrap ignored the second insert failure")
	}
	seeds, err := store.ListWarmupSeeds(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(seeds) != 0 {
		t.Errorf("failed bootstrap left %d seeds, want an empty table", len(seeds))
	}
	if _, err := store.db.Exec("DROP TRIGGER reject_second_seed"); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = newLegacyTestStore(t, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BootstrapWarmupSeeds(t.Context(), input); err != nil {
		t.Fatalf("retry after reopen: %v", err)
	}
	seeds, err = store.ListWarmupSeeds(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(seeds) != 2 || seeds[0].Email != "a@seed.test" || seeds[1].Email != "b@seed.test" {
		t.Fatalf("retry after reopen kept an incomplete seed set: %+v", seeds)
	}
}

func TestWarmupSeeds_ConcurrentBootstrapKeepsOneCompleteSet(t *testing.T) {
	store := testWarmupStore(t)
	store.db.SetMaxOpenConns(4)
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, seeds := range [][]string{{"a@seed.test", "b@seed.test"}, {"c@seed.test", "d@seed.test"}} {
		go func() {
			<-start
			// Independent Store values share SQLite's writer reservation.
			other := &Store{db: store.db}
			results <- other.BootstrapWarmupSeeds(t.Context(), seeds)
		}()
	}
	close(start)
	for range 2 {
		if err := <-results; err != nil {
			t.Errorf("concurrent bootstrap failed: %v", err)
		}
	}
	seeds, err := store.ListWarmupSeeds(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(seeds) != 2 {
		t.Fatalf("concurrent initialization produced %d rows: %+v", len(seeds), seeds)
	}
	if !(seeds[0].Email == "a@seed.test" && seeds[1].Email == "b@seed.test") &&
		!(seeds[0].Email == "c@seed.test" && seeds[1].Email == "d@seed.test") {
		t.Fatalf("concurrent initialization mixed seed sets: %+v", seeds)
	}
}

func TestWarmupSeeds_BootstrapDuplicateInputRollsBack(t *testing.T) {
	store := testWarmupStore(t)
	if err := store.BootstrapWarmupSeeds(t.Context(), []string{"a@seed.test", " a@seed.test "}); err == nil {
		t.Fatal("duplicate input must remain an error")
	}
	seeds, err := store.ListWarmupSeeds(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(seeds) != 0 {
		t.Fatalf("duplicate input left a partial seed set: %+v", seeds)
	}
}
