// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

// newMemberWarmupTestStore builds an in-memory relaystore for the member
// warmup persistence tests.
func newMemberWarmupTestStore(t *testing.T) *relaystore.Store {
	t.Helper()
	s, err := relaystoretest.OpenWithOptions(t, nil, relaystore.StoreOptions{
		OperatorWarmupDomains: []string{"operator.example.com", "cooperative.example.com", "comail.at"},
	})
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// memberWarmupTestSender builds a WarmupSender configured like production
// member warming: a memberLookup returning one domain, a real queue, and
// the store wired so member sends persist on the unified record.
func memberWarmupTestSender(t *testing.T, store *relaystore.Store, did, domain string) *WarmupSender {
	t.Helper()
	if err := store.BootstrapWarmupSeeds(t.Context(), []string{"seed@example.com"}); err != nil {
		t.Fatal(err)
	}
	keys, err := GenerateDKIMKeys("memtest20260626")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys: %v", err)
	}
	q := NewQueue(func(_ DeliveryResult) {}, QueueConfig{MaxRetries: 1})
	w := NewWarmupSender(WarmupConfig{
		SeedAddresses:      []string{"seed@example.com"},
		FromLocalParts:     []string{"scott"},
		OwnedSenderDomains: []string{domain},
		MemberLookup: func(ctx context.Context, d string) (*MemberWithDomains, error) {
			return &MemberWithDomains{
				DID:     d,
				Domains: []DomainInfo{{Domain: domain, DKIMKeys: keys}},
			}, nil
		},
		OperatorKeys:       keys,
		OperatorDKIMDomain: "comail.at",
		RelayDomain:        "comail.at",
		Queue:              q,
	})
	w.SetStore(store)
	return w
}

func TestMemberWarmupSend_BlocksDomainOutsideOperatorAllowlist(t *testing.T) {
	store := newMemberWarmupTestStore(t)
	w := memberWarmupTestSender(t, store, "did:plc:customer", "customer.example")
	w.ownedSenderDomains = map[string]struct{}{"operator.example.com": {}}

	res, err := w.SendOne(context.Background(), "did:plc:customer", 0)
	if !errors.Is(err, ErrWarmupDomainNotOwned) {
		t.Fatalf("SendOne error = %v, want ErrWarmupDomainNotOwned", err)
	}
	if res != nil {
		t.Fatalf("SendOne result = %+v, want nil", res)
	}
	if w.queue.Depth() != 0 {
		t.Fatalf("queue depth = %d, want 0", w.queue.Depth())
	}
}

func TestMemberWarmupSendBatch_BlocksDomainOutsideOperatorAllowlist(t *testing.T) {
	store := newMemberWarmupTestStore(t)
	w := memberWarmupTestSender(t, store, "did:plc:customer", "customer.example")
	w.ownedSenderDomains = map[string]struct{}{"operator.example.com": {}}
	res, err := w.SendBatch(context.Background(), "did:plc:customer")
	if !errors.Is(err, ErrWarmupDomainNotOwned) || res != nil {
		t.Fatalf("SendBatch result=%+v error=%v, want ErrWarmupDomainNotOwned and nil result", res, err)
	}
}

func TestDomainAuthenticationTest_DoesNotPersistWarmupRecord(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "relay.sqlite")
	store, err := relaystoretest.OpenPath(t, dbPath)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	ctx := context.Background()
	w := memberWarmupTestSender(t, store, "did:plc:customer", "customer.example")

	w.recordDomainSend(ctx, "did:plc:customer", "test@customer.example", "receiver@example.com",
		"<1.test-send@atmos.email>", "Test from customer.example", relaystore.OpDomainAuthTest, "customer.example")

	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open raw relay database: %v", err)
	}
	t.Cleanup(func() { raw.Close() })
	var records int
	if err := raw.QueryRowContext(ctx, `SELECT COUNT(*) FROM operator_warmup_sends`).Scan(&records); err != nil {
		t.Fatalf("count raw operator warmup records: %v", err)
	}
	if records != 0 {
		t.Fatalf("raw operator warmup records = %d, want 0 for a domain-authentication test", records)
	}
}

// TestMemberWarmupSend_RecordsOurDomainRow is the core
// second-pass assertion: a MEMBER warmup send (SendOne) is RECORDED on the
// unified warming record with kind='our_domain', the member DID in
// sender_did, and the chosen template subject — not just logged.
func TestMemberWarmupSend_RecordsOurDomainRow(t *testing.T) {
	store := newMemberWarmupTestStore(t)
	ctx := context.Background()
	did := "did:plc:ourmember"
	domain := "operator.example.com"
	w := memberWarmupTestSender(t, store, did, domain)

	res, err := w.SendOne(ctx, did, 0)
	if err != nil {
		t.Fatalf("SendOne: %v", err)
	}
	if res.Sent != 1 {
		t.Fatalf("res.Sent = %d, want 1", res.Sent)
	}

	sends, err := store.ListOperatorWarmupSends(ctx, 10, time.Time{})
	if err != nil {
		t.Fatalf("ListOperatorWarmupSends: %v", err)
	}
	if len(sends) != 1 {
		t.Fatalf("expected 1 recorded member send, got %d", len(sends))
	}
	s := sends[0]
	if s.Kind != relaystore.OpWarmupOurDomain {
		t.Errorf("kind = %q, want our_domain", s.Kind)
	}
	if s.SenderDID != did {
		t.Errorf("sender_did = %q, want %q", s.SenderDID, did)
	}
	if s.Subject == "" {
		t.Errorf("subject empty; want the chosen template subject")
	}
	if s.SenderDomain != domain {
		t.Errorf("sender_domain = %q, want %q", s.SenderDomain, domain)
	}
	if s.Status != relaystore.OpWarmupQueued {
		t.Errorf("status = %q, want queued", s.Status)
	}
	// The message_id must carry the .warmup@ infix the delivery handler
	// keys its best-effort status update on.
	if !strings.Contains(s.MessageID, ".warmup@") {
		t.Errorf("message_id = %q, want to contain '.warmup@'", s.MessageID)
	}
}

// TestMemberWarmupSend_SubjectMatchesTemplate verifies the recorded subject
// is one of the actual warmup template subjects (not a placeholder), so the
// dashboard's "who's sending what to whom" view shows real reply-tracked
// subjects.
func TestMemberWarmupSend_SubjectMatchesTemplate(t *testing.T) {
	store := newMemberWarmupTestStore(t)
	ctx := context.Background()
	did := "did:plc:subj"
	w := memberWarmupTestSender(t, store, did, "operator.example.com")

	templates := warmupTemplates()
	subjects := map[string]bool{}
	for _, tmpl := range templates {
		subjects[tmpl.subject] = true
	}

	// recipientIdx 0 selects templates[0].
	if _, err := w.SendOne(ctx, did, 0); err != nil {
		t.Fatalf("SendOne: %v", err)
	}
	sends, err := store.ListOperatorWarmupSends(ctx, 10, time.Time{})
	if err != nil {
		t.Fatalf("ListOperatorWarmupSends: %v", err)
	}
	if len(sends) != 1 {
		t.Fatalf("expected 1 send, got %d", len(sends))
	}
	if !subjects[sends[0].Subject] {
		t.Errorf("recorded subject %q is not a known warmup template subject", sends[0].Subject)
	}
}

// A warmup observation write failure must not prevent sending when the
// stored recipient controls are still readable.
func TestMemberWarmupSend_FailOpenOnPersistError(t *testing.T) {
	store := newMemberWarmupTestStore(t)
	ctx := context.Background()
	did := "did:plc:failable"
	domain := "operator.example.com"

	w := memberWarmupTestSender(t, store, did, domain)
	q := w.queue
	if _, err := store.SQLDB().ExecContext(ctx, `CREATE TRIGGER reject_warmup_observation
		BEFORE INSERT ON operator_warmup_sends
		BEGIN SELECT RAISE(ABORT, 'test observation write failure'); END`); err != nil {
		t.Fatal(err)
	}

	res, err := w.SendOne(ctx, did, 0)
	if err != nil {
		t.Fatalf("SendOne with failed observation write: want nil error, got %v", err)
	}
	if res == nil {
		t.Fatal("SendOne returned nil result")
	}
	if res.Sent != 1 {
		t.Errorf("res.Sent = %d, want 1 (send must still succeed)", res.Sent)
	}
	if res.Failed != 0 {
		t.Errorf("res.Failed = %d, want 0; errors=%v", res.Failed, res.Errors)
	}
	// The observation failure must not discard the queued send.
	if q.Depth() != 1 {
		t.Errorf("queue depth = %d, want 1 (message must still be queued)", q.Depth())
	}
}

// TestMemberWarmupSend_NoStoreSkipsPersistQuietly verifies that when no store
// is wired (legacy/test wiring), the member send still succeeds and does not
// panic — recordMemberWarmupSend is a nil-safe no-op.
func TestMemberWarmupSend_NoStoreSkipsPersistQuietly(t *testing.T) {
	keys, err := GenerateDKIMKeys("nostore20260626")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys: %v", err)
	}
	q := NewQueue(func(_ DeliveryResult) {}, QueueConfig{MaxRetries: 1})
	w := NewWarmupSender(WarmupConfig{
		SeedAddresses:      []string{"seed@example.com"},
		FromLocalParts:     []string{"scott"},
		OwnedSenderDomains: []string{"operator.example.com"},
		MemberLookup: func(ctx context.Context, d string) (*MemberWithDomains, error) {
			return &MemberWithDomains{
				DID:     d,
				Domains: []DomainInfo{{Domain: "operator.example.com", DKIMKeys: keys}},
			}, nil
		},
		OperatorKeys:       keys,
		OperatorDKIMDomain: "comail.at",
		RelayDomain:        "comail.at",
		Queue:              q,
	})
	// Deliberately do NOT call SetStore.

	res, err := w.SendOne(context.Background(), "did:plc:nostore", 0)
	if err != nil {
		t.Fatalf("SendOne without store: %v", err)
	}
	if res.Sent != 1 {
		t.Errorf("res.Sent = %d, want 1", res.Sent)
	}
}

// TestOperatorWarmupSend_StoresSubjectOnSharedPlatform verifies the operator
// (shared_platform) path also persists the subject at enqueue — the
// dashboard's recent-sends view shows subjects for both identities.
func TestOperatorWarmupSend_StoresSubjectOnSharedPlatform(t *testing.T) {
	store := newMemberWarmupTestStore(t)
	ctx := context.Background()
	if err := store.InsertWarmupSeed(ctx, "seed@example.com"); err != nil {
		t.Fatalf("InsertWarmupSeed: %v", err)
	}

	keys, err := GenerateDKIMKeys("opsubj20260626")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys: %v", err)
	}
	q := NewQueue(func(_ DeliveryResult) {}, QueueConfig{MaxRetries: 1})
	w := NewWarmupSender(WarmupConfig{
		SeedAddresses:      []string{"seed@example.com"},
		OwnedSenderDomains: []string{"comail.at"},
		OperatorKeys:       keys,
		OperatorDKIMDomain: "comail.at",
		RelayDomain:        "comail.at",
		Queue:              q,
	})
	w.SetStore(store)

	if _, err := w.SendOperatorBatch(ctx); err != nil {
		t.Fatalf("SendOperatorBatch: %v", err)
	}

	sends, err := store.ListOperatorWarmupSends(ctx, 10, time.Time{})
	if err != nil {
		t.Fatalf("ListOperatorWarmupSends: %v", err)
	}
	if len(sends) != 1 {
		t.Fatalf("expected 1 operator send, got %d", len(sends))
	}
	s := sends[0]
	if s.Subject == "" {
		t.Errorf("operator send subject empty; want the chosen template subject")
	}
	if s.Kind != relaystore.OpWarmupSharedPlatform {
		t.Errorf("operator send kind = %q, want shared_platform", s.Kind)
	}
	if s.SenderDID != "" {
		t.Errorf("operator send sender_did = %q, want empty", s.SenderDID)
	}
}

// TestUnifiedWarmupQuery_ReturnsBothKinds verifies the unified record query
// returns BOTH shared_platform and our_domain rows — the dashboard's
// "who's sending what to whom" view spans both identities.
func TestUnifiedWarmupQuery_ReturnsBothKinds(t *testing.T) {
	store := newMemberWarmupTestStore(t)
	ctx := context.Background()

	// Insert one shared_platform + one our_domain row directly.
	if _, err := store.InsertOperatorWarmupSend(ctx, &relaystore.OperatorWarmupSend{
		MessageID:    "<op@r>",
		Recipient:    "seed@example.com",
		SenderDomain: "comail.at",
		FromAddr:     "operator@cooperative.example.com",
		Status:       relaystore.OpWarmupSent,
		CreatedAt:    time.Now().UTC(),
		Subject:      "Shared subject",
		Kind:         relaystore.OpWarmupSharedPlatform,
	}); err != nil {
		t.Fatalf("insert op: %v", err)
	}
	if _, err := store.InsertOperatorWarmupSend(ctx, &relaystore.OperatorWarmupSend{
		MessageID:    "<mem@r>",
		Recipient:    "seed@example.com",
		SenderDomain: "operator.example.com",
		FromAddr:     "operator@operator.example.com",
		Status:       relaystore.OpWarmupQueued,
		CreatedAt:    time.Now().UTC(),
		Subject:      "Our subject",
		Kind:         relaystore.OpWarmupOurDomain,
		SenderDID:    "did:plc:u",
	}); err != nil {
		t.Fatalf("insert mem: %v", err)
	}

	sends, err := store.ListOperatorWarmupSends(ctx, 10, time.Time{})
	if err != nil {
		t.Fatalf("ListOperatorWarmupSends: %v", err)
	}
	if len(sends) != 2 {
		t.Fatalf("expected 2 unified sends, got %d", len(sends))
	}
	kinds := map[string]bool{}
	for _, s := range sends {
		kinds[s.Kind] = true
	}
	if !kinds[relaystore.OpWarmupSharedPlatform] || !kinds[relaystore.OpWarmupOurDomain] {
		t.Errorf("unified query kinds = %v, want both shared_platform and our_domain", kinds)
	}
}

func TestMemberWarmupBatchSelectsEligibleOwnedDomain(t *testing.T) {
	store := newMemberWarmupTestStore(t)
	const did = "did:plc:multidomain"
	const primary = "operator.example.com"
	const secondary = "cooperative.example.com"
	w := memberWarmupTestSender(t, store, did, primary)
	w.ownedSenderDomains[secondary] = struct{}{}
	w.ownedSenderDomains["unowned.example"] = struct{}{}
	keys := w.operatorKeys
	records := map[string]string{}
	for _, domain := range []string{primary, secondary} {
		records[keys.RSASelectorName()+"._domainkey."+domain+"."] = keys.RSADNSRecord()
		records[keys.EdSelectorName()+"._domainkey."+domain+"."] = keys.EdDNSRecord()
	}
	serveTestDKIMRecords(t, records)
	w.memberLookup = func(context.Context, string) (*MemberWithDomains, error) {
		return &MemberWithDomains{DID: did, Status: relaystore.StatusActive, Domains: []DomainInfo{
			{Domain: primary, DKIMKeys: keys}, {Domain: secondary, DKIMKeys: keys}, {Domain: "outside-allowlist.example"},
		}}, nil
	}
	w.warmupEligibilityCheck = func(_ context.Context, domain string) (bool, error) {
		return domain == secondary, nil
	}
	if domains, err := w.ListMemberWarmupDomains(t.Context(), did); err != nil || len(domains) != 1 || domains[0] != secondary {
		t.Fatalf("warmup domains = %v, %v, want only %s", domains, err, secondary)
	}
	for _, domain := range []string{primary, "unowned.example", "outside-allowlist.example"} {
		if _, err := w.SendBatchForDomain(t.Context(), did, domain); err == nil {
			t.Fatalf("ineligible domain %s was accepted", domain)
		}
	}
	w.warmupEligibilityCheck = func(context.Context, string) (bool, error) {
		return false, errors.New("eligibility lookup unavailable")
	}
	if _, err := w.SendBatchForDomain(t.Context(), did, secondary); err == nil {
		t.Fatal("eligibility lookup failure allowed a send")
	}
	w.warmupEligibilityCheck = func(context.Context, string) (bool, error) { return true, nil }
	for _, domain := range []string{secondary, ""} {
		res, err := w.SendBatchForDomain(t.Context(), did, domain)
		if err != nil || res == nil || res.Sent != 1 {
			t.Fatalf("warmup %q = %+v, %v", domain, res, err)
		}
	}
	sends, err := store.ListOperatorWarmupSends(t.Context(), 10, time.Time{})
	if err != nil || len(sends) != 2 {
		t.Fatalf("warmup ledger = %+v, %v", sends, err)
	}
	want := map[string]bool{primary: true, secondary: true}
	for _, send := range sends {
		domain := send.SenderDomain
		if !want[domain] || send.SenderDID != did || !strings.HasSuffix(send.FromAddr, "@"+domain) {
			t.Fatalf("unexpected audit row: %+v", send)
		}
		delete(want, domain)
	}
}

func TestMemberWarmupBatchStopsWhenEligibilityIsRevoked(t *testing.T) {
	for _, tc := range []struct {
		name     string
		wantSent int
	}{
		{name: "during DKIM lookup", wantSent: 0},
		{name: "after first seed", wantSent: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newMemberWarmupTestStore(t)
			const did = "did:plc:member"
			const domain = "cooperative.example.com"
			w := memberWarmupTestSender(t, store, did, domain)
			if err := store.InsertWarmupSeed(t.Context(), "second@example.com"); err != nil {
				t.Fatal(err)
			}
			keys := w.operatorKeys
			w.memberLookup = func(context.Context, string) (*MemberWithDomains, error) {
				return &MemberWithDomains{DID: did, Status: relaystore.StatusActive, Domains: []DomainInfo{
					{Domain: "operator.example.com"}, {Domain: domain, DKIMKeys: keys},
				}}, nil
			}
			serveTestDKIMRecords(t, map[string]string{
				keys.RSASelectorName() + "._domainkey." + domain + ".": keys.RSADNSRecord(),
				keys.EdSelectorName() + "._domainkey." + domain + ".":  keys.EdDNSRecord(),
			})
			if tc.wantSent == 0 {
				var dnsStarted atomic.Bool
				dial := net.DefaultResolver.Dial
				net.DefaultResolver.Dial = func(ctx context.Context, network, address string) (net.Conn, error) {
					dnsStarted.Store(true)
					return dial(ctx, network, address)
				}
				w.warmupEligibilityCheck = func(context.Context, string) (bool, error) {
					return !dnsStarted.Load(), nil
				}
			} else {
				w.warmupEligibilityCheck = func(context.Context, string) (bool, error) {
					return w.queue.Depth() == 0, nil
				}
			}
			res, err := w.SendBatchForDomain(t.Context(), did, domain)
			if !errors.Is(err, ErrWarmupDomainIneligible) || res == nil || res.Sent != tc.wantSent {
				t.Errorf("warmup = %+v, %v, want %d sent and ErrWarmupDomainIneligible", res, err, tc.wantSent)
			}
			if got := w.queue.Depth(); got != tc.wantSent {
				t.Errorf("queue depth = %d, want %d", got, tc.wantSent)
			}
		})
	}
}
