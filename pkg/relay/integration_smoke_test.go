// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"fmt"
	gosmtp "net/smtp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

// TestIntegration_SMTPSubmit_Smoke asserts that one SMTP submission
// flows all the way through: SMTP AUTH → MAIL/RCPT → DATA → onAccept
// closure → Store.InsertMessage → Queue.Enqueue. No real delivery —
// the queue is constructed but never Run'd.
func TestIntegration_SMTPSubmit_Smoke(t *testing.T) {
	// Setup and SMTP AUTH share this context; bcrypt under the race detector
	// can outlast a short wall-clock budget before the final database read.
	ctx := t.Context()

	// --- Store: real, in-memory ---
	store := setupIntegrationStore(t)

	apiKey := "test-smoke-key"
	apiKeyHash, err := HashAPIKey(apiKey)
	if err != nil {
		t.Fatalf("hash key: %v", err)
	}

	did := "did:plc:smoketestaaaaaaaaaaaaaa"
	domain := "smoke.example.com"
	now := time.Now().UTC()

	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID:         did,
		Status:      relaystore.StatusActive,
		HourlyLimit: 100,
		DailyLimit:  1000,
		CreatedAt:   now,
		UpdatedAt:   now,
		DIDVerified: true,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
		DID:          did,
		Domain:       domain,
		APIKeyHash:   apiKeyHash,
		DKIMSelector: "atmos20260502",
		// DKIM keys are NOT NULL per schema but the smoke test's
		// onAccept doesn't sign, so any non-empty bytes satisfy
		// the constraint without having to generate real keys.
		DKIMRSAPriv: []byte("placeholder-rsa-not-used-in-smoke-test"),
		DKIMEdPriv:  []byte("placeholder-ed25519-not-used-in-smoke-test"),
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}

	// --- Rate limiter: real, configured to permit ---
	rateLimiter := NewRateLimiter(store, RateLimiterConfig{
		DefaultHourlyLimit: 100,
		DefaultDailyLimit:  1000,
		// GlobalPerMinute defaults to 0 = block everything.
		// Set generously high — this test sends one message.
		GlobalPerMinute: 1000,
	})

	// --- Queue: real, never Run() ---
	// Tests below assert on HasCapacity to prove Enqueue happened.
	// Capturing into a slice would also work but HasCapacity is the
	// public contract main() relies on for batch pre-checks (#226).
	const queueMaxSize = 8
	var deliveryResults []DeliveryResult
	var deliveryMu sync.Mutex
	queue := NewQueue(func(r DeliveryResult) {
		deliveryMu.Lock()
		deliveryResults = append(deliveryResults, r)
		deliveryMu.Unlock()
	}, QueueConfig{MaxSize: queueMaxSize, RelayDomain: "relay.test"})

	// --- Lookup, sendCheck, onAccept: mimic main()'s wiring ---

	lookup := func(ctx context.Context, lookupDID string) (*MemberWithDomains, error) {
		m, err := store.GetMember(ctx, lookupDID)
		if err != nil || m == nil {
			return nil, err
		}
		domains, err := store.ListMemberDomains(ctx, lookupDID)
		if err != nil {
			return nil, err
		}
		di := make([]DomainInfo, 0, len(domains))
		for _, d := range domains {
			di = append(di, DomainInfo{
				Domain:     d.Domain,
				APIKeyHash: d.APIKeyHash,
			})
		}
		return &MemberWithDomains{
			DID:         m.DID,
			Status:      m.Status,
			HourlyLimit: m.HourlyLimit,
			DailyLimit:  m.DailyLimit,
			SendCount:   m.SendCount,
			CreatedAt:   m.CreatedAt,
			Domains:     di,
		}, nil
	}

	sendCheck := func(ctx context.Context, member *AuthMember, from, to string) error {
		return rateLimiter.Check(ctx, member.DID, member.Plan, member.HourlyLimit, member.DailyLimit)
	}

	// Recording onAccept: mimics the "happy path" middle of main()'s
	// onAccept — capacity check, persist, enqueue. Strips the
	// suppression / DKIM / Osprey policy / partial-delivery branches
	// since each has its own dedicated test in the relay package.
	var enqueuedIDs []int64
	var enqueueMu sync.Mutex
	onAccept := func(_ context.Context, member *AuthMember, from string, to []string, data []byte) error {
		if !queue.HasCapacity(len(to)) {
			return fmt.Errorf("451 queue full")
		}
		for _, recipient := range to {
			msgID, err := store.InsertMessage(context.Background(), &relaystore.Message{
				MemberDID: member.DID,
				FromAddr:  from,
				ToAddr:    recipient,
				MessageID: "",
				Status:    relaystore.MsgQueued,
				CreatedAt: time.Now().UTC(),
			})
			if err != nil {
				return fmt.Errorf("InsertMessage: %w", err)
			}
			if err := queue.Enqueue(&QueueEntry{
				ID:        msgID,
				From:      from,
				To:        NewRecipientFromEmail(recipient),
				Data:      data,
				MemberDID: member.DID,
			}); err != nil {
				return fmt.Errorf("Enqueue: %w", err)
			}
			enqueueMu.Lock()
			enqueuedIDs = append(enqueuedIDs, msgID)
			enqueueMu.Unlock()
		}
		return nil
	}

	// --- SMTP server: real, on a random port ---
	_, addr, cleanup := testSMTPServer(t, lookup, sendCheck, onAccept)
	defer cleanup()

	// --- Drive: one SMTP submission ---
	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	auth := gosmtp.PlainAuth("", did, apiKey, "127.0.0.1")
	if err := c.Auth(auth); err != nil {
		t.Fatalf("Auth: %v", err)
	}
	if err := c.Mail("alice@" + domain); err != nil {
		t.Fatalf("Mail: %v", err)
	}
	if err := c.Rcpt("bob@receiver.test"); err != nil {
		t.Fatalf("Rcpt: %v", err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatalf("Data: %v", err)
	}
	body := fmt.Sprintf(
		"From: alice@%s\r\nTo: bob@receiver.test\r\nSubject: smoke\r\n\r\nintegration smoke test body\r\n",
		domain,
	)
	if _, err := fmt.Fprint(w, body); err != nil {
		t.Fatalf("write body: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close data: %v", err)
	}
	if err := c.Quit(); err != nil {
		t.Fatalf("quit: %v", err)
	}

	// --- Assertions: traverse the whole wiring contract ---

	// (1) onAccept fired exactly once for the single recipient.
	enqueueMu.Lock()
	gotEnqueues := len(enqueuedIDs)
	gotID := int64(-1)
	if gotEnqueues > 0 {
		gotID = enqueuedIDs[0]
	}
	enqueueMu.Unlock()
	if gotEnqueues != 1 {
		t.Fatalf("onAccept enqueued %d times, want 1", gotEnqueues)
	}
	if gotID <= 0 {
		t.Errorf("InsertMessage returned id %d, want > 0", gotID)
	}

	// (2) Store has the persisted Message row matching the InsertMessage
	// id captured from onAccept. We don't have a ListMessagesForMember
	// surface, but the enqueuedIDs[0] came from store.InsertMessage so
	// looking it back up is the exact round-trip.
	msg, err := store.GetMessage(ctx, gotID)
	if err != nil {
		t.Fatalf("GetMessage(%d): %v", gotID, err)
	}
	if msg == nil {
		t.Fatalf("GetMessage(%d) returned nil — row not persisted", gotID)
	}
	if msg.MemberDID != did {
		t.Errorf("stored MemberDID=%q, want %q", msg.MemberDID, did)
	}
	if msg.ToAddr != "bob@receiver.test" {
		t.Errorf("stored ToAddr=%q, want bob@receiver.test", msg.ToAddr)
	}
	if msg.FromAddr != "alice@"+domain {
		t.Errorf("stored FromAddr=%q, want alice@%s", msg.FromAddr, domain)
	}
	if msg.Status != relaystore.MsgQueued {
		t.Errorf("stored Status=%q, want %q", msg.Status, relaystore.MsgQueued)
	}

	// (3) Queue has consumed one slot of capacity. We never Run() the
	// queue, so the entry is parked in q.entries waiting for the
	// scheduler — proven by HasCapacity reporting one fewer slot.
	if !queue.HasCapacity(queueMaxSize - 1) {
		t.Error("queue should still have queueMaxSize-1 capacity after one Enqueue")
	}
	if queue.HasCapacity(queueMaxSize) {
		t.Error("queue should NOT report full capacity after one Enqueue — entry not parked")
	}
}

// TestIntegration_SMTPSubmit_SuppressionDropsRecipient extends the smoke
// test with the suppression-list filtering behavior main() implements
// at lines 648-681 of cmd/relay/main.go: drop unsubscribed recipients
// silently before persistence/enqueue, but keep the rest of the batch
// flowing.
//
// Setup difference from the smoke test: pre-insert one suppression for
// blocked@receiver.test, then RCPT TO both addresses. The clean recipient
// must round-trip into store + queue; the suppressed one must not.
//
// This is installment 2 of #228. Self-contained setup (no helper
// extraction across tests) keeps the risk profile additive and isolated.
func TestIntegration_SMTPSubmit_SuppressionDropsRecipient(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	store := setupIntegrationStore(t)

	apiKey := "test-suppression-key"
	apiKeyHash, err := HashAPIKey(apiKey)
	if err != nil {
		t.Fatalf("hash key: %v", err)
	}

	did := "did:plc:supptestaaaaaaaaaaaaaaa"
	domain := "supp.example.com"
	now := time.Now().UTC()

	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID:         did,
		Status:      relaystore.StatusActive,
		HourlyLimit: 100,
		DailyLimit:  1000,
		CreatedAt:   now,
		UpdatedAt:   now,
		DIDVerified: true,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
		DID:          did,
		Domain:       domain,
		APIKeyHash:   apiKeyHash,
		DKIMSelector: "atmos20260502",
		DKIMRSAPriv:  []byte("placeholder-rsa-not-used-in-suppression-test"),
		DKIMEdPriv:   []byte("placeholder-ed25519-not-used-in-suppression-test"),
		CreatedAt:    now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}

	// Pre-insert the suppression we'll exercise. The "test-fixture"
	// source string is a sentinel — production sources are
	// "list-unsubscribe", "fbl-arf", "operator-manual", etc.
	if err := store.InsertSuppression(ctx, did, "blocked@receiver.test", "test-fixture"); err != nil {
		t.Fatalf("InsertSuppression: %v", err)
	}

	rateLimiter := NewRateLimiter(store, RateLimiterConfig{
		DefaultHourlyLimit: 100,
		DefaultDailyLimit:  1000,
		GlobalPerMinute:    1000,
	})

	const queueMaxSize = 8
	queue := NewQueue(func(r DeliveryResult) {}, QueueConfig{
		MaxSize:     queueMaxSize,
		RelayDomain: "relay.test",
	})

	lookup := func(ctx context.Context, lookupDID string) (*MemberWithDomains, error) {
		m, err := store.GetMember(ctx, lookupDID)
		if err != nil || m == nil {
			return nil, err
		}
		domains, err := store.ListMemberDomains(ctx, lookupDID)
		if err != nil {
			return nil, err
		}
		di := make([]DomainInfo, 0, len(domains))
		for _, d := range domains {
			di = append(di, DomainInfo{Domain: d.Domain, APIKeyHash: d.APIKeyHash})
		}
		return &MemberWithDomains{
			DID:         m.DID,
			Status:      m.Status,
			HourlyLimit: m.HourlyLimit,
			DailyLimit:  m.DailyLimit,
			SendCount:   m.SendCount,
			CreatedAt:   m.CreatedAt,
			Domains:     di,
		}, nil
	}

	sendCheck := func(ctx context.Context, member *AuthMember, from, to string) error {
		return rateLimiter.Check(ctx, member.DID, member.Plan, member.HourlyLimit, member.DailyLimit)
	}

	// Recording onAccept that mirrors main()'s suppression filtering:
	// for each recipient, IsSuppressed → drop silently; otherwise
	// persist + enqueue. If the resulting deliverable list is empty,
	// the SMTP submission gets a 550 (matches main() lines 667-674).
	var enqueuedTo []string
	var droppedTo []string
	var enqueueMu sync.Mutex
	onAccept := func(_ context.Context, member *AuthMember, from string, to []string, data []byte) error {
		var deliverable []string
		for _, r := range to {
			supp, err := store.IsSuppressed(context.Background(), member.DID, r)
			if err != nil {
				// Fail-open mirror: a DB error shouldn't block legit sends.
				deliverable = append(deliverable, r)
				continue
			}
			if supp {
				enqueueMu.Lock()
				droppedTo = append(droppedTo, r)
				enqueueMu.Unlock()
				continue
			}
			deliverable = append(deliverable, r)
		}
		if len(deliverable) == 0 {
			return fmt.Errorf("550 all recipients suppressed")
		}
		if !queue.HasCapacity(len(deliverable)) {
			return fmt.Errorf("451 queue full")
		}
		for _, r := range deliverable {
			msgID, err := store.InsertMessage(context.Background(), &relaystore.Message{
				MemberDID: member.DID,
				FromAddr:  from,
				ToAddr:    r,
				Status:    relaystore.MsgQueued,
				CreatedAt: time.Now().UTC(),
			})
			if err != nil {
				return fmt.Errorf("InsertMessage: %w", err)
			}
			if err := queue.Enqueue(&QueueEntry{
				ID:        msgID,
				From:      from,
				To:        NewRecipientFromEmail(r),
				Data:      data,
				MemberDID: member.DID,
			}); err != nil {
				return fmt.Errorf("Enqueue: %w", err)
			}
			enqueueMu.Lock()
			enqueuedTo = append(enqueuedTo, r)
			enqueueMu.Unlock()
		}
		return nil
	}

	_, addr, cleanup := testSMTPServer(t, lookup, sendCheck, onAccept)
	defer cleanup()

	// Submit one message addressed to BOTH a suppressed and a clean
	// recipient. The SMTP server collects all RCPT TOs first, then fires
	// onAccept with the full slice — that's where suppression filtering
	// happens, mirroring main()'s position in the pipeline.
	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	auth := gosmtp.PlainAuth("", did, apiKey, "127.0.0.1")
	if err := c.Auth(auth); err != nil {
		t.Fatalf("Auth: %v", err)
	}
	if err := c.Mail("alice@" + domain); err != nil {
		t.Fatalf("Mail: %v", err)
	}
	if err := c.Rcpt("blocked@receiver.test"); err != nil {
		t.Fatalf("Rcpt blocked: %v", err)
	}
	if err := c.Rcpt("clean@receiver.test"); err != nil {
		t.Fatalf("Rcpt clean: %v", err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatalf("Data: %v", err)
	}
	body := fmt.Sprintf(
		"From: alice@%s\r\nTo: clean@receiver.test\r\nSubject: suppression test\r\n\r\nbody\r\n",
		domain,
	)
	if _, err := fmt.Fprint(w, body); err != nil {
		t.Fatalf("write body: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close data: %v", err)
	}
	if err := c.Quit(); err != nil {
		t.Fatalf("quit: %v", err)
	}

	enqueueMu.Lock()
	gotEnqueued := append([]string(nil), enqueuedTo...)
	gotDropped := append([]string(nil), droppedTo...)
	enqueueMu.Unlock()

	if len(gotEnqueued) != 1 || gotEnqueued[0] != "clean@receiver.test" {
		t.Errorf("enqueued=%v, want [clean@receiver.test]", gotEnqueued)
	}
	if len(gotDropped) != 1 || gotDropped[0] != "blocked@receiver.test" {
		t.Errorf("dropped=%v, want [blocked@receiver.test]", gotDropped)
	}

	// Queue capacity proves only one slot was used (the clean one).
	if !queue.HasCapacity(queueMaxSize - 1) {
		t.Error("queue should have queueMaxSize-1 capacity (only one Enqueue)")
	}
	if queue.HasCapacity(queueMaxSize) {
		t.Error("queue should NOT report full capacity — clean recipient was enqueued")
	}
}

// TestIntegration_SMTPSubmit_AllSuppressedRejects covers the
// boundary case where every RCPT TO has an active suppression.
// main() returns 550 in this case (cmd/relay/main.go lines 667-674):
// dropping all recipients silently would surprise the sender, so
// we explicitly reject with a clear error.
func TestIntegration_SMTPSubmit_AllSuppressedRejects(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	store := setupIntegrationStore(t)

	apiKey := "test-all-suppressed-key"
	apiKeyHash, _ := HashAPIKey(apiKey)
	did := "did:plc:allsuppaaaaaaaaaaaaaaaa"
	domain := "allsupp.example.com"
	now := time.Now().UTC()

	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now, DIDVerified: true,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
		DID: did, Domain: domain, APIKeyHash: apiKeyHash,
		DKIMSelector: "atmos20260502",
		DKIMRSAPriv:  []byte("placeholder-rsa"),
		DKIMEdPriv:   []byte("placeholder-ed25519"),
		CreatedAt:    now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}
	if err := store.InsertSuppression(ctx, did, "only@receiver.test", "test-fixture"); err != nil {
		t.Fatalf("InsertSuppression: %v", err)
	}

	rateLimiter := NewRateLimiter(store, RateLimiterConfig{
		DefaultHourlyLimit: 100, DefaultDailyLimit: 1000, GlobalPerMinute: 1000,
	})
	queue := NewQueue(func(DeliveryResult) {}, QueueConfig{MaxSize: 8, RelayDomain: "relay.test"})

	lookup := func(ctx context.Context, lookupDID string) (*MemberWithDomains, error) {
		m, _ := store.GetMember(ctx, lookupDID)
		if m == nil {
			return nil, nil
		}
		domains, _ := store.ListMemberDomains(ctx, lookupDID)
		di := make([]DomainInfo, 0, len(domains))
		for _, d := range domains {
			di = append(di, DomainInfo{Domain: d.Domain, APIKeyHash: d.APIKeyHash})
		}
		return &MemberWithDomains{
			DID: m.DID, Status: m.Status,
			HourlyLimit: m.HourlyLimit, DailyLimit: m.DailyLimit,
			SendCount: m.SendCount, CreatedAt: m.CreatedAt,
			Domains: di,
		}, nil
	}

	sendCheck := func(ctx context.Context, member *AuthMember, from, to string) error {
		return rateLimiter.Check(ctx, member.DID, member.Plan, member.HourlyLimit, member.DailyLimit)
	}

	// Same suppression-aware onAccept as the prior test — copy-pasted
	// rather than refactored into a helper to keep this PR's risk
	// surface narrow. Subsequent #228 installments may consolidate.
	onAccept := func(_ context.Context, member *AuthMember, from string, to []string, data []byte) error {
		var deliverable []string
		for _, r := range to {
			supp, err := store.IsSuppressed(context.Background(), member.DID, r)
			if err == nil && supp {
				continue
			}
			deliverable = append(deliverable, r)
		}
		if len(deliverable) == 0 {
			return fmt.Errorf("550 all recipients suppressed")
		}
		for _, r := range deliverable {
			msgID, err := store.InsertMessage(context.Background(), &relaystore.Message{
				MemberDID: member.DID, FromAddr: from, ToAddr: r,
				Status: relaystore.MsgQueued, CreatedAt: time.Now().UTC(),
			})
			if err != nil {
				return fmt.Errorf("InsertMessage: %w", err)
			}
			if err := queue.Enqueue(&QueueEntry{
				ID: msgID, From: from, To: NewRecipientFromEmail(r), Data: data, MemberDID: member.DID,
			}); err != nil {
				return fmt.Errorf("Enqueue: %w", err)
			}
		}
		return nil
	}

	_, addr, cleanup := testSMTPServer(t, lookup, sendCheck, onAccept)
	defer cleanup()

	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	auth := gosmtp.PlainAuth("", did, apiKey, "127.0.0.1")
	if err := c.Auth(auth); err != nil {
		t.Fatalf("Auth: %v", err)
	}
	if err := c.Mail("alice@" + domain); err != nil {
		t.Fatalf("Mail: %v", err)
	}
	if err := c.Rcpt("only@receiver.test"); err != nil {
		t.Fatalf("Rcpt: %v", err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatalf("Data: %v", err)
	}
	if _, err := fmt.Fprintf(w, "From: alice@%s\r\nTo: only@receiver.test\r\nSubject: x\r\n\r\nbody\r\n", domain); err != nil {
		t.Fatalf("write: %v", err)
	}
	// The error surfaces at w.Close() — that's when the SMTP server
	// has all of DATA, calls onAccept, and gets back the 550.
	closeErr := w.Close()
	if closeErr == nil {
		t.Fatal("Data close should have errored — all recipients suppressed")
	}
	if !strings.Contains(closeErr.Error(), "550") {
		t.Errorf("close error = %q, want 550 status", closeErr.Error())
	}

	// Queue should be untouched — no Enqueue was called.
	if !queue.HasCapacity(8) {
		t.Error("queue should still have full capacity (no Enqueue should have happened)")
	}
}

// TestIntegration_SMTPSubmit_MultiRecipient covers the happy path of
// the per-recipient delivery loop introduced for #226: a single SMTP
// submission with three RCPT TO addresses must produce three
// store rows and three queue entries, and the aggregator's contract
// (succeeded=3, failed=0, retryAll=false) implies the SMTP DATA
// command succeeds with one 250 reply.
//
// This is installment 3 of #228, paired with the capacity pre-check
// test below — together they pin the two aggregator-contract paths
// the smoke + suppression tests don't reach.
func TestIntegration_SMTPSubmit_MultiRecipient(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	store := setupIntegrationStore(t)

	apiKey := "atmos_multirecip_apikey_xyz"
	apiKeyHash, _ := HashAPIKey(apiKey)
	did := "did:plc:multirecipaaaaaaaaaaaaa"
	domain := "multi.example.com"
	now := time.Now().UTC()

	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now, DIDVerified: true,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
		DID: did, Domain: domain, APIKeyHash: apiKeyHash,
		DKIMSelector: "atmos20260502",
		DKIMRSAPriv:  []byte("placeholder-rsa"),
		DKIMEdPriv:   []byte("placeholder-ed25519"),
		CreatedAt:    now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}

	rateLimiter := NewRateLimiter(store, RateLimiterConfig{
		DefaultHourlyLimit: 100, DefaultDailyLimit: 1000, GlobalPerMinute: 1000,
	})

	const queueMaxSize = 16
	queue := NewQueue(func(DeliveryResult) {}, QueueConfig{
		MaxSize: queueMaxSize, RelayDomain: "relay.test",
	})

	lookup := func(ctx context.Context, lookupDID string) (*MemberWithDomains, error) {
		m, _ := store.GetMember(ctx, lookupDID)
		if m == nil {
			return nil, nil
		}
		domains, _ := store.ListMemberDomains(ctx, lookupDID)
		di := make([]DomainInfo, 0, len(domains))
		for _, d := range domains {
			di = append(di, DomainInfo{Domain: d.Domain, APIKeyHash: d.APIKeyHash})
		}
		return &MemberWithDomains{
			DID: m.DID, Status: m.Status,
			HourlyLimit: m.HourlyLimit, DailyLimit: m.DailyLimit,
			SendCount: m.SendCount, CreatedAt: m.CreatedAt,
			Domains: di,
		}, nil
	}

	sendCheck := func(ctx context.Context, member *AuthMember, from, to string) error {
		return rateLimiter.Check(ctx, member.DID, member.Plan, member.HourlyLimit, member.DailyLimit)
	}

	// onAccept emits one RecipientOutcome per recipient and runs the
	// aggregator at the end — exactly the shape main() (lines 822-841)
	// uses to decide whether to return success, partial-failure, or
	// retry-all. We capture the aggregator's output so the test can
	// assert all three return values, not just the side-effects.
	var aggSucceeded, aggFailed int
	var aggRetryAll bool
	onAccept := func(_ context.Context, member *AuthMember, from string, to []string, data []byte) error {
		if !queue.HasCapacity(len(to)) {
			return fmt.Errorf("451 queue full")
		}
		var outcomes []RecipientOutcome
		for _, r := range to {
			out := RecipientOutcome{Recipient: r}
			msgID, err := store.InsertMessage(context.Background(), &relaystore.Message{
				MemberDID: member.DID, FromAddr: from, ToAddr: r,
				Status: relaystore.MsgQueued, CreatedAt: time.Now().UTC(),
			})
			if err != nil {
				out.Err = fmt.Errorf("InsertMessage: %w", err)
				outcomes = append(outcomes, out)
				continue
			}
			out.MsgID = msgID
			if err := queue.Enqueue(&QueueEntry{
				ID: msgID, From: from, To: NewRecipientFromEmail(r), Data: data, MemberDID: member.DID,
			}); err != nil {
				out.Err = fmt.Errorf("Enqueue: %w", err)
				outcomes = append(outcomes, out)
				continue
			}
			outcomes = append(outcomes, out)
		}
		s, f, retryAll, _ := AggregateRecipientOutcomes(outcomes)
		aggSucceeded, aggFailed, aggRetryAll = s, f, retryAll
		if retryAll {
			return fmt.Errorf("451 all recipients failed")
		}
		return nil
	}

	_, addr, cleanup := testSMTPServer(t, lookup, sendCheck, onAccept)
	defer cleanup()

	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	auth := gosmtp.PlainAuth("", did, apiKey, "127.0.0.1")
	if err := c.Auth(auth); err != nil {
		t.Fatalf("Auth: %v", err)
	}
	if err := c.Mail("alice@" + domain); err != nil {
		t.Fatalf("Mail: %v", err)
	}
	for _, rcpt := range []string{"r1@receiver.test", "r2@receiver.test", "r3@receiver.test"} {
		if err := c.Rcpt(rcpt); err != nil {
			t.Fatalf("Rcpt %s: %v", rcpt, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		t.Fatalf("Data: %v", err)
	}
	if _, err := fmt.Fprintf(w, "From: alice@%s\r\nSubject: multi\r\n\r\nbody\r\n", domain); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := c.Quit(); err != nil {
		t.Fatalf("quit: %v", err)
	}

	if aggSucceeded != 3 {
		t.Errorf("aggregator succeeded=%d, want 3", aggSucceeded)
	}
	if aggFailed != 0 {
		t.Errorf("aggregator failed=%d, want 0", aggFailed)
	}
	if aggRetryAll {
		t.Error("aggregator retryAll should be false when all recipients succeed")
	}

	// Three queue slots consumed.
	if !queue.HasCapacity(queueMaxSize - 3) {
		t.Errorf("queue should have queueMaxSize-3 (%d) capacity remaining", queueMaxSize-3)
	}
	if queue.HasCapacity(queueMaxSize - 2) {
		t.Error("queue should NOT report queueMaxSize-2 capacity — three slots used")
	}
}

// TestIntegration_SMTPSubmit_CapacityPreCheckRejectsBatch covers the
// boundary that #226 closed: when the per-batch HasCapacity pre-check
// fails, the WHOLE submission must be rejected with a transient error
// before any recipient is persisted. Without this gate, a partial loop
// could enqueue M of N recipients then 451, the client retries, and
// the M succeeded recipients receive duplicates.
func TestIntegration_SMTPSubmit_CapacityPreCheckRejectsBatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	store := setupIntegrationStore(t)

	apiKey := "atmos_capacity_apikey_xyz"
	apiKeyHash, _ := HashAPIKey(apiKey)
	did := "did:plc:capacityaaaaaaaaaaaaaa"
	domain := "capacity.example.com"
	now := time.Now().UTC()

	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now, DIDVerified: true,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
		DID: did, Domain: domain, APIKeyHash: apiKeyHash,
		DKIMSelector: "atmos20260502",
		DKIMRSAPriv:  []byte("placeholder-rsa"),
		DKIMEdPriv:   []byte("placeholder-ed25519"),
		CreatedAt:    now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}

	rateLimiter := NewRateLimiter(store, RateLimiterConfig{
		DefaultHourlyLimit: 100, DefaultDailyLimit: 1000, GlobalPerMinute: 1000,
	})

	// Tight queue: maxSize=2 cannot accommodate the 3 recipients
	// we'll submit. The pre-check must fire and reject the batch
	// before any persistence happens.
	const queueMaxSize = 2
	queue := NewQueue(func(DeliveryResult) {}, QueueConfig{
		MaxSize: queueMaxSize, RelayDomain: "relay.test",
	})

	lookup := func(ctx context.Context, lookupDID string) (*MemberWithDomains, error) {
		m, _ := store.GetMember(ctx, lookupDID)
		if m == nil {
			return nil, nil
		}
		domains, _ := store.ListMemberDomains(ctx, lookupDID)
		di := make([]DomainInfo, 0, len(domains))
		for _, d := range domains {
			di = append(di, DomainInfo{Domain: d.Domain, APIKeyHash: d.APIKeyHash})
		}
		return &MemberWithDomains{
			DID: m.DID, Status: m.Status,
			HourlyLimit: m.HourlyLimit, DailyLimit: m.DailyLimit,
			SendCount: m.SendCount, CreatedAt: m.CreatedAt,
			Domains: di,
		}, nil
	}

	sendCheck := func(ctx context.Context, member *AuthMember, from, to string) error {
		return rateLimiter.Check(ctx, member.DID, member.Plan, member.HourlyLimit, member.DailyLimit)
	}

	// onAccept with the same pre-check pattern as main(). Returning
	// 451 before any InsertMessage means the store stays empty even
	// though the SMTP RCPT phase already accepted the recipients.
	var insertCalled int
	onAccept := func(_ context.Context, member *AuthMember, from string, to []string, data []byte) error {
		if !queue.HasCapacity(len(to)) {
			return fmt.Errorf("451 queue full")
		}
		// Should never reach this branch in this test.
		insertCalled++
		for _, r := range to {
			if _, err := store.InsertMessage(context.Background(), &relaystore.Message{
				MemberDID: member.DID, FromAddr: from, ToAddr: r,
				Status: relaystore.MsgQueued, CreatedAt: time.Now().UTC(),
			}); err != nil {
				return err
			}
		}
		return nil
	}

	_, addr, cleanup := testSMTPServer(t, lookup, sendCheck, onAccept)
	defer cleanup()

	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	auth := gosmtp.PlainAuth("", did, apiKey, "127.0.0.1")
	if err := c.Auth(auth); err != nil {
		t.Fatalf("Auth: %v", err)
	}
	if err := c.Mail("alice@" + domain); err != nil {
		t.Fatalf("Mail: %v", err)
	}
	// Three RCPT TOs against a queue with capacity for two.
	for _, rcpt := range []string{"r1@receiver.test", "r2@receiver.test", "r3@receiver.test"} {
		if err := c.Rcpt(rcpt); err != nil {
			t.Fatalf("Rcpt %s: %v", rcpt, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		t.Fatalf("Data: %v", err)
	}
	if _, err := fmt.Fprintf(w, "From: alice@%s\r\nSubject: x\r\n\r\nbody\r\n", domain); err != nil {
		t.Fatalf("write: %v", err)
	}
	closeErr := w.Close()
	if closeErr == nil {
		t.Fatal("Data close should have errored — pre-check fails on capacity")
	}
	if !strings.Contains(closeErr.Error(), "451") {
		t.Errorf("close error = %q, want 451 status", closeErr.Error())
	}

	// CRITICAL: no persistence must have occurred. This is the
	// invariant that prevents the #226 duplicate-delivery scenario:
	// rejecting after partial persistence + retry would dupe.
	if insertCalled != 0 {
		t.Errorf("InsertMessage path entered %d times — must be 0 when pre-check fails", insertCalled)
	}
	if !queue.HasCapacity(queueMaxSize) {
		t.Error("queue should still report full capacity — no Enqueue should have happened")
	}
}

// TestIntegration_QueueDispatchesViaDeliverFunc exercises the
// Queue.Run() lifecycle end-to-end: SMTP submit → onAccept enqueues
// → Queue.Run() worker picks it up → injected DeliverFunc fires →
// onDelivery callback receives the result.
//
// Without QueueConfig.DeliverFunc (#228 installment 4), this path
// could only be tested by mocking DNS or running a real fake SMTP
// at the MX-lookup edge. The injection point is a production-side
// addition: nil DeliverFunc keeps the existing deliverMessage call,
// non-nil swaps it. This test sets a fake to capture the entry and
// asserts the full Enqueue → dispatch → onDelivery loop fires.
func TestIntegration_QueueDispatchesViaDeliverFunc(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	store := setupIntegrationStore(t)

	apiKey := "atmos_dispatch_apikey_xyz"
	apiKeyHash, _ := HashAPIKey(apiKey)
	did := "did:plc:dispatchaaaaaaaaaaaaaa"
	domain := "dispatch.example.com"
	now := time.Now().UTC()

	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now, DIDVerified: true,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(ctx, store, &relaystore.MemberDomain{
		DID: did, Domain: domain, APIKeyHash: apiKeyHash,
		DKIMSelector: "atmos20260502",
		DKIMRSAPriv:  []byte("placeholder-rsa"),
		DKIMEdPriv:   []byte("placeholder-ed25519"),
		CreatedAt:    now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}

	rateLimiter := NewRateLimiter(store, RateLimiterConfig{
		DefaultHourlyLimit: 100, DefaultDailyLimit: 1000, GlobalPerMinute: 1000,
	})

	// Injected DeliverFunc: capture every entry the queue worker
	// dispatches, return a synthetic "sent" result so the entry
	// reaches a terminal state instead of getting requeued.
	var dispatched []*QueueEntry
	var dispatchedMu sync.Mutex
	dispatchSignal := make(chan struct{}, 8)
	fakeDeliver := func(ctx context.Context, entry *QueueEntry, relayDomain string) DeliveryResult {
		dispatchedMu.Lock()
		dispatched = append(dispatched, entry)
		dispatchedMu.Unlock()
		dispatchSignal <- struct{}{}
		return DeliveryResult{
			EntryID:   entry.ID,
			MemberDID: entry.MemberDID,
			Recipient: entry.To.Email,
			Status:    "sent",
			SMTPCode:  250,
		}
	}

	// onDelivery callback: capture the terminal-status results so we
	// can assert the queue's lifecycle reached the final reporting step.
	var delivered []DeliveryResult
	var deliveredMu sync.Mutex
	deliveredSignal := make(chan struct{}, 8)
	queue := NewQueue(func(r DeliveryResult) {
		deliveredMu.Lock()
		delivered = append(delivered, r)
		deliveredMu.Unlock()
		deliveredSignal <- struct{}{}
	}, QueueConfig{
		MaxSize:         8,
		RelayDomain:     "relay.test",
		DeliverFunc:     fakeDeliver,
		Workers:         1,
		DeliveryTimeout: 2 * time.Second,
	})

	// Run the queue worker in a background goroutine. It blocks on
	// q.notify, which Enqueue signals — same path production uses.
	queueCtx, queueCancel := context.WithCancel(ctx)
	queueDone := make(chan struct{})
	go func() {
		_ = queue.Run(queueCtx)
		close(queueDone)
	}()
	defer func() { queueCancel(); <-queueDone }()

	lookup := func(ctx context.Context, lookupDID string) (*MemberWithDomains, error) {
		m, _ := store.GetMember(ctx, lookupDID)
		if m == nil {
			return nil, nil
		}
		domains, _ := store.ListMemberDomains(ctx, lookupDID)
		di := make([]DomainInfo, 0, len(domains))
		for _, d := range domains {
			di = append(di, DomainInfo{Domain: d.Domain, APIKeyHash: d.APIKeyHash})
		}
		return &MemberWithDomains{
			DID: m.DID, Status: m.Status,
			HourlyLimit: m.HourlyLimit, DailyLimit: m.DailyLimit,
			SendCount: m.SendCount, CreatedAt: m.CreatedAt,
			Domains: di,
		}, nil
	}

	sendCheck := func(ctx context.Context, member *AuthMember, from, to string) error {
		return rateLimiter.Check(ctx, member.DID, member.Plan, member.HourlyLimit, member.DailyLimit)
	}

	onAccept := func(_ context.Context, member *AuthMember, from string, to []string, data []byte) error {
		for _, r := range to {
			msgID, err := store.InsertMessage(context.Background(), &relaystore.Message{
				MemberDID: member.DID, FromAddr: from, ToAddr: r,
				Status: relaystore.MsgQueued, CreatedAt: time.Now().UTC(),
			})
			if err != nil {
				return fmt.Errorf("InsertMessage: %w", err)
			}
			if err := queue.Enqueue(&QueueEntry{
				ID: msgID, From: from, To: NewRecipientFromEmail(r), Data: data, MemberDID: member.DID,
			}); err != nil {
				return fmt.Errorf("Enqueue: %w", err)
			}
		}
		return nil
	}

	_, addr, cleanup := testSMTPServer(t, lookup, sendCheck, onAccept)
	defer cleanup()

	c, err := gosmtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	auth := gosmtp.PlainAuth("", did, apiKey, "127.0.0.1")
	if err := c.Auth(auth); err != nil {
		t.Fatalf("Auth: %v", err)
	}
	if err := c.Mail("alice@" + domain); err != nil {
		t.Fatalf("Mail: %v", err)
	}
	if err := c.Rcpt("bob@receiver.test"); err != nil {
		t.Fatalf("Rcpt: %v", err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatalf("Data: %v", err)
	}
	if _, err := fmt.Fprintf(w, "From: alice@%s\r\nTo: bob@receiver.test\r\nSubject: dispatch\r\n\r\nbody\r\n", domain); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := c.Quit(); err != nil {
		t.Fatalf("quit: %v", err)
	}

	// Wait for the queue worker to dispatch (DeliverFunc fires) and
	// then for onDelivery to receive the terminal result. Both should
	// happen within a couple of seconds — the queue's internal timer
	// is 30s but Enqueue's q.notify signal wakes processReady
	// immediately.
	select {
	case <-dispatchSignal:
	case <-time.After(5 * time.Second):
		t.Fatal("DeliverFunc was never called within 5s")
	}
	select {
	case <-deliveredSignal:
	case <-time.After(5 * time.Second):
		t.Fatal("onDelivery was never called within 5s")
	}

	dispatchedMu.Lock()
	gotDispatched := len(dispatched)
	var gotEntryRecipient string
	if gotDispatched > 0 {
		gotEntryRecipient = dispatched[0].To.Email
	}
	dispatchedMu.Unlock()
	if gotDispatched != 1 {
		t.Errorf("DeliverFunc fired %d times, want 1", gotDispatched)
	}
	if gotEntryRecipient != "bob@receiver.test" {
		t.Errorf("dispatched recipient=%q, want bob@receiver.test", gotEntryRecipient)
	}

	deliveredMu.Lock()
	gotDelivered := len(delivered)
	var gotStatus string
	if gotDelivered > 0 {
		gotStatus = delivered[0].Status
	}
	deliveredMu.Unlock()
	if gotDelivered != 1 {
		t.Errorf("onDelivery fired %d times, want 1", gotDelivered)
	}
	if gotStatus != "sent" {
		t.Errorf("delivered status=%q, want sent", gotStatus)
	}
}
