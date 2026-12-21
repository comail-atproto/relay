// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// seedCreditBudgetMember registers the synthetic billing DID as a live member
// so ReplaceCreditBudgets keeps its account row past the erasure guard.
func seedCreditBudgetMember(t *testing.T, s *Store, did string) {
	t.Helper()
	if err := s.InsertMember(t.Context(), &Member{DID: did, Status: StatusActive}); err != nil {
		t.Fatal(err)
	}
}

func TestCreditBudgetConcurrentOutageAndRestart(t *testing.T) {
	ctx := t.Context()
	dsn := filepath.Join(t.TempDir(), "relay.db")
	if err := InitializeDatabase(dsn); err != nil {
		t.Fatal(err)
	}
	s, err := connectRelayDatabase(dsn, nil, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	now := time.Now().UTC().Truncate(time.Second)
	snapshot := CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now.Add(-time.Minute), ExpiresAt: now,
		EnforcementActive: true, OverdraftCredits: 10,
		Accounts: []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 100}},
	}
	if err := s.ReplaceCreditBudgets(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	// The snapshot expired because the Accounts feed stopped answering.
	if err := s.RecordCreditBudgetPollFailure(ctx, now); err != nil {
		t.Fatal(err)
	}
	policy := CreditPolicy{Enforce: true, MaxOutageGrace: time.Minute, MaxOutageOverdraft: 5}
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			err := s.ReserveCreditUsage(ctx, CreditUsage{fmt.Sprint(i), did, 2, now.Add(time.Second)}, policy)
			switch {
			case err == nil:
				accepted.Add(1)
			case !errors.Is(err, ErrCreditBudgetUnavailable):
				// Over the outage cap but within the cached balance:
				// defer retryably, never a permanent rejection.
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if got := accepted.Load(); got != 2 {
		t.Fatalf("accepted %d two-credit batches, want 2", got)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = connectRelayDatabase(dsn, nil, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pending, err := s.ListPendingCreditUsageSettlements(ctx, 500)
	if err != nil || len(pending) != 2 {
		t.Fatalf("pending after restart: %v, %v", pending, err)
	}
	if err := s.ReserveCreditUsage(ctx, pending[0], policy); err != nil {
		t.Fatal(err)
	}
	if err := s.ReserveCreditUsage(ctx, CreditUsage{"late", did, 1, now.Add(2 * time.Minute)}, policy); !errors.Is(err, ErrCreditBudgetUnavailable) {
		t.Fatalf("after grace: %v, want ErrCreditBudgetUnavailable", err)
	}
	// The outage marker is in memory only: a restarted process must defer
	// retryably until its own first failed poll records a live outage.
	if err := s.ReserveCreditUsage(ctx, CreditUsage{"remainder", did, 1, now.Add(2 * time.Second)}, policy); !errors.Is(err, ErrCreditBudgetUnavailable) {
		t.Fatalf("after restart with no recorded outage: %v, want ErrCreditBudgetUnavailable", err)
	}
	if err := s.RecordCreditBudgetPollFailure(ctx, now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.ReserveCreditUsage(ctx, CreditUsage{"remainder", did, 1, now.Add(2 * time.Second)}, policy); err != nil {
		t.Fatal(err)
	}
}

func TestCheckCreditBudgetIsReadOnly(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, nil)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedCreditBudgetMember(t, s, did)
	now := time.Now().UTC()
	policy := CreditPolicy{Enforce: true}
	assertNoPending := func() {
		t.Helper()
		pending, err := s.ListPendingCreditUsageSettlements(ctx, 10)
		if err != nil || len(pending) != 0 {
			t.Fatalf("pending credit usage after budget check: %v, %v", pending, err)
		}
	}

	// No snapshot yet: an enforced check fails closed without a row.
	if err := s.CheckCreditBudget(ctx, did, 1, now, policy); !errors.Is(err, ErrCreditBudgetUnavailable) {
		t.Fatalf("cold cache check: %v, want ErrCreditBudgetUnavailable", err)
	}
	assertNoPending()

	if err := s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 0}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckCreditBudget(ctx, did, 2, now, policy); !errors.Is(err, ErrInsufficientCredits) {
		t.Fatalf("zero-balance check: %v, want ErrInsufficientCredits", err)
	}
	assertNoPending()

	// A funded check passes and still inserts no credit_usage row.
	if err := s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
		Revision: 2, GeneratedAt: now.Add(time.Second), ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 5}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckCreditBudget(ctx, did, 2, now, policy); err != nil {
		t.Fatalf("funded check: %v", err)
	}
	assertNoPending()

	// Senders outside the enforced cohort pass without a balance lookup.
	if err := s.CheckCreditBudget(ctx, "did:plc:outsidecohortaaaaaaaaaaaa", 50, now, policy); err != nil {
		t.Fatalf("outside-cohort check: %v", err)
	}
	assertNoPending()
}

// ClaimPendingCreditUsage pins one batch in SQLite so a retry, even after
// a restart, re-posts the same events while a newly inserted earlier row
// waits for the next batch. Acknowledgment and snapshot reconciliation
// both clear the pin.
func TestClaimPendingCreditUsage(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, nil)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedCreditBudgetMember(t, s, did)
	now := time.Now().UTC()
	if err := s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 10}},
	}); err != nil {
		t.Fatal(err)
	}
	policy := CreditPolicy{Enforce: true}
	for i, id := range []string{"msg_01", "msg_02", "msg_03"} {
		if err := s.ReserveCreditUsage(ctx, CreditUsage{
			MessageID: id, PayerDID: did, RecipientCount: 1, AcceptedAt: now.Add(time.Duration(i) * time.Second),
		}, policy); err != nil {
			t.Fatal(err)
		}
	}
	claimed, err := s.ClaimPendingCreditUsage(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(claimed) != 2 || claimed[0].MessageID != "msg_01" || claimed[1].MessageID != "msg_02" {
		t.Fatalf("first claim = %v, want msg_01 and msg_02", claimed)
	}
	// A concurrent earlier row must not displace the pinned batch.
	if err := s.ReserveCreditUsage(ctx, CreditUsage{
		MessageID: "msg_00", PayerDID: did, RecipientCount: 1, AcceptedAt: now.Add(-time.Minute),
	}, policy); err != nil {
		t.Fatal(err)
	}
	claimed, err = s.ClaimPendingCreditUsage(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(claimed) != 2 || claimed[0].MessageID != "msg_01" || claimed[1].MessageID != "msg_02" {
		t.Fatalf("retry claim = %v, want the pinned msg_01 and msg_02", claimed)
	}
	if err := s.AcknowledgeCreditUsage(ctx, []CreditUsageSettlement{
		{MessageID: "msg_01", Seq: 2, ChargedCredits: 1},
		{MessageID: "msg_02", Seq: 2, ChargedCredits: 1},
	}); err != nil {
		t.Fatal(err)
	}
	claimed, err = s.ClaimPendingCreditUsage(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(claimed) != 2 || claimed[0].MessageID != "msg_00" || claimed[1].MessageID != "msg_03" {
		t.Fatalf("claim after ack = %v, want msg_00 and msg_03", claimed)
	}
	// Snapshot reconciliation also unpins the row.
	if err := s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
		Revision: 3, GeneratedAt: now.Add(2 * time.Second), ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 8, SettledUsageIDs: []string{"msg_00"}}},
	}); err != nil {
		t.Fatal(err)
	}
	claimed, err = s.ClaimPendingCreditUsage(ctx, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(claimed) != 1 || claimed[0].MessageID != "msg_03" {
		t.Fatalf("claim after snapshot = %v, want only msg_03 (already pinned)", claimed)
	}
}

// CheckCreditBudget must read the snapshot and the usage sums from one
// database state. The writer alternates between spendable=5 with no
// pending usage and spendable=100 with 10 pending credits, so every
// consistent state funds a one-credit check. Pairing the old balance
// with the new usage would spuriously report ErrInsufficientCredits.
func TestCheckCreditBudgetConsistentAcrossSnapshotReplace(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, nil)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedCreditBudgetMember(t, s, did)
	now := time.Now().UTC()
	policy := CreditPolicy{Enforce: true}
	var seq int64
	replace := func(revision int64, spendable int64, settled []string) error {
		seq++
		return s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
			Revision: revision, GeneratedAt: now.Add(time.Duration(seq) * time.Millisecond),
			ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
			Accounts: []CreditBudgetAccount{{
				DID: did, Enforced: true, SpendableCredits: spendable, SettledUsageIDs: settled,
			}},
		})
	}
	if err := replace(1, 5, nil); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	var insufficient atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
				}
				switch err := s.CheckCreditBudget(ctx, did, 1, now, policy); {
				case err == nil:
				case errors.Is(err, ErrInsufficientCredits):
					insufficient.Add(1)
				default:
					t.Errorf("budget check: %v", err)
					return
				}
			}
		})
	}
	var writerErr error
	for i := range 300 {
		highRevision := int64(2 + i*2)
		usageID := fmt.Sprintf("msg_consistent_%d", i)
		if writerErr = replace(highRevision, 100, nil); writerErr != nil {
			break
		}
		var charged bool
		charged, writerErr = s.ReserveCreditUsageCharged(ctx, CreditUsage{
			MessageID: usageID, PayerDID: did, RecipientCount: 10, AcceptedAt: now,
		}, policy)
		if writerErr != nil || !charged {
			break
		}
		if writerErr = replace(highRevision+1, 5, []string{usageID}); writerErr != nil {
			break
		}
	}
	close(done)
	wg.Wait()
	if writerErr != nil {
		t.Fatalf("snapshot writer: %v", writerErr)
	}
	if got := insufficient.Load(); got != 0 {
		t.Fatalf("budget check spuriously reported insufficient credits %d times", got)
	}
}

func TestCreditBudgetReconcilesSettlementRevision(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, nil)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedCreditBudgetMember(t, s, did)
	now := time.Now().UTC()
	snapshot := CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 4}},
	}
	if err := s.ReplaceCreditBudgets(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	policy := CreditPolicy{Enforce: true}
	first := CreditUsage{"first", did, 3, now}
	if err := s.ReserveCreditUsage(ctx, first, policy); err != nil {
		t.Fatal(err)
	}
	if err := s.AcknowledgeCreditUsage(ctx, []CreditUsageSettlement{{MessageID: first.MessageID, Seq: 2, ChargedCredits: 3}}); err != nil {
		t.Fatal(err)
	}
	second := CreditUsage{"second", did, 2, now}
	if err := s.ReserveCreditUsage(ctx, second, policy); !errors.Is(err, ErrInsufficientCredits) {
		t.Fatalf("settlement ahead of snapshot: %v", err)
	}
	old := snapshot
	snapshot.Accounts = []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 2}}
	snapshot.Revision = 2
	if err := s.ReplaceCreditBudgets(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	old.EnforcementActive = false
	if err := s.ReplaceCreditBudgets(ctx, old); err != nil {
		t.Fatal(err)
	}
	if err := s.ReserveCreditUsage(ctx, second, policy); err != nil {
		t.Fatal(err)
	}
	if err := s.ReserveCreditUsage(ctx, CreditUsage{"third", did, 1, now}, policy); !errors.Is(err, ErrInsufficientCredits) {
		t.Fatalf("after incorporating settlement: %v", err)
	}
}

func TestCreditBudgetColdCacheFailsClosedWhenEnforced(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, nil)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	now := time.Now().UTC()
	usage := CreditUsage{"cold", did, 1, now}
	if err := s.ReserveCreditUsage(ctx, usage, CreditPolicy{Enforce: true}); !errors.Is(err, ErrCreditBudgetUnavailable) {
		t.Fatalf("enforced cold cache: %v, want ErrCreditBudgetUnavailable", err)
	}
	usage.MessageID = "cold-shadow"
	if err := s.ReserveCreditUsage(ctx, usage, CreditPolicy{}); err != nil {
		t.Fatalf("unenforced cold cache: %v", err)
	}
}

func TestCreditBudgetAllowsInactiveEnforcementAndNonCohortSenders(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, nil)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedCreditBudgetMember(t, s, did)
	now := time.Now().UTC()
	snapshot := CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 1}},
	}
	if err := s.ReplaceCreditBudgets(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	policy := CreditPolicy{Enforce: true}
	if err := s.ReserveCreditUsage(ctx, CreditUsage{"outside-cohort", "did:plc:outsidecohortaaaaaaaaaaaa", 3, now}, policy); err != nil {
		t.Fatalf("non-cohort sender: %v", err)
	}
	snapshot.EnforcementActive = false
	snapshot.Revision = 2
	snapshot.GeneratedAt = now.Add(time.Second)
	if err := s.ReplaceCreditBudgets(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	if err := s.ReserveCreditUsage(ctx, CreditUsage{"inactive", did, 3, now}, policy); err != nil {
		t.Fatalf("inactive enforcement: %v", err)
	}
	// Neither sender is reported for settlement: no usage rows may remain.
	pending, err := s.ListPendingCreditUsageSettlements(ctx, 10)
	if err != nil || len(pending) != 0 {
		t.Fatalf("non-cohort pending rows: %v, %v", pending, err)
	}
}

func TestCreditBudgetExpiredWithNoOverdraftIsUnavailable(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, nil)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedCreditBudgetMember(t, s, did)
	now := time.Now().UTC()
	if err := s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour),
		EnforcementActive: true,
		Accounts:          []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 100}},
	}); err != nil {
		t.Fatal(err)
	}
	// Funded on the stale snapshot, but the budget expired with no outage
	// overdraft. Callers must defer retryably, not bounce as unpaid.
	err := s.ReserveCreditUsage(ctx, CreditUsage{"stale", did, 1, now}, CreditPolicy{
		Enforce: true, MaxOutageGrace: time.Hour, MaxOutageOverdraft: 5,
	})
	if !errors.Is(err, ErrCreditBudgetUnavailable) {
		t.Fatalf("expired budget with no overdraft: %v, want ErrCreditBudgetUnavailable", err)
	}
}

func TestCreditBudgetSettledUsageIDsPreventDoubleCount(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, nil)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedCreditBudgetMember(t, s, did)
	now := time.Now().UTC()
	if err := s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 4}},
	}); err != nil {
		t.Fatal(err)
	}
	policy := CreditPolicy{Enforce: true}
	first := CreditUsage{"first", did, 3, now}
	if err := s.ReserveCreditUsage(ctx, first, policy); err != nil {
		t.Fatal(err)
	}
	// Accounts committed the three-credit debit (spendable drops to one)
	// but the settlement reply was lost, so Relay never acknowledged the
	// row. The next snapshot lists it as settled; counting the pending row
	// against the reduced balance would reject a funded one-credit send.
	if err := s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
		Revision: 2, GeneratedAt: now.Add(time.Second), ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 1, SettledUsageIDs: []string{"first", "unknown-id"}}},
	}); err != nil {
		t.Fatal(err)
	}
	if pending, err := s.ListPendingCreditUsageSettlements(ctx, 10); err != nil || len(pending) != 0 {
		t.Fatalf("pending after settledUsageIDs: %v, %v", pending, err)
	}
	if err := s.ReserveCreditUsage(ctx, CreditUsage{"second", did, 1, now}, policy); err != nil {
		t.Fatalf("funded send after lost settlement reply: %v", err)
	}
	if err := s.ReserveCreditUsage(ctx, CreditUsage{"third", did, 1, now}, policy); !errors.Is(err, ErrInsufficientCredits) {
		t.Fatalf("spend beyond reduced balance: %v", err)
	}
}

func TestCreditBudgetCohortRemovalBeforeReserveLeavesNoRow(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, nil)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedCreditBudgetMember(t, s, did)
	now := time.Now().UTC()
	policy := CreditPolicy{Enforce: true}
	replace := func(revision int64, active, enforced bool, present bool) {
		t.Helper()
		accounts := []CreditBudgetAccount{}
		if present {
			accounts = append(accounts, CreditBudgetAccount{DID: did, Enforced: enforced, SpendableCredits: 1})
		}
		if err := s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
			Revision: revision, GeneratedAt: now.Add(time.Duration(revision) * time.Second), ExpiresAt: now.Add(time.Hour),
			EnforcementActive: active, Accounts: accounts,
		}); err != nil {
			t.Fatal(err)
		}
	}
	assertUncharged := func(messageID string, credits int64) {
		t.Helper()
		if err := s.ReserveCreditUsage(ctx, CreditUsage{messageID, did, credits, now}, policy); err != nil {
			t.Fatalf("%s reserve: %v", messageID, err)
		}
		if pending, err := s.ListPendingCreditUsageSettlements(ctx, 10); err != nil || len(pending) != 0 {
			t.Fatalf("%s left settlement rows: %v, %v", messageID, pending, err)
		}
	}

	replace(1, true, true, true)
	// Removal between the initial check and the reservation: the payer
	// flag flips, enforcement turns off, then the account leaves the feed.
	replace(2, true, false, true)
	assertUncharged("removed-flag", 5)
	replace(3, false, true, true)
	assertUncharged("enforcement-off", 5)
	replace(4, true, false, false)
	assertUncharged("removed-account", 5)
}

func TestCreditBudgetOutageCapDefersWhenCachedCreditsCoverSend(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, nil)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedCreditBudgetMember(t, s, did)
	now := time.Now().UTC()
	expiry := now.Add(-time.Minute)
	policy := CreditPolicy{Enforce: true, MaxOutageGrace: time.Hour, MaxOutageOverdraft: 25}
	replace := func(revision int64, spendable int64) {
		t.Helper()
		if err := s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
			Revision: revision, GeneratedAt: expiry.Add(-time.Hour).Add(time.Duration(revision) * time.Second), ExpiresAt: expiry,
			EnforcementActive: true, OverdraftCredits: 100,
			Accounts: []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: spendable}},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 100 cached credits cover a 26-recipient send; only the 25-credit
	// outage cap blocks it. That is a temporary feed outage, so the send
	// must defer retryably instead of bouncing as unpaid.
	replace(1, 100)
	err := s.ReserveCreditUsage(ctx, CreditUsage{"over-outage-cap", did, 26, now}, policy)
	if !errors.Is(err, ErrCreditBudgetUnavailable) {
		t.Fatalf("send over outage cap but within cached credits: %v, want ErrCreditBudgetUnavailable", err)
	}

	// Even beyond the cached balance plus the outage allowance, an expired
	// snapshot is stale: the sender may have added credits since the last
	// poll, so this stays a retryable outage (5 cached + 25 outage
	// allowance < 31 recipients).
	replace(2, 5)
	err = s.ReserveCreditUsage(ctx, CreditUsage{"beyond-cached-and-cap", did, 31, now}, policy)
	if !errors.Is(err, ErrCreditBudgetUnavailable) {
		t.Fatalf("send beyond cached credits plus outage allowance: %v, want ErrCreditBudgetUnavailable", err)
	}
}

// An expired snapshot inside the outage grace window is stale, not proof of an
// empty balance: a sender who added credits after the last successful poll
// must get a retryable outage error. Only an unexpired snapshot may reject
// permanently. Both the read-only precheck and the reservation must agree.
func TestCreditBudgetExpiredGraceExhaustionStaysRetryable(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, nil)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedCreditBudgetMember(t, s, did)
	now := time.Now().UTC()
	policy := CreditPolicy{Enforce: true, MaxOutageGrace: time.Hour, MaxOutageOverdraft: 25}
	replace := func(revision int64, expiry time.Time, spendable int64) {
		t.Helper()
		if err := s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
			Revision: revision, GeneratedAt: expiry.Add(-time.Hour).Add(time.Duration(revision) * time.Second), ExpiresAt: expiry,
			EnforcementActive: true, OverdraftCredits: 100,
			Accounts: []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: spendable}},
		}); err != nil {
			t.Fatal(err)
		}
	}

	// 5 cached + 25 outage allowance < 31 recipients, on an expired snapshot.
	replace(1, now.Add(-time.Minute), 5)
	if err := s.CheckCreditBudget(ctx, did, 31, now, policy); !errors.Is(err, ErrCreditBudgetUnavailable) {
		t.Fatalf("expired precheck: %v, want ErrCreditBudgetUnavailable", err)
	}
	if err := s.ReserveCreditUsage(ctx, CreditUsage{"expired-exhausted", did, 31, now}, policy); !errors.Is(err, ErrCreditBudgetUnavailable) {
		t.Fatalf("expired reservation: %v, want ErrCreditBudgetUnavailable", err)
	}

	// The same exhaustion on a live snapshot is a real permanent rejection.
	replace(2, now.Add(time.Hour), 5)
	if err := s.CheckCreditBudget(ctx, did, 31, now, policy); !errors.Is(err, ErrInsufficientCredits) {
		t.Fatalf("unexpired precheck: %v, want ErrInsufficientCredits", err)
	}
	if err := s.ReserveCreditUsage(ctx, CreditUsage{"unexpired-exhausted", did, 31, now}, policy); !errors.Is(err, ErrInsufficientCredits) {
		t.Fatalf("unexpired reservation: %v, want ErrInsufficientCredits", err)
	}
}

func TestCreditBudgetEnforcementExpiryStopsCharging(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, nil)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedCreditBudgetMember(t, s, did)
	now := time.Now().UTC()
	expiry := now.Add(-time.Minute)
	policy := CreditPolicy{Enforce: true, MaxOutageGrace: time.Hour, MaxOutageOverdraft: 25}
	if err := s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now.Add(-2 * time.Hour), ExpiresAt: expiry,
		EnforcementActive: true, EnforcementExpiresAt: &expiry, OverdraftCredits: 100,
		Accounts: []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 100}},
	}); err != nil {
		t.Fatal(err)
	}
	// The cached snapshot has expired, but the Accounts rollout ended at the
	// same deadline. Enforcement is over: this is not a feed outage, and the
	// send must proceed uncharged with no settlement row instead of using the
	// outage grace.
	charged, err := s.ReserveCreditUsageCharged(ctx, CreditUsage{"after-rollout", did, 1, now}, policy)
	if err != nil || charged {
		t.Fatalf("after rollout expiry: charged=%t err=%v, want uncharged", charged, err)
	}
	if pending, err := s.ListPendingCreditUsageSettlements(ctx, 10); err != nil || len(pending) != 0 {
		t.Fatalf("after rollout expiry left usage: %v, %v", pending, err)
	}
	// The deadline is inclusive: enforcement has ended at that instant.
	charged, err = s.ReserveCreditUsageCharged(ctx, CreditUsage{"at-rollout-expiry", did, 1, expiry}, policy)
	if err != nil || charged {
		t.Fatalf("at rollout expiry: charged=%t err=%v, want uncharged", charged, err)
	}
}

// A reservation that waits for SQLite's writer lock across the Accounts
// rollout deadline must not commit a charge: the acceptance timestamp has to
// be read after the lock is acquired, not when the request arrived. The
// injected clock proves the post-lock read deterministically.
func TestCreditBudgetStampsAcceptedAtAfterWriterLock(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, nil)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedCreditBudgetMember(t, s, did)
	base := time.Now().UTC()
	rolloutExpiry := base.Add(time.Hour)
	if err := s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: base.Add(-time.Hour), ExpiresAt: base.Add(2 * time.Hour),
		EnforcementActive: true, EnforcementExpiresAt: &rolloutExpiry, OverdraftCredits: 100,
		Accounts: []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 100}},
	}); err != nil {
		t.Fatal(err)
	}
	var clock atomic.Int64
	clock.Store(base.UnixNano())
	s.SetCreditNow(func() time.Time { return time.Unix(0, clock.Load()).UTC() })
	policy := CreditPolicy{Enforce: true, MaxOutageGrace: time.Hour, MaxOutageOverdraft: 25}

	conn, err := s.SQLDB().Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	type result struct {
		charged bool
		err     error
	}
	done := make(chan result, 1)
	go func() {
		// Live submission passes no AcceptedAt: the store stamps it after
		// the insert acquires the writer lock.
		charged, err := s.ReserveCreditUsageCharged(ctx, CreditUsage{
			MessageID: "msg_after_writer_lock", PayerDID: did, RecipientCount: 1,
		}, policy)
		done <- result{charged, err}
	}()
	// The pending INSERT cannot finish while this connection holds the writer
	// lock, so the clock is already past the deadline when the reservation
	// reads it after the lock.
	clock.Store(base.Add(2 * time.Hour).UnixNano())
	if _, err := conn.ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	got := <-done
	if got.err != nil {
		t.Fatalf("reservation after the rollout deadline: %v", got.err)
	}
	if got.charged {
		t.Fatal("charged after the rollout deadline passed while waiting for the writer lock")
	}
	var usage, accepted int
	if err := s.db.QueryRowContext(ctx, `
		SELECT (SELECT COUNT(*) FROM credit_usage), (SELECT COUNT(*) FROM credit_accepted_batches)
	`).Scan(&usage, &accepted); err != nil {
		t.Fatal(err)
	}
	if usage != 0 || accepted != 1 {
		t.Fatalf("rows after uncharged acceptance: credit_usage=%d credit_accepted_batches=%d, want 0 and 1", usage, accepted)
	}

	// Before the deadline the same call is charged and stamped with the
	// injected clock.
	clock.Store(base.UnixNano())
	charged, err := s.ReserveCreditUsageCharged(ctx, CreditUsage{
		MessageID: "msg_before_writer_lock", PayerDID: did, RecipientCount: 1,
	}, policy)
	if err != nil || !charged {
		t.Fatalf("reservation before the rollout deadline: charged=%t err=%v, want charged", charged, err)
	}
}

func TestCreditBudgetEnforcementExpiryKeepsOutageBeforeRolloutEnd(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, nil)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedCreditBudgetMember(t, s, did)
	now := time.Now().UTC()
	rolloutExpiry := now.Add(time.Hour)
	if err := s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Minute),
		EnforcementActive: true, EnforcementExpiresAt: &rolloutExpiry,
		Accounts: []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 100}},
	}); err != nil {
		t.Fatal(err)
	}
	// The rollout is still running, so an expired budget is a feed outage:
	// keep the existing retryable deferral until the deadline passes.
	err := s.ReserveCreditUsage(ctx, CreditUsage{"stale-feed", did, 1, now}, CreditPolicy{Enforce: true})
	if !errors.Is(err, ErrCreditBudgetUnavailable) {
		t.Fatalf("before rollout expiry: %v, want ErrCreditBudgetUnavailable", err)
	}
}

func TestCreditBudgetEnforcementExpiryPersistsInSnapshotMetadata(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, nil)
	now := time.Now().UTC().Truncate(time.Second)
	expiry := now.Add(time.Hour)
	if err := s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now, ExpiresAt: expiry,
		EnforcementActive: true, EnforcementExpiresAt: &expiry,
		Accounts: []CreditBudgetAccount{},
	}); err != nil {
		t.Fatal(err)
	}
	var stored int64
	if err := s.db.QueryRowContext(ctx, `SELECT enforcement_expires_at FROM credit_budget_snapshot WHERE id = 1`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != expiry.UnixNano() {
		t.Fatalf("stored enforcement expiry = %d, want %d", stored, expiry.UnixNano())
	}
	// A snapshot without the optional field clears the previous deadline.
	if err := s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
		Revision: 2, GeneratedAt: now.Add(time.Second), ExpiresAt: expiry,
		EnforcementActive: false, Accounts: []CreditBudgetAccount{},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT enforcement_expires_at FROM credit_budget_snapshot WHERE id = 1`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 0 {
		t.Fatalf("stored enforcement expiry after clear = %d, want 0", stored)
	}
}

func TestCreditBudgetUpgradedSnapshotKeepsOverdraftAndExpirySeparate(t *testing.T) {
	ctx := t.Context()
	dsn := filepath.Join(t.TempDir(), "relay.db")
	if err := InitializeDatabase(dsn); err != nil {
		t.Fatal(err)
	}
	// Recreate the snapshot table as on origin/main (6170c89b): six columns,
	// no enforcement_expires_at. Opening the store adds that column with
	// ALTER TABLE, which appends it after overdraft_credits.
	raw, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.ExecContext(ctx, `
		DROP TABLE credit_budget_snapshot;
		CREATE TABLE credit_budget_snapshot (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			revision INTEGER NOT NULL,
			generated_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			enforcement_active INTEGER NOT NULL,
			overdraft_credits INTEGER NOT NULL
		);`); err != nil {
		t.Fatal(err)
	}
	if err := raw.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := openRelayDatabase(dsn, nil, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })

	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	now := time.Now().UTC().Truncate(time.Second)
	rolloutExpiry := now.Add(24 * time.Hour)
	assertStoredAndCharged := func(revision int64, expiry *time.Time, wantExpiry int64, messageID string) {
		t.Helper()
		if err := s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
			Revision: revision, GeneratedAt: now.Add(time.Duration(revision) * time.Second),
			ExpiresAt: now.Add(time.Hour), EnforcementActive: true, EnforcementExpiresAt: expiry,
			OverdraftCredits: 25,
			Accounts:         []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 100}},
		}); err != nil {
			t.Fatal(err)
		}
		var overdraft, storedExpiry int64
		if err := s.db.QueryRowContext(ctx, `SELECT overdraft_credits, enforcement_expires_at FROM credit_budget_snapshot WHERE id = 1`).Scan(&overdraft, &storedExpiry); err != nil {
			t.Fatal(err)
		}
		if overdraft != 25 || storedExpiry != wantExpiry {
			t.Fatalf("revision %d: stored overdraft=%d expiry=%d, want 25 and %d", revision, overdraft, storedExpiry, wantExpiry)
		}
		// Before the rollout deadline, an enforced cohort sender is charged.
		// A swapped deadline in 1970 would let this send pass uncharged.
		charged, err := s.ReserveCreditUsageCharged(ctx, CreditUsage{messageID, did, 1, now}, CreditPolicy{Enforce: true})
		if err != nil || !charged {
			t.Fatalf("revision %d reserve: charged=%t err=%v, want charged", revision, charged, err)
		}
	}
	assertStoredAndCharged(1, &rolloutExpiry, rolloutExpiry.UnixNano(), "upgraded-expiry")
	assertStoredAndCharged(2, nil, 0, "upgraded-nil-expiry")
}

// A submission that crashed before its credit batch was accepted leaves a
// message row and batch membership behind. The orphan worker may mark the
// row failed first; startup cleanup must still remove it, its membership,
// and its PDS accounting binding instead of stranding the failed row forever.
func TestCleanupUnacceptedCreditBatchMessageAfterOrphanSweep(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, PIIKey(bytes.Repeat([]byte{9}, 32)))
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	const recipient = "recipient@example.test"
	if err := s.InsertMember(ctx, &Member{DID: did, Status: StatusActive}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PreparePDSAccounting(ctx, did, "op-cleanup", 1, []string{recipient}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckAndIncrementPDSSendRates(ctx, did, "sender.example.test", "op-cleanup", []string{recipient}, 100, 1000, 100, 1000, time.Now()); err != nil {
		t.Fatal(err)
	}
	id, err := s.InsertCreditBatchPDSMessageWithBounceRoute(ctx, &Message{
		MemberDID: did, FromAddr: "alice@sender.example.test", ToAddr: recipient,
		Status: MsgQueued, CreatedAt: time.Now().UTC(),
	}, 0, "op-cleanup", "msg_cleanup")
	if err != nil {
		t.Fatal(err)
	}
	// The orphan worker marked the row failed after the crashed submission.
	if err := s.UpdateMessageStatus(ctx, id, MsgFailed, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.CleanupUnacceptedCreditBatchMessages(ctx); err != nil {
		t.Fatal(err)
	}
	if msg, err := s.GetMessage(ctx, id); err != nil || msg != nil {
		t.Fatalf("failed row after cleanup: %v, %v; want deleted", msg, err)
	}
	var memberships, bound int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM credit_batch_messages WHERE message_row_id = ?`, id).Scan(&memberships); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pds_submission_accounting WHERE message_id = ?`, id).Scan(&bound); err != nil {
		t.Fatal(err)
	}
	if memberships != 0 || bound != 0 {
		t.Fatalf("memberships=%d bound accounting rows=%d, want 0 and 0", memberships, bound)
	}
}

// Accounts clamps a snapshot's ExpiresAt when a sender's credit bucket or
// grant expires before the normal TTL, so the cached budget can expire
// between two healthy 30-second polls. That is not a feed outage: without a
// recorded poll failure the snapshot must admit no recipients and grant no
// outage overdraft. Only a failed poll marks an outage whose bounded grace
// and overdraft may apply.
func TestCreditBudgetBucketExpiryBetweenHealthyPolls(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, nil)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedCreditBudgetMember(t, s, did)
	now := time.Now().UTC()
	if err := s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now.Add(-10 * time.Second), ExpiresAt: now.Add(-5 * time.Second),
		EnforcementActive: true, OverdraftCredits: 25,
		Accounts: []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 100}},
	}); err != nil {
		t.Fatal(err)
	}
	policy := CreditPolicy{Enforce: true, MaxOutageGrace: 15 * time.Minute, MaxOutageOverdraft: 25}
	if err := s.CheckCreditBudget(ctx, did, 1, now, policy); !errors.Is(err, ErrCreditBudgetUnavailable) {
		t.Fatalf("check between healthy polls: %v, want ErrCreditBudgetUnavailable", err)
	}
	charged, err := s.ReserveCreditUsageCharged(ctx, CreditUsage{"between-polls", did, 1, now}, policy)
	if !errors.Is(err, ErrCreditBudgetUnavailable) || charged {
		t.Fatalf("reserve between healthy polls: charged=%t err=%v, want ErrCreditBudgetUnavailable", charged, err)
	}
	var usage int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM credit_usage`).Scan(&usage); err != nil || usage != 0 {
		t.Fatalf("usage rows between healthy polls = %d (err %v), want 0", usage, err)
	}

	// A failed poll marks the outage; only then may the bounded grace and
	// overdraft admit sends. Repeated failures keep the first timestamp.
	if err := s.RecordCreditBudgetPollFailure(ctx, now); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordCreditBudgetPollFailure(ctx, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if outageSince := s.CreditBudgetOutageSince(); !outageSince.Equal(now) {
		t.Fatalf("outage since = %v, want the first failure %v", outageSince, now)
	}
	if err := s.CheckCreditBudget(ctx, did, 20, now, policy); err != nil {
		t.Fatalf("check within outage overdraft: %v", err)
	}
	charged, err = s.ReserveCreditUsageCharged(ctx, CreditUsage{"outage", did, 20, now}, policy)
	if err != nil || !charged {
		t.Fatalf("reserve within outage overdraft: charged=%t err=%v", charged, err)
	}
	if err := s.CheckCreditBudget(ctx, did, 10, now, policy); !errors.Is(err, ErrCreditBudgetUnavailable) {
		t.Fatalf("check beyond outage overdraft: %v, want ErrCreditBudgetUnavailable", err)
	}

	// The next healthy poll clears the outage marker.
	if err := s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
		Revision: 2, GeneratedAt: now.Add(-2 * time.Second), ExpiresAt: now.Add(-time.Second),
		EnforcementActive: true, OverdraftCredits: 25,
		Accounts: []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 100}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckCreditBudget(ctx, did, 1, now, policy); !errors.Is(err, ErrCreditBudgetUnavailable) {
		t.Fatalf("check after healthy poll: %v, want ErrCreditBudgetUnavailable", err)
	}
}

// Settled credit_usage rows are financial history, not customer content, and
// are retained only until their snapshot revision has incorporated them.
// PurgeOldMessages bounds them with the same retention window as the rest of
// the mail tables while keeping rows that still need settlement.
func TestPurgeOldMessagesRemovesSettledCreditUsage(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, nil)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	if err := s.InsertMember(ctx, &Member{DID: did, Status: StatusActive}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	old := now.Add(-45 * 24 * time.Hour)
	cutoff := now.Add(-30 * 24 * time.Hour)
	if err := s.ReplaceCreditBudgets(ctx, CreditBudgetSnapshot{
		Revision: 3, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 10}},
	}); err != nil {
		t.Fatal(err)
	}
	insertUsage := func(id string, seq int64, at time.Time) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx, `
			INSERT INTO credit_usage (message_id, payer_did, recipient_count, accepted_at, settled_seq)
			VALUES (?, ?, 1, ?, ?)`, id, did, at.UnixNano(), seq); err != nil {
			t.Fatal(err)
		}
	}
	insertUsage("settled-old", 1, old)
	insertUsage("settled-new", 1, now)
	insertUsage("ahead-of-snapshot", 4, old)
	insertUsage("pending-old", 0, old)
	if _, err := s.PurgeOldMessages(ctx, cutoff); err != nil {
		t.Fatal(err)
	}
	remaining := func() []string {
		t.Helper()
		rows, err := s.db.QueryContext(ctx, `SELECT message_id FROM credit_usage ORDER BY message_id`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return ids
	}
	if got := remaining(); !reflect.DeepEqual(got, []string{"ahead-of-snapshot", "pending-old", "settled-new"}) {
		t.Fatalf("credit_usage after purge = %v, want settled-old removed and the rest kept", got)
	}

	// A queued message whose .credit file may still be the only copy pins
	// both its usage row and its batch membership until it is delivered.
	insertUsage("queued-batch", 1, old)
	rowID, err := s.InsertCreditBatchMessageWithBounceRoute(ctx, &Message{
		MemberDID: did, FromAddr: "alice@sender.example.test", ToAddr: "recipient@example.test",
		Status: MsgQueued, CreatedAt: old,
	}, 0, "queued-batch")
	if err != nil {
		t.Fatal(err)
	}
	// Accept the batch so its membership is marked accepted, like a normal
	// charged submission.
	if charged, err := s.ReserveCreditUsageCharged(ctx, CreditUsage{"queued-batch", did, 1, old}, CreditPolicy{Enforce: true}); err != nil || !charged {
		t.Fatalf("accept queued batch: charged=%t err=%v", charged, err)
	}
	if _, err := s.PurgeOldMessages(ctx, cutoff); err != nil {
		t.Fatal(err)
	}
	if got := remaining(); !reflect.DeepEqual(got, []string{"ahead-of-snapshot", "pending-old", "queued-batch", "settled-new"}) {
		t.Fatalf("credit_usage with a queued batch = %v, want queued-batch kept", got)
	}
	if err := s.UpdateMessageStatus(ctx, rowID, MsgSent, 250); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PurgeOldMessages(ctx, cutoff); err != nil {
		t.Fatal(err)
	}
	if got := remaining(); !reflect.DeepEqual(got, []string{"ahead-of-snapshot", "pending-old", "settled-new"}) {
		t.Fatalf("credit_usage after delivery = %v, want queued-batch removed", got)
	}
	var memberships int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM credit_batch_messages WHERE message_row_id = ?`, rowID).Scan(&memberships); err != nil {
		t.Fatal(err)
	}
	if memberships != 0 {
		t.Fatalf("batch memberships after delivery purge = %d, want 0", memberships)
	}
}

// Member erasure must wait for pending credit settlement: an outbound send is
// already blocked during deletion cooldown, and deleting an unsettled charge
// would lose the only record of what Accounts may still debit. Once settled,
// every billing row for the DID is erased.
func TestCreditErasureWaitsForSettlementThenDeletesBillingRows(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, nil)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	insertTestMemberWithDomain(t, s, did, "billing.example.test")
	now := time.Now().UTC()
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO credit_budget_accounts (did, enforced, spendable_credits, settled_usage_credits)
		VALUES (?, 1, 7, 0)`, did); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO credit_usage (message_id, payer_did, recipient_count, accepted_at)
		VALUES ('msg_erase', ?, 1, ?)`, did, now.UnixNano()); err != nil {
		t.Fatal(err)
	}
	erase := func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err := deleteMemberMailOwnership(ctx, tx, did, nil); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err := erase(); err == nil || !strings.Contains(err.Error(), "credit usage still needs settlement") {
		t.Fatalf("erasure with a pending charge: %v, want a settlement error", err)
	}
	var usage, budgets int
	if err := s.db.QueryRowContext(ctx, `
		SELECT (SELECT COUNT(*) FROM credit_usage WHERE payer_did = ?),
		       (SELECT COUNT(*) FROM credit_budget_accounts WHERE did = ?)`, did, did).Scan(&usage, &budgets); err != nil {
		t.Fatal(err)
	}
	if usage != 1 || budgets != 1 {
		t.Fatalf("rows after refused erasure: usage=%d budgets=%d, want 1 and 1", usage, budgets)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE credit_usage SET settled_seq = 1 WHERE payer_did = ?`, did); err != nil {
		t.Fatal(err)
	}
	if err := erase(); err != nil {
		t.Fatalf("erasure after settlement: %v", err)
	}
	if err := s.db.QueryRowContext(ctx, `
		SELECT (SELECT COUNT(*) FROM credit_usage WHERE payer_did = ?),
		       (SELECT COUNT(*) FROM credit_budget_accounts WHERE did = ?)`, did, did).Scan(&usage, &budgets); err != nil {
		t.Fatal(err)
	}
	if usage != 0 || budgets != 0 {
		t.Fatalf("rows after erasure: usage=%d budgets=%d, want 0 and 0", usage, budgets)
	}

	// Accounts may keep listing a historical payer after erasure. A later
	// budget poll must not restore the erased DID's account row, either while
	// cleanup still keeps the member row or after the row is gone.
	snapshot := CreditBudgetSnapshot{
		Revision: 2, GeneratedAt: now.Add(time.Minute), ExpiresAt: now.Add(time.Hour),
		EnforcementActive: true,
		Accounts: []CreditBudgetAccount{{
			DID: did, Enforced: true, SpendableCredits: 7, SettledUsageCredits: 42,
		}},
	}
	assertNoBillingRows := func(stage string) {
		t.Helper()
		var rows int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM credit_budget_accounts WHERE did = ?`, did).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if rows != 0 {
			t.Fatalf("%s: credit_budget_accounts rows = %d, want 0", stage, rows)
		}
	}
	if _, err := s.execAccountWrite(ctx, `UPDATE members SET deletion_operation_id = 'op_erase' WHERE did = ?`, did); err != nil {
		t.Fatal(err)
	}
	if err := erase(); err != nil {
		t.Fatalf("erasure during cleanup: %v", err)
	}
	if err := s.ReplaceCreditBudgets(ctx, snapshot); err != nil {
		t.Fatalf("budget refresh during cleanup: %v", err)
	}
	assertNoBillingRows("during cleanup")

	// DeleteMemberOwnership spans mail and account tables in one transaction,
	// which the split fixture cannot do: finish the account-side deletion that
	// removes the members row.
	tx, err := s.beginAccountWrite(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := deleteMemberAccountRows(ctx, tx, did); err != nil {
		_ = tx.Rollback()
		t.Fatalf("complete erasure: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("complete erasure: %v", err)
	}
	snapshot.Revision = 3
	snapshot.GeneratedAt = now.Add(2 * time.Minute)
	if err := s.ReplaceCreditBudgets(ctx, snapshot); err != nil {
		t.Fatalf("budget refresh after deletion: %v", err)
	}
	assertNoBillingRows("after deletion")
}

// Accounts can add a DID to the enforced cohort before it enrolls. Caching
// only enforced live members would drop that DID, so once it enrolls Relay
// would treat it as outside the cohort and accept sends without checking or
// charging credits. The snapshot must remember that an enforced DID was
// unmatched and defer that sender until the next poll caches their budget,
// while still never storing a non-member's DID.
func TestCreditBillingPreEnrolledCohortMemberDefersUntilNextPoll(t *testing.T) {
	ctx := t.Context()
	s := preparedTestStore(t, nil)
	const didUnenforced = "did:plc:billingtestaaaaaaaaaaaaa"
	const didPreEnrolled = "did:plc:billingtestbbbbbbbbbbbbb"
	seedCreditBudgetMember(t, s, didUnenforced)
	now := time.Now().UTC()
	policy := CreditPolicy{Enforce: true}
	snapshot := CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []CreditBudgetAccount{{DID: didPreEnrolled, Enforced: true, SpendableCredits: 2}},
	}
	if err := s.ReplaceCreditBudgets(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	var cached int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM credit_budget_accounts WHERE did = ?`, didPreEnrolled).Scan(&cached); err != nil {
		t.Fatal(err)
	}
	if cached != 0 {
		t.Fatalf("cached rows for a pre-enrolled non-member = %d, want 0", cached)
	}
	// A live member outside the enforced cohort is not deferred.
	if err := s.CheckCreditBudget(ctx, didUnenforced, 1, now, policy); err != nil {
		t.Fatalf("unenforced member check: %v", err)
	}
	if charged, err := s.ReserveCreditUsageCharged(ctx, CreditUsage{"unenforced", didUnenforced, 1, now}, policy); err != nil || charged {
		t.Fatalf("unenforced member reserve: charged=%t err=%v, want uncharged acceptance", charged, err)
	}

	// The cohort DID enrolls before the next poll: it is now a member but
	// still has no cached budget row.
	seedCreditBudgetMember(t, s, didPreEnrolled)
	if err := s.CheckCreditBudget(ctx, didPreEnrolled, 1, now, policy); !errors.Is(err, ErrCreditBudgetUnavailable) {
		t.Fatalf("check after pre-enrolled member enrollment: %v, want ErrCreditBudgetUnavailable", err)
	}
	charged, err := s.ReserveCreditUsageCharged(ctx, CreditUsage{"pre-enrolled", didPreEnrolled, 1, now}, policy)
	if !errors.Is(err, ErrCreditBudgetUnavailable) || charged {
		t.Fatalf("reserve after pre-enrolled member enrollment: charged=%t err=%v, want ErrCreditBudgetUnavailable", charged, err)
	}
	var usage, accepted int
	// The earlier unenforced send accepted uncharged, so scope the count to
	// the deferred message: it must leave neither a settlement row nor an
	// acceptance marker.
	if err := s.db.QueryRowContext(ctx, `
		SELECT (SELECT COUNT(*) FROM credit_usage WHERE message_id = ?),
		       (SELECT COUNT(*) FROM credit_accepted_batches WHERE message_id = ?)
	`, "pre-enrolled", "pre-enrolled").Scan(&usage, &accepted); err != nil {
		t.Fatal(err)
	}
	if usage != 0 || accepted != 0 {
		t.Fatalf("rows after deferred reservation: credit_usage=%d credit_accepted_batches=%d, want 0 and 0", usage, accepted)
	}

	// The next snapshot caches the enrolled member's enforced budget.
	snapshot.Revision = 2
	snapshot.GeneratedAt = now.Add(time.Second)
	if err := s.ReplaceCreditBudgets(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckCreditBudget(ctx, didPreEnrolled, 2, now, policy); err != nil {
		t.Fatalf("check two credits after poll: %v", err)
	}
	if charged, err := s.ReserveCreditUsageCharged(ctx, CreditUsage{"pre-enrolled-funded", didPreEnrolled, 2, now}, policy); err != nil || !charged {
		t.Fatalf("reserve two credits after poll: charged=%t err=%v, want charged", charged, err)
	}
	if err := s.CheckCreditBudget(ctx, didPreEnrolled, 1, now, policy); !errors.Is(err, ErrInsufficientCredits) {
		t.Fatalf("check one more credit after poll: %v, want ErrInsufficientCredits", err)
	}
}
