// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestCreditBillingRetriesPrivateBatch(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	now := time.Now().UTC()
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedBillingMember(t, store, did)
	var posts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer billing-test-token" || r.Header.Get("Cache-Control") != "no-store" {
			t.Error("missing private request headers")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /internal/relay/billing/budgets":
			_ = json.NewEncoder(w).Encode(relaystore.CreditBudgetSnapshot{
				Revision: 1, GeneratedAt: now, ExpiresAt: now.Add(time.Minute), EnforcementActive: true,
				Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 8}},
			})
		case "POST /internal/relay/billing/usage":
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			var actual any
			want := map[string]any{"events": []any{map[string]any{
				"messageId": "msg_test", "payerDid": did, "recipientCount": float64(3), "acceptedAt": now.Format(time.RFC3339Nano),
			}}}
			if err := json.Unmarshal(body, &actual); err != nil || !reflect.DeepEqual(actual, want) {
				t.Errorf("usage payload = %s, error = %v", body, err)
			}
			if posts.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = io.WriteString(w, `{"revision":2,"results":[{"messageId":"msg_test","seq":2,"chargedCredits":3,"duplicate":true}]}`)
		default:
			t.Errorf("unexpected billing request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	worker, err := NewCreditBillingWorker(store, server.URL, "billing-test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{MessageID: "msg_test", PayerDID: did, RecipientCount: 3, AcceptedAt: now}, relaystore.CreditPolicy{Enforce: true}); err != nil {
		t.Fatal(err)
	}
	if err := worker.settle(ctx); err == nil {
		t.Fatal("503 treated as an acknowledgment")
	}
	if pending, err := store.ListPendingCreditUsageSettlements(ctx, 10); err != nil || len(pending) != 1 {
		t.Fatalf("pending after 503: %v, %v", pending, err)
	}
	if err := worker.settle(ctx); err != nil {
		t.Fatal(err)
	}
	if pending, err := store.ListPendingCreditUsageSettlements(ctx, 10); err != nil || len(pending) != 0 {
		t.Fatalf("pending after retry: %v, %v", pending, err)
	}
}

func TestCreditBillingTimeoutKeepsLastBudget(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedBillingMember(t, store, did)
	expiry := time.Now().UTC().Add(-time.Second)
	if err := store.ReplaceCreditBudgets(ctx, relaystore.CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: expiry.Add(-time.Minute), ExpiresAt: expiry,
		EnforcementActive: true, OverdraftCredits: 1,
		Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 100}},
	}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer server.Close()
	worker, err := NewCreditBillingWorker(store, server.URL, "billing-test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	worker.client.Timeout = 25 * time.Millisecond
	if err := worker.refresh(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("refresh: %v", err)
	}
	policy := relaystore.CreditPolicy{Enforce: true, MaxOutageGrace: time.Minute, MaxOutageOverdraft: 2}
	for i, id := range []string{"msg_first", "msg_second"} {
		err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
			MessageID: id, PayerDID: did, RecipientCount: 1, AcceptedAt: expiry.Add(time.Second),
		}, policy)
		if i == 0 && err != nil || i == 1 && !errors.Is(err, relaystore.ErrCreditBudgetUnavailable) {
			t.Fatalf("reserve %d: %v", i, err)
		}
	}
}

// seedBillingMember registers the billing test DID so budget snapshots keep
// its account row past Relay's erasure guard.
func seedBillingMember(t *testing.T, store *relaystore.Store, did string) {
	t.Helper()
	if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{DID: did, Status: relaystore.StatusActive}); err != nil {
		t.Fatal(err)
	}
}

func TestCreditBillingLocalSaveFailureKeepsOutageClosed(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedBillingMember(t, store, did)
	now := time.Now().UTC()
	// An expired snapshot with no recorded poll failure: sends already defer
	// retryably and no overdraft is allowed.
	if err := store.ReplaceCreditBudgets(ctx, relaystore.CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute),
		EnforcementActive: true, OverdraftCredits: 25,
		Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 100}},
	}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/internal/relay/billing/budgets" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(relaystore.CreditBudgetSnapshot{
			Revision: 2, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
			Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 100}},
		})
	}))
	defer server.Close()
	worker, err := NewCreditBillingWorker(store, server.URL, "billing-test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.SQLDB().ExecContext(ctx, `
		CREATE TRIGGER reject_budget_replace BEFORE UPDATE ON credit_budget_snapshot
		WHEN NEW.revision <> OLD.revision
		BEGIN SELECT RAISE(ABORT, 'local write failure'); END`); err != nil {
		t.Fatal(err)
	}
	refreshErr := worker.refresh(ctx)
	if _, err := store.SQLDB().ExecContext(ctx, `DROP TRIGGER reject_budget_replace`); err != nil {
		t.Fatal(err)
	}
	if refreshErr == nil {
		t.Fatal("refresh succeeded despite a local SQLite write failure")
	}
	if outageSince := store.CreditBudgetOutageSince(); !outageSince.IsZero() {
		t.Fatalf("outage since = %v after a local save failure, want no outage", outageSince)
	}
	// A healthy feed whose save failed locally is not an outage: the expired
	// snapshot must stay closed instead of permitting overdraft.
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
		MessageID: "msg_after_local_failure", PayerDID: did, RecipientCount: 1, AcceptedAt: now,
	}, relaystore.CreditPolicy{Enforce: true, MaxOutageGrace: time.Hour, MaxOutageOverdraft: 25}); !errors.Is(err, relaystore.ErrCreditBudgetUnavailable) {
		t.Fatalf("reserve after local save failure: %v, want ErrCreditBudgetUnavailable", err)
	}
}

// Regression: a successful Accounts poll that SQLite fails to save must not
// leave outage overdraft enabled from an earlier failed poll. The expired
// snapshot would otherwise keep admitting sends against the stale balance,
// and Accounts could debit purchased credits or create debt after the
// sender's grant expired.
func TestCreditBillingLocalSaveFailureAfterRecordedOutage(t *testing.T) {
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	policy := relaystore.CreditPolicy{Enforce: true, MaxOutageGrace: time.Hour, MaxOutageOverdraft: 25}
	now := time.Now().UTC()

	seedExpiredSnapshot := func(t *testing.T) *relaystore.Store {
		t.Helper()
		store := relaystoretest.New(t)
		seedBillingMember(t, store, did)
		if err := store.ReplaceCreditBudgets(t.Context(), relaystore.CreditBudgetSnapshot{
			Revision: 1, GeneratedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute),
			EnforcementActive: true, OverdraftCredits: 25,
			Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 100}},
		}); err != nil {
			t.Fatal(err)
		}
		return store
	}
	outageSince := func(t *testing.T, store *relaystore.Store) time.Time {
		t.Helper()
		return store.CreditBudgetOutageSince()
	}
	assertUnavailable := func(t *testing.T, store *relaystore.Store, messageID string) {
		t.Helper()
		ctx := t.Context()
		if err := store.CheckCreditBudget(ctx, did, 1, now, policy); !errors.Is(err, relaystore.ErrCreditBudgetUnavailable) {
			t.Fatalf("check budget = %v, want ErrCreditBudgetUnavailable", err)
		}
		if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
			MessageID: messageID, PayerDID: did, RecipientCount: 1, AcceptedAt: now,
		}, policy); !errors.Is(err, relaystore.ErrCreditBudgetUnavailable) {
			t.Fatalf("reserve = %v, want ErrCreditBudgetUnavailable", err)
		}
	}

	t.Run("failed save after recorded outage", func(t *testing.T) {
		ctx := t.Context()
		store := seedExpiredSnapshot(t)
		var healthy atomic.Bool
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/internal/relay/billing/budgets" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if !healthy.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(relaystore.CreditBudgetSnapshot{
				Revision: 2, GeneratedAt: now.Add(-2 * time.Minute), ExpiresAt: now.Add(-time.Minute),
				EnforcementActive: true, OverdraftCredits: 25,
				Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 0}},
			})
		}))
		defer server.Close()
		worker, err := NewCreditBillingWorker(store, server.URL, "billing-test-token", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err := worker.refresh(ctx); err == nil {
			t.Fatal("refresh succeeded during a 503 outage")
		}
		if got := outageSince(t, store); got.IsZero() {
			t.Fatal("no outage after a failed poll, want a recorded outage")
		}
		if err := store.CheckCreditBudget(ctx, did, 1, now, policy); err != nil {
			t.Fatalf("check within outage overdraft: %v", err)
		}

		healthy.Store(true)
		if _, err := store.SQLDB().ExecContext(ctx, `
			CREATE TRIGGER reject_budget_replace BEFORE UPDATE ON credit_budget_snapshot
			WHEN NEW.revision <> OLD.revision
			BEGIN SELECT RAISE(ABORT, 'local write failure'); END`); err != nil {
			t.Fatal(err)
		}
		refreshErr := worker.refresh(ctx)
		if _, err := store.SQLDB().ExecContext(ctx, `DROP TRIGGER reject_budget_replace`); err != nil {
			t.Fatal(err)
		}
		if refreshErr == nil {
			t.Fatal("refresh succeeded despite a local SQLite write failure")
		}
		if got := outageSince(t, store); !got.IsZero() {
			t.Fatalf("outage since = %v after a local save failure, want no outage", got)
		}
		assertUnavailable(t, store, "msg_after_failed_save")
	})

	t.Run("failed save and failed outage clear", func(t *testing.T) {
		ctx := t.Context()
		store := seedExpiredSnapshot(t)
		var mode atomic.Int32 // 0 = 503 outage, 1 = healthy expired snapshot, 2 = healthy unexpired snapshot
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/internal/relay/billing/budgets" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			switch mode.Load() {
			case 0:
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			case 1:
				_ = json.NewEncoder(w).Encode(relaystore.CreditBudgetSnapshot{
					Revision: 2, GeneratedAt: now.Add(-2 * time.Minute), ExpiresAt: now.Add(-time.Minute),
					EnforcementActive: true, OverdraftCredits: 25,
					Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 0}},
				})
			default:
				_ = json.NewEncoder(w).Encode(relaystore.CreditBudgetSnapshot{
					Revision: 2, GeneratedAt: now.Add(-2 * time.Minute), ExpiresAt: now.Add(time.Hour),
					EnforcementActive: true, OverdraftCredits: 25,
					Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 0}},
				})
			}
		}))
		defer server.Close()
		worker, err := NewCreditBillingWorker(store, server.URL, "billing-test-token", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err := worker.refresh(ctx); err == nil {
			t.Fatal("refresh succeeded during a 503 outage")
		}
		if got := outageSince(t, store); got.IsZero() {
			t.Fatal("no outage after a failed poll, want a recorded outage")
		}
		if err := store.CheckCreditBudget(ctx, did, 1, now, policy); err != nil {
			t.Fatalf("check within outage overdraft: %v", err)
		}

		if _, err := store.SQLDB().ExecContext(ctx, `
			CREATE TRIGGER reject_budget_update BEFORE UPDATE ON credit_budget_snapshot
			BEGIN SELECT RAISE(ABORT, 'local write failure'); END`); err != nil {
			t.Fatal(err)
		}
		mode.Store(1)
		refreshErr := worker.refresh(ctx)
		if _, err := store.SQLDB().ExecContext(ctx, `DROP TRIGGER reject_budget_update`); err != nil {
			t.Fatal(err)
		}
		if refreshErr == nil {
			t.Fatal("refresh succeeded despite a local SQLite write failure")
		}
		// The healthy snapshot was dropped locally, so the in-memory outage
		// marker is cleared; the unsaved-snapshot guard must keep overdraft
		// closed until a fresh snapshot commits.
		if got := outageSince(t, store); !got.IsZero() {
			t.Fatalf("outage since = %v after a dropped healthy snapshot, want no outage", got)
		}
		assertUnavailable(t, store, "msg_unsaved_snapshot")

		// A later 503 must not reopen overdraft while the valid snapshot
		// is still unsaved.
		mode.Store(0)
		if err := worker.refresh(ctx); err == nil {
			t.Fatal("refresh succeeded during a 503 outage")
		}
		assertUnavailable(t, store, "msg_unsaved_snapshot_after_503")

		// The next healthy poll commits the snapshot and normal
		// enforcement resumes: the expired grant is gone and the sender
		// is genuinely unfunded.
		mode.Store(2)
		if err := worker.refresh(ctx); err != nil {
			t.Fatal(err)
		}
		var revision, spendable int64
		if err := store.SQLDB().QueryRowContext(ctx, `
			SELECT s.revision, COALESCE(a.spendable_credits, -1)
			FROM credit_budget_snapshot s LEFT JOIN credit_budget_accounts a ON a.did = ?
			WHERE s.id = 1`, did).Scan(&revision, &spendable); err != nil {
			t.Fatal(err)
		}
		if revision != 2 || spendable != 0 {
			t.Fatalf("stored snapshot revision = %d spendable = %d, want 2 and 0", revision, spendable)
		}
		if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
			MessageID: "msg_after_healthy_poll", PayerDID: did, RecipientCount: 1, AcceptedAt: now,
		}, policy); !errors.Is(err, relaystore.ErrInsufficientCredits) {
			t.Fatalf("reserve after healthy poll = %v, want ErrInsufficientCredits", err)
		}
	})

	t.Run("restart after failed save defers against the expired snapshot", func(t *testing.T) {
		ctx := t.Context()
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "relay.db")
		accountsPath := filepath.Join(dir, "accounts.db")
		openStore := func() *relaystore.Store {
			t.Helper()
			store, err := relaystoretest.OpenPathWithOptions(t, dbPath, nil, relaystore.StoreOptions{AccountsDatabasePath: accountsPath})
			if err != nil {
				t.Fatal(err)
			}
			return store
		}
		store := openStore()
		seedBillingMember(t, store, did)
		if err := store.ReplaceCreditBudgets(ctx, relaystore.CreditBudgetSnapshot{
			Revision: 1, GeneratedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute),
			EnforcementActive: true, OverdraftCredits: 25,
			Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 100}},
		}); err != nil {
			t.Fatal(err)
		}
		var healthy atomic.Bool
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/internal/relay/billing/budgets" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if !healthy.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_ = json.NewEncoder(w).Encode(relaystore.CreditBudgetSnapshot{
				Revision: 2, GeneratedAt: now, ExpiresAt: now.Add(time.Hour),
				EnforcementActive: true, OverdraftCredits: 25,
				Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 0}},
			})
		}))
		defer server.Close()
		worker, err := NewCreditBillingWorker(store, server.URL, "billing-test-token", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if err := worker.refresh(ctx); err == nil {
			t.Fatal("refresh succeeded during a 503 outage")
		}
		if store.CreditBudgetOutageSince().IsZero() {
			t.Fatal("no outage after a failed poll, want a recorded outage")
		}
		if err := store.CheckCreditBudget(ctx, did, 1, now, policy); err != nil {
			t.Fatalf("check within outage overdraft: %v", err)
		}

		healthy.Store(true)
		if _, err := store.SQLDB().ExecContext(ctx, `
			CREATE TRIGGER reject_budget_replace BEFORE UPDATE ON credit_budget_snapshot
			BEGIN SELECT RAISE(ABORT, 'local write failure'); END`); err != nil {
			t.Fatal(err)
		}
		refreshErr := worker.refresh(ctx)
		if _, err := store.SQLDB().ExecContext(ctx, `DROP TRIGGER reject_budget_replace`); err != nil {
			t.Fatal(err)
		}
		if refreshErr == nil {
			t.Fatal("refresh succeeded despite a local SQLite write failure")
		}
		if err := store.Close(); err != nil {
			t.Fatal(err)
		}

		// The restarted process has no in-memory outage marker. Before any
		// poll runs, the expired snapshot must defer retryably instead of
		// reusing the old outage overdraft.
		reopened := openStore()
		t.Cleanup(func() { _ = reopened.Close() })
		if err := reopened.CheckCreditBudget(ctx, did, 1, now, policy); !errors.Is(err, relaystore.ErrCreditBudgetUnavailable) {
			t.Fatalf("check after restart: %v, want ErrCreditBudgetUnavailable", err)
		}
		if err := reopened.ReserveCreditUsage(ctx, relaystore.CreditUsage{
			MessageID: "msg_after_restart", PayerDID: did, RecipientCount: 1, AcceptedAt: now,
		}, policy); !errors.Is(err, relaystore.ErrCreditBudgetUnavailable) {
			t.Fatalf("reserve after restart: %v, want ErrCreditBudgetUnavailable", err)
		}
	})
}

func seedCreditPending(t *testing.T, store *relaystore.Store, did string, now time.Time, credits int64) {
	t.Helper()
	seedBillingMember(t, store, did)
	ctx := t.Context()
	if err := store.ReplaceCreditBudgets(ctx, relaystore.CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 4}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
		MessageID: "first", PayerDID: did, RecipientCount: credits, AcceptedAt: now,
	}, relaystore.CreditPolicy{Enforce: true}); err != nil {
		t.Fatal(err)
	}
}

func TestCreditBillingHonorsRolloutExpiryFromFeed(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedBillingMember(t, store, did)
	now := time.Now().UTC()
	expiry := now.Add(-time.Minute)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /internal/relay/billing/budgets":
			_ = json.NewEncoder(w).Encode(relaystore.CreditBudgetSnapshot{
				Revision: 1, GeneratedAt: now.Add(-time.Hour), ExpiresAt: expiry,
				EnforcementActive: true, EnforcementExpiresAt: &expiry,
				Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 100}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	worker, err := NewCreditBillingWorker(store, server.URL, "billing-test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	// The feed's rollout deadline has passed, so the cached expiry is not an
	// outage: the send is left uncharged rather than charged during grace.
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
		MessageID: "msg_after_rollout", PayerDID: did, RecipientCount: 1, AcceptedAt: now,
	}, relaystore.CreditPolicy{Enforce: true, MaxOutageGrace: time.Hour, MaxOutageOverdraft: 25}); err != nil {
		t.Fatalf("after rollout expiry: %v, want uncharged acceptance", err)
	}
	if pending, err := store.ListPendingCreditUsageSettlements(ctx, 10); err != nil || len(pending) != 0 {
		t.Fatalf("after rollout expiry left usage: %v, %v", pending, err)
	}
}

func TestCreditBillingRefreshSettlesBeforePolling(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	now := time.Now().UTC()
	seedCreditPending(t, store, did, now, 3)

	var mu sync.Mutex
	var order []string
	record := func(label string) {
		mu.Lock()
		order = append(order, label)
		mu.Unlock()
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /internal/relay/billing/usage":
			record("post")
			_, _ = io.WriteString(w, `{"revision":2,"results":[{"messageId":"first","seq":2,"chargedCredits":3}]}`)
		case "GET /internal/relay/billing/budgets":
			record("get")
			_ = json.NewEncoder(w).Encode(relaystore.CreditBudgetSnapshot{
				Revision: 2, GeneratedAt: now.Add(time.Second), ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
				Accounts: []relaystore.CreditBudgetAccount{{
					DID: did, Enforced: true, SpendableCredits: 1, SettledUsageIDs: []string{"first"},
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	worker, err := NewCreditBillingWorker(store, server.URL, "billing-test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotOrder := append([]string(nil), order...)
	mu.Unlock()
	if !reflect.DeepEqual(gotOrder, []string{"post", "get"}) {
		t.Fatalf("refresh order = %v, want settlement recorded before poll", gotOrder)
	}
	if pending, err := store.ListPendingCreditUsageSettlements(ctx, 10); err != nil || len(pending) != 0 {
		t.Fatalf("pending after refresh: %v, %v", pending, err)
	}
	// The three-credit debit is already in the reduced balance; a funded
	// one-credit send must pass and the next must not.
	policy := relaystore.CreditPolicy{Enforce: true}
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{MessageID: "second", PayerDID: did, RecipientCount: 1, AcceptedAt: now}, policy); err != nil {
		t.Fatalf("funded send after refresh: %v", err)
	}
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{MessageID: "third", PayerDID: did, RecipientCount: 1, AcceptedAt: now}, policy); !errors.Is(err, relaystore.ErrInsufficientCredits) {
		t.Fatalf("spend beyond reduced balance: %v", err)
	}
}

func TestCreditBillingPollReconcilesLostSettlementReply(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	now := time.Now().UTC()
	seedCreditPending(t, store, did, now, 3)

	// Accounts committed the debit but every usage reply is lost (503).
	// The budget feed reports the reduced balance and the settled ID.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /internal/relay/billing/usage":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "GET /internal/relay/billing/budgets":
			_ = json.NewEncoder(w).Encode(relaystore.CreditBudgetSnapshot{
				Revision: 2, GeneratedAt: now.Add(time.Second), ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
				Accounts: []relaystore.CreditBudgetAccount{{
					DID: did, Enforced: true, SpendableCredits: 1, SettledUsageIDs: []string{"first"},
				}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	worker, err := NewCreditBillingWorker(store, server.URL, "billing-test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if pending, err := store.ListPendingCreditUsageSettlements(ctx, 10); err != nil || len(pending) != 0 {
		t.Fatalf("pending after lost reply poll: %v, %v", pending, err)
	}
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
		MessageID: "second", PayerDID: did, RecipientCount: 1, AcceptedAt: now,
	}, relaystore.CreditPolicy{Enforce: true}); err != nil {
		t.Fatalf("funded send after lost reply: %v", err)
	}
}

func TestCreditBillingPollWaitsForSettlementReceipt(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	now := time.Now().UTC()
	seedCreditPending(t, store, did, now, 3)

	entered := make(chan struct{})
	release := make(chan struct{})
	getSeen := make(chan struct{}, 1)
	var releaseOnce sync.Once
	releasePost := func() { releaseOnce.Do(func() { close(release) }) }
	defer releasePost()

	var mu sync.Mutex
	var order []string
	record := func(label string) {
		mu.Lock()
		order = append(order, label)
		mu.Unlock()
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /internal/relay/billing/usage":
			record("post")
			close(entered)
			<-release
			_, _ = io.WriteString(w, `{"revision":2,"results":[{"messageId":"first","seq":2,"chargedCredits":3}]}`)
		case "GET /internal/relay/billing/budgets":
			record("get")
			select {
			case getSeen <- struct{}{}:
			default:
			}
			_ = json.NewEncoder(w).Encode(relaystore.CreditBudgetSnapshot{
				Revision: 2, GeneratedAt: now.Add(time.Second), ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
				Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 1}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	worker, err := NewCreditBillingWorker(store, server.URL, "billing-test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	settleDone := make(chan error, 1)
	go func() { settleDone <- worker.settle(ctx) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("settlement request never started")
	}

	refreshDone := make(chan error, 1)
	go func() { refreshDone <- worker.refresh(ctx) }()
	select {
	case <-getSeen:
		t.Fatal("budget poll ran while settlement receipt was in flight")
	case <-time.After(75 * time.Millisecond):
	}
	releasePost()

	if err := <-settleDone; err != nil {
		t.Fatalf("settle: %v", err)
	}
	if err := <-refreshDone; err != nil {
		t.Fatalf("refresh: %v", err)
	}
	mu.Lock()
	gotOrder := append([]string(nil), order...)
	mu.Unlock()
	if !reflect.DeepEqual(gotOrder, []string{"post", "get"}) {
		t.Fatalf("order = %v, want post before get", gotOrder)
	}
}

// Regression: Accounts returns at most 64 settled IDs per payer in a
// budget snapshot. A settlement post must therefore carry at most 64
// events, so a lost reply can never leave an already-debited event
// outside the snapshot's settled IDs to be subtracted twice. With 65
// pending one-credit events and a lost reply on the first post, the
// snapshot reconciles the 64 debited events, msg_64 stays pending
// against the reduced balance, and one more credit still spends.
func TestCreditBillingLostReplyWith65PendingEventsDoesNotDoubleSubtract(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedBillingMember(t, store, did)
	now := time.Now().UTC()
	if err := store.ReplaceCreditBudgets(ctx, relaystore.CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 66}},
	}); err != nil {
		t.Fatal(err)
	}
	policy := relaystore.CreditPolicy{Enforce: true}
	for i := range 65 {
		if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
			MessageID: fmt.Sprintf("msg_%02d", i), PayerDID: did, RecipientCount: 1, AcceptedAt: now,
		}, policy); err != nil {
			t.Fatalf("reserve msg_%02d: %v", i, err)
		}
	}

	var mu sync.Mutex
	postCount := 0
	accountsSpendable := int64(66)
	var settledIDs []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /internal/relay/billing/usage":
			var req struct {
				Events []relaystore.CreditUsage `json:"events"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			postCount = len(req.Events)
			// Accounts commits every posted debit, but its snapshot
			// window holds at most 64 settled IDs per payer.
			accountsSpendable = 66 - int64(len(req.Events))
			settledIDs = settledIDs[:0]
			for i, event := range req.Events {
				if i < 64 {
					settledIDs = append(settledIDs, event.MessageID)
				}
			}
			mu.Unlock()
			w.WriteHeader(http.StatusServiceUnavailable)
		case "GET /internal/relay/billing/budgets":
			mu.Lock()
			snapshot := relaystore.CreditBudgetSnapshot{
				Revision: 2, GeneratedAt: now.Add(time.Second), ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
				Accounts: []relaystore.CreditBudgetAccount{{
					DID: did, Enforced: true, SpendableCredits: accountsSpendable,
					SettledUsageIDs: append([]string(nil), settledIDs...),
				}},
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(snapshot)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	worker, err := NewCreditBillingWorker(store, server.URL, "billing-test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotPostCount := postCount
	mu.Unlock()
	if gotPostCount != 64 {
		t.Fatalf("first settlement post carried %d events, want 64", gotPostCount)
	}
	pending, err := store.ListPendingCreditUsageSettlements(ctx, 10)
	if err != nil || len(pending) != 1 || pending[0].MessageID != "msg_64" {
		t.Fatalf("pending after lost reply: %v, %v; want only msg_64", pending, err)
	}
	// Accounts holds 2 credits and msg_64 is still pending, so exactly
	// one more one-credit send fits.
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
		MessageID: "msg_65", PayerDID: did, RecipientCount: 1, AcceptedAt: now,
	}, policy); err != nil {
		t.Fatalf("reserve msg_65: %v, want success against the reconciled balance", err)
	}
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
		MessageID: "msg_66", PayerDID: did, RecipientCount: 1, AcceptedAt: now,
	}, policy); !errors.Is(err, relaystore.ErrInsufficientCredits) {
		t.Fatalf("reserve msg_66: %v, want ErrInsufficientCredits", err)
	}
}

// Regression: a settlement retry must resend the exact batch whose reply
// was lost. Re-querying by accepted_at would let a row committed with an
// earlier timestamp displace an event Accounts may already have debited,
// leaving a debited row outside the snapshot's 64 settled IDs.
func TestCreditBillingRetryPinsBatchAgainstEarlierTimestampInsert(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedBillingMember(t, store, did)
	now := time.Now().UTC()
	if err := store.ReplaceCreditBudgets(ctx, relaystore.CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 66}},
	}); err != nil {
		t.Fatal(err)
	}
	policy := relaystore.CreditPolicy{Enforce: true}
	for i := 1; i <= 64; i++ {
		messageID := fmt.Sprintf("msg_%02d", i)
		if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
			MessageID: messageID, PayerDID: did, RecipientCount: 1, AcceptedAt: now,
		}, policy); err != nil {
			t.Fatalf("reserve %s: %v", messageID, err)
		}
	}

	var mu sync.Mutex
	var posts [][]string
	debited := make(map[string]bool)
	var debitedOrder []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /internal/relay/billing/usage":
			var req struct {
				Events []relaystore.CreditUsage `json:"events"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			ids := make([]string, len(req.Events))
			for i, event := range req.Events {
				ids[i] = event.MessageID
				// Accounts commits each debit even though the reply
				// below is lost, and only the first debit counts.
				if !debited[event.MessageID] {
					debited[event.MessageID] = true
					debitedOrder = append(debitedOrder, event.MessageID)
				}
			}
			posts = append(posts, ids)
			mu.Unlock()
			w.WriteHeader(http.StatusServiceUnavailable)
		case "GET /internal/relay/billing/budgets":
			mu.Lock()
			settled := debitedOrder
			if len(settled) > 64 {
				settled = settled[len(settled)-64:]
			}
			snapshot := relaystore.CreditBudgetSnapshot{
				Revision: 2, GeneratedAt: now.Add(time.Second), ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
				Accounts: []relaystore.CreditBudgetAccount{{
					DID: did, Enforced: true, SpendableCredits: 66 - int64(len(debited)),
					SettledUsageIDs: append([]string(nil), settled...),
				}},
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(snapshot)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	worker, err := NewCreditBillingWorker(store, server.URL, "billing-test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.settle(ctx); err == nil {
		t.Fatal("503 treated as an acknowledgment")
	}
	// A concurrent reservation with an earlier timestamp commits before
	// the retry. It must not displace an event from the pinned batch.
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
		MessageID: "msg_00", PayerDID: did, RecipientCount: 1, AcceptedAt: now.Add(-time.Minute),
	}, policy); err != nil {
		t.Fatalf("reserve msg_00: %v", err)
	}
	if err := worker.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotPosts := append([][]string(nil), posts...)
	mu.Unlock()
	if len(gotPosts) != 2 {
		t.Fatalf("settlement posts = %d, want 2", len(gotPosts))
	}
	want := make([]string, 64)
	for i := range want {
		want[i] = fmt.Sprintf("msg_%02d", i+1)
	}
	if !reflect.DeepEqual(gotPosts[1], want) {
		t.Fatalf("retry posted %v, want the pinned msg_01..msg_64 batch", gotPosts[1])
	}
	if pending, err := store.ListPendingCreditUsageSettlements(ctx, 10); err != nil || len(pending) != 1 || pending[0].MessageID != "msg_00" {
		t.Fatalf("pending after snapshot reconcile: %v, %v; want only msg_00", pending, err)
	}
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
		MessageID: "msg_65", PayerDID: did, RecipientCount: 1, AcceptedAt: now,
	}, policy); err != nil {
		t.Fatalf("reserve msg_65: %v, want success against the reconciled balance", err)
	}
}

// Regression: the pinned settlement batch is durable in SQLite. After a
// lost reply, a restarted worker must resend the exact same 64 events
// instead of letting a concurrently inserted earlier-timestamp row
// displace one. A displaced, already-debited event would fall outside
// Accounts' 64-ID snapshot window and be subtracted twice.
func TestCreditBillingWorkerPinnedBatchSurvivesRestart(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedBillingMember(t, store, did)
	now := time.Now().UTC()
	if err := store.ReplaceCreditBudgets(ctx, relaystore.CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 66}},
	}); err != nil {
		t.Fatal(err)
	}
	policy := relaystore.CreditPolicy{Enforce: true}
	for i := 1; i <= 64; i++ {
		messageID := fmt.Sprintf("msg_%02d", i)
		if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
			MessageID: messageID, PayerDID: did, RecipientCount: 1, AcceptedAt: now,
		}, policy); err != nil {
			t.Fatalf("reserve %s: %v", messageID, err)
		}
	}

	var mu sync.Mutex
	var posts [][]string
	debited := make(map[string]bool)
	spendable := int64(66)
	revision := int64(1)
	first := true
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/internal/relay/billing/usage" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req struct {
			Events []relaystore.CreditUsage `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		ids := make([]string, len(req.Events))
		for i, event := range req.Events {
			ids[i] = event.MessageID
			// Accounts commits the debit even when the reply is lost.
			if !debited[event.MessageID] {
				debited[event.MessageID] = true
				spendable--
			}
		}
		posts = append(posts, ids)
		lost := first
		first = false
		var results []relaystore.CreditUsageSettlement
		if !lost {
			revision++
			for _, event := range req.Events {
				results = append(results, relaystore.CreditUsageSettlement{
					MessageID: event.MessageID, Seq: revision, ChargedCredits: 1,
				})
			}
		}
		mu.Unlock()
		if lost {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"revision": revision, "results": results})
	}))
	defer server.Close()

	worker, err := NewCreditBillingWorker(store, server.URL, "billing-test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.settle(ctx); err == nil {
		t.Fatal("lost settlement reply treated as an acknowledgment")
	}
	// Concurrent insert with an earlier accepted_at while the batch is
	// pinned but unacknowledged.
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
		MessageID: "msg_00", PayerDID: did, RecipientCount: 1, AcceptedAt: now.Add(-time.Minute),
	}, policy); err != nil {
		t.Fatalf("reserve msg_00: %v", err)
	}
	// A new worker instance simulates a Relay restart.
	restarted, err := NewCreditBillingWorker(store, server.URL, "billing-test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.settle(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotPosts := append([][]string(nil), posts...)
	gotSpendable := spendable
	gotRevision := revision
	mu.Unlock()
	if len(gotPosts) != 3 {
		t.Fatalf("settlement posts = %d, want 3", len(gotPosts))
	}
	want := make([]string, 64)
	for i := range want {
		want[i] = fmt.Sprintf("msg_%02d", i+1)
	}
	if !reflect.DeepEqual(gotPosts[0], want) || !reflect.DeepEqual(gotPosts[1], want) {
		t.Fatalf("posts = %v, want the pinned msg_01..msg_64 batch twice", gotPosts)
	}
	if !reflect.DeepEqual(gotPosts[2], []string{"msg_00"}) {
		t.Fatalf("posts after draining msg_00 = %v, want msg_00 last", gotPosts)
	}
	if pending, err := store.ListPendingCreditUsageSettlements(ctx, 10); err != nil || len(pending) != 0 {
		t.Fatalf("pending after retry: %v, %v; want none", pending, err)
	}
	// Accounts debited 65 credits exactly once each: one credit remains,
	// so the 66th submission fits and the 67th does not.
	if gotSpendable != 1 {
		t.Fatalf("Accounts spendable = %d, want 1 (65 debits from 66)", gotSpendable)
	}
	if err := store.ReplaceCreditBudgets(ctx, relaystore.CreditBudgetSnapshot{
		Revision: gotRevision, GeneratedAt: now.Add(time.Minute), ExpiresAt: now.Add(2 * time.Hour), EnforcementActive: true,
		Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: gotSpendable}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
		MessageID: "msg_65", PayerDID: did, RecipientCount: 1, AcceptedAt: now,
	}, policy); err != nil {
		t.Fatalf("reserve msg_65: %v, want success against the reconciled balance", err)
	}
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
		MessageID: "msg_66", PayerDID: did, RecipientCount: 1, AcceptedAt: now,
	}, policy); !errors.Is(err, relaystore.ErrInsufficientCredits) {
		t.Fatalf("reserve msg_66: %v, want ErrInsufficientCredits", err)
	}
}

// Regression: after a lost settlement reply, the pinned batch can age
// past Accounts' one-hour settled-ID window. A later budget snapshot then
// installs the reduced balance without listing the debited row, and
// subtracting it again would permanently reject a funded send. Until a
// settlement receipt clears the row, the ambiguous in-flight batch must
// defer retryably instead.
func TestCreditBillingPostWindowSettlementDefersInsteadOfRejecting(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedBillingMember(t, store, did)
	now := time.Now().UTC()
	if err := store.ReplaceCreditBudgets(ctx, relaystore.CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 2}},
	}); err != nil {
		t.Fatal(err)
	}
	policy := relaystore.CreditPolicy{Enforce: true}
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
		MessageID: "msg_01", PayerDID: did, RecipientCount: 1, AcceptedAt: now,
	}, policy); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	spendable := int64(2)
	debited := make(map[string]bool)
	var postFails atomic.Bool
	postFails.Store(true)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /internal/relay/billing/usage":
			var req struct {
				Events []relaystore.CreditUsage `json:"events"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			// Accounts commits every debit even when the reply is lost.
			for _, event := range req.Events {
				if !debited[event.MessageID] {
					debited[event.MessageID] = true
					spendable -= event.RecipientCount
				}
			}
			fails := postFails.Load()
			mu.Unlock()
			if fails {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			results := make([]relaystore.CreditUsageSettlement, len(req.Events))
			for i, event := range req.Events {
				results[i] = relaystore.CreditUsageSettlement{
					MessageID: event.MessageID, Seq: 2, ChargedCredits: event.RecipientCount, Duplicate: true,
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"revision": 2, "results": results})
		case "GET /internal/relay/billing/budgets":
			mu.Lock()
			// More than an hour after the lost reply, Accounts no longer
			// lists the debited event, but its reduced balance includes it.
			snapshot := relaystore.CreditBudgetSnapshot{
				Revision: 2, GeneratedAt: now.Add(2 * time.Hour), ExpiresAt: now.Add(3 * time.Hour), EnforcementActive: true,
				Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: spendable}},
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(snapshot)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	worker, err := NewCreditBillingWorker(store, server.URL, "billing-test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.settle(ctx); err == nil {
		t.Fatal("503 treated as an acknowledgment")
	}
	if err := worker.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotSpendable := spendable
	mu.Unlock()
	if gotSpendable != 1 {
		t.Fatalf("Accounts spendable = %d, want 1 after the lost one-credit debit", gotSpendable)
	}
	// The balance covers one more credit if Accounts already debited the
	// unacknowledged batch, so the send must defer, not bounce.
	if err := store.CheckCreditBudget(ctx, did, 1, now, policy); !errors.Is(err, relaystore.ErrCreditBudgetUnavailable) {
		t.Fatalf("check budget for a funded send = %v, want ErrCreditBudgetUnavailable", err)
	}
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
		MessageID: "msg_02", PayerDID: did, RecipientCount: 1, AcceptedAt: now,
	}, policy); !errors.Is(err, relaystore.ErrCreditBudgetUnavailable) {
		t.Fatalf("reserve one recipient = %v, want ErrCreditBudgetUnavailable", err)
	}
	// Three recipients exceed the balance even if the in-flight debit is
	// already reflected, so that one is a real permanent rejection.
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
		MessageID: "msg_03", PayerDID: did, RecipientCount: 3, AcceptedAt: now,
	}, policy); !errors.Is(err, relaystore.ErrInsufficientCredits) {
		t.Fatalf("reserve three recipients = %v, want ErrInsufficientCredits", err)
	}

	// Once the settlement endpoint answers, the receipt clears msg_01 and
	// normal enforcement resumes.
	postFails.Store(false)
	if err := worker.settle(ctx); err != nil {
		t.Fatal(err)
	}
	if pending, err := store.ListPendingCreditUsageSettlements(ctx, 10); err != nil || len(pending) != 0 {
		t.Fatalf("pending after settlement receipt: %v, %v", pending, err)
	}
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
		MessageID: "msg_04", PayerDID: did, RecipientCount: 1, AcceptedAt: now,
	}, policy); err != nil {
		t.Fatalf("funded send after settlement receipt: %v", err)
	}
}

func TestCreditBillingSettleDrainsMultipleBatches(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedBillingMember(t, store, did)
	now := time.Now().UTC()
	if err := store.ReplaceCreditBudgets(ctx, relaystore.CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 66}},
	}); err != nil {
		t.Fatal(err)
	}
	policy := relaystore.CreditPolicy{Enforce: true}
	for i := range 65 {
		if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
			MessageID: fmt.Sprintf("msg_%02d", i), PayerDID: did, RecipientCount: 1, AcceptedAt: now,
		}, policy); err != nil {
			t.Fatalf("reserve msg_%02d: %v", i, err)
		}
	}
	var mu sync.Mutex
	var postCounts []int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/internal/relay/billing/usage" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var req struct {
			Events []relaystore.CreditUsage `json:"events"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		postCounts = append(postCounts, len(req.Events))
		mu.Unlock()
		results := make([]relaystore.CreditUsageSettlement, len(req.Events))
		for i, event := range req.Events {
			results[i] = relaystore.CreditUsageSettlement{MessageID: event.MessageID, Seq: int64(i + 1), ChargedCredits: 1}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"revision": int64(len(results)), "results": results})
	}))
	defer server.Close()

	worker, err := NewCreditBillingWorker(store, server.URL, "billing-test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.settle(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotCounts := append([]int(nil), postCounts...)
	mu.Unlock()
	if !reflect.DeepEqual(gotCounts, []int{64, 1}) {
		t.Fatalf("settlement post counts = %v, want [64 1]", gotCounts)
	}
	if pending, err := store.ListPendingCreditUsageSettlements(ctx, 10); err != nil || len(pending) != 0 {
		t.Fatalf("pending after draining settles: %v, %v", pending, err)
	}
}

// Regression: refresh must settle at most one batch before polling. A
// large backlog used to keep w.mu held while every batch posted, which
// could outlast the budget snapshot's expiry and starve the poll. settle
// still drains the rest, releasing w.mu between batches.
func TestCreditBillingRefreshDoesNotWaitForFullBacklogDrain(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedBillingMember(t, store, did)
	const probeDID = "did:plc:billingprobeaaaaaaaaaaaa"
	seedBillingMember(t, store, probeDID)
	now := time.Now().UTC()
	if err := store.ReplaceCreditBudgets(ctx, relaystore.CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 192}},
	}); err != nil {
		t.Fatal(err)
	}
	policy := relaystore.CreditPolicy{Enforce: true}
	for i := range 192 {
		if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
			MessageID: fmt.Sprintf("msg_%03d", i), PayerDID: did, RecipientCount: 1, AcceptedAt: now,
		}, policy); err != nil {
			t.Fatalf("reserve msg_%03d: %v", i, err)
		}
	}

	var mu sync.Mutex
	var postCounts []int
	gets := 0
	getsAfterPosts := -1
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /internal/relay/billing/usage":
			var req struct {
				Events []relaystore.CreditUsage `json:"events"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			postCounts = append(postCounts, len(req.Events))
			mu.Unlock()
			results := make([]relaystore.CreditUsageSettlement, len(req.Events))
			for i, event := range req.Events {
				results[i] = relaystore.CreditUsageSettlement{MessageID: event.MessageID, Seq: int64(i + 1), ChargedCredits: 1}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"revision": int64(len(results)), "results": results})
		case "GET /internal/relay/billing/budgets":
			mu.Lock()
			gets++
			getsAfterPosts = len(postCounts)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(relaystore.CreditBudgetSnapshot{
				Revision: 2, GeneratedAt: now.Add(time.Second), ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
				Accounts: []relaystore.CreditBudgetAccount{
					{DID: did, Enforced: true, SpendableCredits: 128},
					{DID: probeDID, Enforced: true, SpendableCredits: 5},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	worker, err := NewCreditBillingWorker(store, server.URL, "billing-test-token", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	firstPosts := append([]int(nil), postCounts...)
	firstGets, firstGetsAfter := gets, getsAfterPosts
	mu.Unlock()
	if !reflect.DeepEqual(firstPosts, []int{64}) {
		t.Fatalf("refresh settlement posts = %v, want one 64-event batch", firstPosts)
	}
	if firstGets != 1 || firstGetsAfter != 1 {
		t.Fatalf("budget polls = %d after %d posts, want one poll after one batch", firstGets, firstGetsAfter)
	}
	// The poll installed the fresh snapshot: the probe account's new
	// five-credit allowance is what the budget check now reads.
	if err := store.CheckCreditBudget(ctx, probeDID, 5, now, policy); err != nil {
		t.Fatalf("check 5 after poll: %v", err)
	}
	if err := store.CheckCreditBudget(ctx, probeDID, 6, now, policy); !errors.Is(err, relaystore.ErrInsufficientCredits) {
		t.Fatalf("check 6 after poll: %v, want ErrInsufficientCredits", err)
	}
	// settle drains the remaining two batches.
	if err := worker.settle(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	allPosts := append([]int(nil), postCounts...)
	mu.Unlock()
	if !reflect.DeepEqual(allPosts, []int{64, 64, 64}) {
		t.Fatalf("settlement post counts = %v, want [64 64 64]", allPosts)
	}
	if pending, err := store.ListPendingCreditUsageSettlements(ctx, 10); err != nil || len(pending) != 0 {
		t.Fatalf("pending after draining settles: %v, %v", pending, err)
	}
}

// Accounts clamps a snapshot's ExpiresAt to a sender's bucket or grant
// expiry, which can be far below the configured poll interval. The poll loop
// must wake at that expiry instead of sleeping the whole interval, or
// post-expiry sends would be rejected against a stale balance.
func TestCreditBillingPollsAgainAtSnapshotExpiry(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	store := relaystoretest.New(t)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedBillingMember(t, store, did)
	var polls atomic.Int32
	secondPoll := make(chan struct{})
	var once sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method+" "+r.URL.Path != "GET /internal/relay/billing/budgets" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		now := time.Now().UTC()
		n := polls.Add(1)
		snapshot := relaystore.CreditBudgetSnapshot{
			Revision: int64(n), GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
			Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 10}},
		}
		if n == 1 {
			// A credit bucket expires moments after this poll.
			snapshot.ExpiresAt = now.Add(40 * time.Millisecond)
		} else {
			snapshot.Accounts[0].SpendableCredits = 0
			once.Do(func() { close(secondPoll) })
		}
		_ = json.NewEncoder(w).Encode(snapshot)
	}))
	defer server.Close()

	worker, err := NewCreditBillingWorker(store, server.URL, "billing-test-token", 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	go worker.Run(ctx)
	select {
	case <-secondPoll:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("budget poll did not refresh at the snapshot expiry within 500ms of a 30s interval")
	}
}
