// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestCreditSpoolRecoveryAndDeliveryRetry(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	dir := t.TempDir()
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedBillingMember(t, store, did)
	now := time.Now().UTC()
	expiring := relaystore.CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 2}},
	}
	if err := store.ReplaceCreditBudgets(ctx, expiring); err != nil {
		t.Fatal(err)
	}
	spool := NewSpool(dir)
	for id, message := range map[int64]string{1: "msg_accepted", 2: "msg_accepted", 3: "msg_interrupted"} {
		entry := &QueueEntry{ID: id, MemberDID: did, To: NewRecipientFromEmail("recipient@example.test"), Data: []byte("private mail")}
		if err := spool.stageCreditEntry(entry, message); err != nil {
			t.Fatal(err)
		}
	}
	policy := relaystore.CreditPolicy{Enforce: true}
	event := relaystore.CreditUsage{MessageID: "msg_accepted", PayerDID: did, RecipientCount: 2, AcceptedAt: now}
	if err := store.ReserveCreditUsage(ctx, event, policy); err != nil {
		t.Fatal(err)
	}
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
		MessageID: "msg_later", PayerDID: did, RecipientCount: 1, AcceptedAt: now,
	}, policy); !errors.Is(err, relaystore.ErrInsufficientCredits) {
		t.Fatalf("expected exhausted credits, got %v", err)
	}

	recovered := NewSpool(dir)
	recovered.SetCreditAcceptanceChecker(func(id string) (bool, error) {
		return store.HasAcceptedCreditUsage(ctx, id)
	})
	var attempts int
	var terminalStatus string
	queue := NewQueue(func(result DeliveryResult) { terminalStatus = result.Status }, QueueConfig{
		RetryBackoffs: []time.Duration{time.Millisecond},
		DeliverFunc: func(_ context.Context, entry *QueueEntry, _ string) DeliveryResult {
			attempts++
			status := "bounced"
			if entry.Attempts == 0 {
				status = "deferred"
			}
			return DeliveryResult{EntryID: entry.ID, MemberDID: entry.MemberDID, Status: status}
		},
	})
	queue.SetSpool(recovered)
	if count, err := queue.LoadSpool(); err != nil || count != 2 {
		t.Fatalf("recover: %d, %v", count, err)
	}

	// Drive one recovered recipient through the real retry and bounce handling.
	entry := queue.entries[0]
	queue.entries = queue.entries[1:]
	queue.deliver(ctx, entry)
	if entry.Attempts != 1 || queue.Depth() != 2 {
		t.Fatalf("retry: attempts=%d depth=%d", entry.Attempts, queue.Depth())
	}
	queue.entries = queue.entries[:1]
	queue.deliver(ctx, entry)
	if attempts != 2 || terminalStatus != "bounced" {
		t.Fatalf("delivery: attempts=%d status=%q", attempts, terminalStatus)
	}
	pending, err := store.ListPendingCreditUsageSettlements(ctx, 20)
	if err != nil || len(pending) != 1 || pending[0] != event {
		t.Fatalf("credits after retry and bounce: %v, %v", pending, err)
	}
}

func stageAcceptedCreditEntry(t *testing.T, dir string) *relaystore.Store {
	t.Helper()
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
	spool := NewSpool(dir)
	entry := &QueueEntry{ID: 1, MemberDID: did, To: NewRecipientFromEmail("recipient@example.test"), Data: []byte("private mail")}
	if err := spool.stageCreditEntry(entry, "msg_accepted"); err != nil {
		t.Fatal(err)
	}
	if err := store.ReserveCreditUsage(ctx, relaystore.CreditUsage{
		MessageID: "msg_accepted", PayerDID: did, RecipientCount: 1, AcceptedAt: now,
	}, relaystore.CreditPolicy{Enforce: true}); err != nil {
		t.Fatal(err)
	}
	return store
}

func TestCreditSpoolRecoveryRetriesTransientAcceptanceError(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	store := stageAcceptedCreditEntry(t, dir)

	var attempts atomic.Int32
	recovered := NewSpool(dir)
	recovered.SetCreditAcceptanceChecker(func(id string) (bool, error) {
		if attempts.Add(1) <= 2 {
			return false, errors.New("transient sqlite read error")
		}
		return store.HasAcceptedCreditUsage(ctx, id)
	})
	entries, err := recovered.LoadAll()
	if err != nil || len(entries) != 1 {
		t.Fatalf("recover after transient error: %d entries, %v", len(entries), err)
	}
	if attempts.Load() != 3 {
		t.Fatalf("acceptance attempts = %d, want 3", attempts.Load())
	}
	if _, err := os.Stat(filepath.Join(dir, "1.msg")); err != nil {
		t.Fatalf("accepted entry not promoted: %v", err)
	}
}

// Both a charged and an uncharged accepted batch survive a promotion
// failure or a crash mid-promotion. SQLite committed acceptance before the
// first rename, so restart recovery promotes the remaining .credit file and
// loads every recipient exactly once. An uncharged batch must leave no
// settlement row behind.
func TestCreditSpoolAcceptedBatchSurvivesPromotionFailure(t *testing.T) {
	for _, tc := range []struct {
		name     string
		enforced bool
	}{
		{"charged", true},
		{"uncharged", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			store := relaystoretest.New(t)
			dir := t.TempDir()
			const did = "did:plc:billingtestaaaaaaaaaaaaa"
			seedBillingMember(t, store, did)
			now := time.Now().UTC()
			if err := store.ReplaceCreditBudgets(ctx, relaystore.CreditBudgetSnapshot{
				Revision: 1, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
				Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: tc.enforced, SpendableCredits: 2}},
			}); err != nil {
				t.Fatal(err)
			}
			spool := NewSpool(dir)
			spool.SetCreditAcceptanceChecker(func(id string) (bool, error) {
				return store.HasAcceptedCreditUsage(ctx, id)
			})
			// Crash mid-promotion: the first recipient is renamed, the
			// second stays .credit.
			var promoted atomic.Int32
			spool.promoteCreditStage = func(path string) error {
				if promoted.Add(1) > 1 {
					return errors.New("simulated crash before rename")
				}
				return promoteCreditSpoolFile(path)
			}
			queue := NewQueue(func(DeliveryResult) {}, QueueConfig{Workers: 0})
			queue.SetSpool(spool)
			entries := []*QueueEntry{
				{ID: 1, MemberDID: did, To: NewRecipientFromEmail("first@example.test"), Data: []byte("private mail")},
				{ID: 2, MemberDID: did, To: NewRecipientFromEmail("second@example.test"), Data: []byte("private mail")},
			}
			const messageID = "msg_batch_accepted"
			err := queue.EnqueueCreditBatch(entries, messageID, nil, func() (bool, error) {
				return store.ReserveCreditUsageCharged(ctx, relaystore.CreditUsage{
					MessageID: messageID, PayerDID: did, RecipientCount: 2, AcceptedAt: now,
				}, relaystore.CreditPolicy{Enforce: true})
			})
			if err != nil {
				t.Fatalf("accepted batch rejected after promotion failure: %v", err)
			}
			if depth := queue.Depth(); depth != 2 {
				t.Fatalf("queue depth = %d, want 2", depth)
			}
			if _, err := os.Stat(filepath.Join(dir, "1.msg")); err != nil {
				t.Fatalf("promoted recipient missing: %v", err)
			}
			if _, err := os.Stat(filepath.Join(dir, "2.credit")); err != nil {
				t.Fatalf("unpromoted recipient missing: %v", err)
			}
			pending, err := store.ListPendingCreditUsageSettlements(ctx, 10)
			if err != nil {
				t.Fatal(err)
			}
			if tc.enforced {
				if len(pending) != 1 || pending[0].RecipientCount != 2 {
					t.Fatalf("charged batch settlements = %v, want one row for two recipients", pending)
				}
			} else if len(pending) != 0 {
				t.Fatalf("uncharged batch created settlement rows: %v", pending)
			}
			if accepted, err := store.HasAcceptedCreditUsage(ctx, messageID); err != nil || !accepted {
				t.Fatalf("acceptance marker = %t, %v; want true", accepted, err)
			}

			// Restart with the promotion fault cleared.
			recovered := NewSpool(dir)
			recovered.SetCreditAcceptanceChecker(func(id string) (bool, error) {
				return store.HasAcceptedCreditUsage(ctx, id)
			})
			recovered.SetRejectedMessageDeleter(func(id int64) error {
				return store.DeleteRejectedMessage(ctx, id)
			})
			loaded, err := recovered.LoadAll()
			if err != nil {
				t.Fatal(err)
			}
			if len(loaded) != 2 || loaded[0].ID != 1 || loaded[1].ID != 2 {
				t.Fatalf("restart loaded %d entries, want recipients 1 and 2 once each", len(loaded))
			}
			if _, err := os.Stat(filepath.Join(dir, "2.msg")); err != nil {
				t.Fatalf("remaining .credit file not promoted: %v", err)
			}
		})
	}
}

// If staging's directory sync or the reservation fails while every later
// unlink and sync is lost to a power cut, no .msg file may exist: nothing
// was accepted, so restart recovery must discard every .credit and
// .credit.tmp file and load nothing. Promoting or loading any of them would
// deliver mail the sender was told to retry.
func TestCreditSpoolStagingFailureLeavesNoDeliverableFiles(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedBillingMember(t, store, did)
	now := time.Now().UTC()
	if err := store.ReplaceCreditBudgets(ctx, relaystore.CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 1}},
	}); err != nil {
		t.Fatal(err)
	}

	run := func(t *testing.T, failSync bool) {
		dir := t.TempDir()
		spool := NewSpool(dir)
		spool.SetCreditAcceptanceChecker(func(id string) (bool, error) {
			return store.HasAcceptedCreditUsage(ctx, id)
		})
		var syncCalls int
		spool.syncDirectory = func(*os.File) error {
			syncCalls++
			if failSync && syncCalls == 1 {
				return errors.New("sync failed before acceptance")
			}
			if syncCalls > 1 {
				return errors.New("sync lost with the power")
			}
			return nil
		}
		// Every rollback unlink is lost with the simulated power cut.
		spool.removeFile = func(string) error {
			return errors.New("unlink lost with the power")
		}
		queue := NewQueue(func(DeliveryResult) {}, QueueConfig{Workers: 0})
		queue.SetSpool(spool)
		entries := []*QueueEntry{
			{ID: 1, MemberDID: did, To: NewRecipientFromEmail("first@example.test"), Data: []byte("private mail")},
			{ID: 2, MemberDID: did, To: NewRecipientFromEmail("second@example.test"), Data: []byte("private mail")},
		}
		const messageID = "msg_batch_powerloss"
		err := queue.EnqueueCreditBatch(entries, messageID, nil, func() (bool, error) {
			if failSync {
				return store.ReserveCreditUsageCharged(ctx, relaystore.CreditUsage{
					MessageID: messageID, PayerDID: did, RecipientCount: 2, AcceptedAt: now,
				}, relaystore.CreditPolicy{Enforce: true})
			}
			return false, errors.New("reservation failed")
		})
		if err == nil {
			t.Fatal("batch acknowledged although staging was not durable")
		}
		if depth := queue.Depth(); depth != 0 {
			t.Fatalf("queue depth = %d, want 0", depth)
		}
		// The power cut left the staged files on disk.
		files, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if strings.HasSuffix(f.Name(), ".msg") {
				t.Fatalf("accepted-looking spool file %s exists before SQLite acceptance", f.Name())
			}
		}
		if len(files) == 0 {
			t.Fatal("staged files were expected to survive the blocked rollback")
		}

		// Restart after the power cut: nothing was accepted, so every
		// .credit and .credit.tmp file is discarded.
		if err := os.WriteFile(filepath.Join(dir, "orphan.credit.tmp"), []byte("partial"), 0600); err != nil {
			t.Fatal(err)
		}
		recovered := NewSpool(dir)
		recovered.SetCreditAcceptanceChecker(func(id string) (bool, error) {
			return store.HasAcceptedCreditUsage(ctx, id)
		})
		recovered.SetRejectedMessageDeleter(func(int64) error { return nil })
		loaded, err := recovered.LoadAll()
		if err != nil {
			t.Fatal(err)
		}
		if len(loaded) != 0 {
			t.Fatalf("restart loaded %d messages from an unaccepted batch, want 0", len(loaded))
		}
		files, err = os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(files) != 0 {
			names := make([]string, len(files))
			for i, f := range files {
				names[i] = f.Name()
			}
			t.Fatalf("unaccepted spool files remain after restart: %v", names)
		}
	}

	t.Run("staging sync fails", func(t *testing.T) { run(t, true) })
	t.Run("reservation fails", func(t *testing.T) { run(t, false) })
}

// A .credit.tmp file is a recipient body whose staging never finished. The
// queued row was inserted before staging, so startup deletes it with the
// file, and keeps the file for a later retry when the row cannot go.
func TestLoadAllCleansCreditTmpWithMessageRow(t *testing.T) {
	ctx := t.Context()
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	stage := func(t *testing.T) (*relaystore.Store, string, int64) {
		t.Helper()
		store := relaystoretest.New(t)
		if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{DID: did, Status: relaystore.StatusActive}); err != nil {
			t.Fatal(err)
		}
		rowID, err := store.InsertMessage(ctx, &relaystore.Message{
			MemberDID: did, FromAddr: "sender@example.test", ToAddr: "recipient@example.test",
			MessageID: "msg_crashed", Status: relaystore.MsgQueued, CreatedAt: time.Now().UTC(),
		})
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		entry := &QueueEntry{ID: rowID, MemberDID: did, To: NewRecipientFromEmail("recipient@example.test"), Data: []byte("private mail")}
		if err := NewSpool(dir).writeAt(entry, filepath.Join(dir, fmt.Sprintf("%d.credit.tmp", rowID)), "msg_crashed"); err != nil {
			t.Fatal(err)
		}
		return store, dir, rowID
	}

	t.Run("deletes row and file", func(t *testing.T) {
		store, dir, rowID := stage(t)
		recovered := NewSpool(dir)
		recovered.SetRejectedMessageDeleter(func(id int64) error { return store.DeleteRejectedMessage(ctx, id) })
		entries, err := recovered.LoadAll()
		if err != nil || len(entries) != 0 {
			t.Fatalf("LoadAll: %d entries, %v; want 0", len(entries), err)
		}
		if msg, err := store.GetMessage(ctx, rowID); err != nil || msg != nil {
			t.Fatalf("queued message row after cleaning .credit.tmp: %v, %v; want deleted", msg, err)
		}
		if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("%d.credit.tmp", rowID))); !os.IsNotExist(err) {
			t.Fatalf(".credit.tmp remains after cleanup: %v", err)
		}
	})

	t.Run("keeps file when row deletion fails", func(t *testing.T) {
		store, dir, rowID := stage(t)
		recovered := NewSpool(dir)
		recovered.SetRejectedMessageDeleter(func(int64) error { return errors.New("sqlite unavailable") })
		entries, err := recovered.LoadAll()
		if err != nil || len(entries) != 0 {
			t.Fatalf("LoadAll: %d entries, %v; want 0", len(entries), err)
		}
		if msg, err := store.GetMessage(ctx, rowID); err != nil || msg == nil {
			t.Fatalf("queued message row after failed deletion: %v, %v; want kept", msg, err)
		}
		if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("%d.credit.tmp", rowID))); err != nil {
			t.Fatalf(".credit.tmp must stay for the next startup retry: %v", err)
		}
	})
}

// A 3-recipient batch crashes after staging 1.credit and 2.credit.tmp but
// before 3.credit exists. Startup cleans the unaccepted batch rows and then
// the spool, leaving no queued row for the orphan worker and no body file.
func TestStartupCleanupOfMidSubmissionCreditBatch(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{DID: did, Status: relaystore.StatusActive}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	dir := t.TempDir()
	spool := NewSpool(dir)
	const creditID = "msg_crash"
	var ids []int64
	for i, recipient := range []string{"first@example.test", "second@example.test", "third@example.test"} {
		id, err := store.InsertCreditBatchMessageWithBounceRoute(ctx, &relaystore.Message{
			MemberDID: did, FromAddr: "alice@sender.example.test", ToAddr: recipient,
			Status: relaystore.MsgQueued, CreatedAt: now,
		}, 0, creditID)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		entry := &QueueEntry{ID: id, MemberDID: did, To: NewRecipientFromEmail(recipient), Data: []byte("private mail")}
		switch i {
		case 0:
			if err := spool.stageCreditEntry(entry, creditID); err != nil {
				t.Fatal(err)
			}
		case 1:
			// Crash while writing the second recipient's temp body.
			if err := spool.writeAt(entry, spool.creditPath(id)+".tmp", creditID); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The third recipient has a queued row but no spool file yet.

	if err := store.CleanupUnacceptedCreditBatchMessages(ctx); err != nil {
		t.Fatal(err)
	}
	recovered := NewSpool(dir)
	recovered.SetCreditAcceptanceChecker(func(id string) (bool, error) {
		return store.HasAcceptedCreditUsage(ctx, id)
	})
	recovered.SetRejectedMessageDeleter(func(id int64) error {
		return store.DeleteRejectedMessage(ctx, id)
	})
	loaded, err := recovered.LoadAll()
	if err != nil || len(loaded) != 0 {
		t.Fatalf("startup loaded %d entries, %v; want 0", len(loaded), err)
	}
	for _, id := range ids {
		if msg, err := store.GetMessage(ctx, id); err != nil || msg != nil {
			t.Fatalf("message row %d after startup cleanup: %v, %v; want deleted", id, msg, err)
		}
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 0 {
		names := make([]string, len(files))
		for i, f := range files {
			names[i] = f.Name()
		}
		t.Fatalf("spool files remain after startup cleanup: %v", names)
	}
}

func TestEnqueueCreditBatchRequiresAcceptanceChecker(t *testing.T) {
	queue := NewQueue(func(DeliveryResult) {}, QueueConfig{Workers: 0})
	queue.SetSpool(NewSpool(t.TempDir()))
	entry := &QueueEntry{ID: 1, MemberDID: "did:plc:billingtestaaaaaaaaaaaaa", To: NewRecipientFromEmail("first@example.test"), Data: []byte("private mail")}
	err := queue.EnqueueCreditBatch([]*QueueEntry{entry}, "msg_no_checker", nil, func() (bool, error) {
		return false, nil
	})
	if err == nil || !strings.Contains(err.Error(), "credit acceptance checker not configured") {
		t.Fatalf("enqueue without checker: %v", err)
	}
	if depth := queue.Depth(); depth != 0 {
		t.Fatalf("queue depth = %d, want 0", depth)
	}
	files, err := os.ReadDir(queue.spool.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 0 {
		t.Fatalf("staged files without a checker: %v", files)
	}
}

func TestEnqueueCreditBatchPrecheckRejectsWithoutStaging(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	dir := t.TempDir()
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	seedBillingMember(t, store, did)
	now := time.Now().UTC()
	if err := store.ReplaceCreditBudgets(ctx, relaystore.CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []relaystore.CreditBudgetAccount{{DID: did, Enforced: true, SpendableCredits: 0}},
	}); err != nil {
		t.Fatal(err)
	}
	policy := relaystore.CreditPolicy{Enforce: true}
	spool := NewSpool(dir)
	spool.SetCreditAcceptanceChecker(func(id string) (bool, error) {
		return store.HasAcceptedCreditUsage(ctx, id)
	})
	queue := NewQueue(func(DeliveryResult) {}, QueueConfig{Workers: 0})
	queue.SetSpool(spool)
	entries := []*QueueEntry{
		{ID: 1, MemberDID: did, To: NewRecipientFromEmail("first@example.test"), Data: []byte("private mail")},
		{ID: 2, MemberDID: did, To: NewRecipientFromEmail("second@example.test"), Data: []byte("private mail")},
	}
	reserveCalled := false
	err := queue.EnqueueCreditBatch(entries, "msg_unfunded", func() error {
		return store.CheckCreditBudget(ctx, did, int64(len(entries)), now, policy)
	}, func() (bool, error) {
		reserveCalled = true
		return store.ReserveCreditUsageCharged(ctx, relaystore.CreditUsage{
			MessageID: "msg_unfunded", PayerDID: did, RecipientCount: int64(len(entries)), AcceptedAt: now,
		}, policy)
	})
	if !errors.Is(err, relaystore.ErrInsufficientCredits) {
		t.Fatalf("zero-balance precheck: %v, want ErrInsufficientCredits", err)
	}
	if reserveCalled {
		t.Fatal("authoritative reservation ran after a failed precheck")
	}
	if depth := queue.Depth(); depth != 0 {
		t.Fatalf("queue depth = %d, want 0", depth)
	}
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if filepath.Ext(f.Name()) == ".credit" {
			t.Fatalf("precheck rejection wrote spool file %s", f.Name())
		}
	}
	if pending, err := store.ListPendingCreditUsageSettlements(ctx, 10); err != nil || len(pending) != 0 {
		t.Fatalf("pending credit usage after precheck rejection: %v, %v", pending, err)
	}
}

// Regression: an unreadable .credit file holds already-accepted mail.
// LoadAll must fail closed instead of skipping it: skipping strands
// the mail until another restart, because orphan reconciliation still
// sees a spool file for the message.
func TestLoadAllFailsOnUnreadableCreditFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod does not block root")
	}
	ctx := t.Context()
	dir := t.TempDir()
	store := stageAcceptedCreditEntry(t, dir)
	creditPath := filepath.Join(dir, "1.credit")
	if err := os.Chmod(creditPath, 0000); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(creditPath, 0600) }()

	recovered := NewSpool(dir)
	recovered.SetCreditAcceptanceChecker(func(id string) (bool, error) {
		return store.HasAcceptedCreditUsage(ctx, id)
	})
	entries, err := recovered.LoadAll()
	if err == nil {
		t.Fatal("LoadAll skipped an unreadable .credit file holding accepted mail")
	}
	if len(entries) != 0 {
		t.Fatalf("entries on unreadable .credit: %d, want 0", len(entries))
	}
	if err := os.Chmod(creditPath, 0600); err != nil {
		t.Fatal(err)
	}
	entries, err = recovered.LoadAll()
	if err != nil || len(entries) != 1 {
		t.Fatalf("LoadAll after restoring permissions: %d entries, %v", len(entries), err)
	}
	if _, err := os.Stat(filepath.Join(dir, "1.msg")); err != nil {
		t.Fatalf("recovered entry not promoted: %v", err)
	}
}

// Regression: an unaccepted .credit file means the batch never committed
// acceptance. LoadAll must delete the queued message row with the file, or
// the orphan worker marks the row failed and PurgeOldMessages keeps failed
// rows forever. When the row deletion fails, the .credit file stays so the
// next startup retries instead of orphaning the row.
func TestLoadAllDiscardsUnacceptedCreditFileAndDeletesMessageRow(t *testing.T) {
	ctx := t.Context()
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	stage := func(t *testing.T) (*relaystore.Store, string, int64) {
		t.Helper()
		store := relaystoretest.New(t)
		if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{DID: did, Status: relaystore.StatusActive}); err != nil {
			t.Fatal(err)
		}
		rowID, err := store.InsertMessage(ctx, &relaystore.Message{
			MemberDID: did, FromAddr: "sender@example.test", ToAddr: "recipient@example.test",
			MessageID: "msg_rejected", Status: relaystore.MsgQueued, CreatedAt: time.Now().UTC(),
		})
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		entry := &QueueEntry{ID: rowID, MemberDID: did, To: NewRecipientFromEmail("recipient@example.test"), Data: []byte("private mail")}
		if err := NewSpool(dir).stageCreditEntry(entry, "msg_rejected"); err != nil {
			t.Fatal(err)
		}
		return store, dir, rowID
	}

	t.Run("deletes row and file", func(t *testing.T) {
		store, dir, rowID := stage(t)
		recovered := NewSpool(dir)
		recovered.SetCreditAcceptanceChecker(func(string) (bool, error) { return false, nil })
		recovered.SetRejectedMessageDeleter(func(id int64) error { return store.DeleteRejectedMessage(ctx, id) })
		entries, err := recovered.LoadAll()
		if err != nil || len(entries) != 0 {
			t.Fatalf("LoadAll: %d entries, %v; want 0", len(entries), err)
		}
		if msg, err := store.GetMessage(ctx, rowID); err != nil || msg != nil {
			t.Fatalf("queued message row after discarding .credit: %v, %v; want deleted", msg, err)
		}
		if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("%d.credit", rowID))); !os.IsNotExist(err) {
			t.Fatalf(".credit file remains after discard: %v", err)
		}
	})

	t.Run("keeps file when row deletion fails", func(t *testing.T) {
		store, dir, rowID := stage(t)
		recovered := NewSpool(dir)
		recovered.SetCreditAcceptanceChecker(func(string) (bool, error) { return false, nil })
		recovered.SetRejectedMessageDeleter(func(int64) error { return errors.New("sqlite unavailable") })
		entries, err := recovered.LoadAll()
		if err != nil || len(entries) != 0 {
			t.Fatalf("LoadAll: %d entries, %v; want 0", len(entries), err)
		}
		if msg, err := store.GetMessage(ctx, rowID); err != nil || msg == nil {
			t.Fatalf("queued message row after failed deletion: %v, %v; want kept", msg, err)
		}
		if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("%d.credit", rowID))); err != nil {
			t.Fatalf(".credit file must stay for the next startup retry: %v", err)
		}
	})
}

func TestCreditSpoolRecoveryReturnsPersistentAcceptanceError(t *testing.T) {
	dir := t.TempDir()
	stageAcceptedCreditEntry(t, dir)

	recovered := NewSpool(dir)
	recovered.SetCreditAcceptanceChecker(func(string) (bool, error) {
		return false, errors.New("sqlite unavailable")
	})
	entries, err := recovered.LoadAll()
	if err == nil {
		t.Fatal("persistent acceptance error treated as a successful load")
	}
	if len(entries) != 0 {
		t.Fatalf("entries on acceptance error: %d, want 0", len(entries))
	}
	// The staged file stays on disk for the next startup attempt.
	if _, err := os.Stat(filepath.Join(dir, "1.credit")); err != nil {
		t.Fatalf("credit stage lost after acceptance error: %v", err)
	}
}

// An uncharged accepted batch whose .credit promotion failed keeps its
// acceptance marker and queued row past the retention cutoff: the .credit
// file is still the only copy of the message. A restart promotes it, and
// once the message is sent the next purge removes the message, the
// acceptance marker, and the batch membership together.
func TestPurgeKeepsUnpromotedAcceptedCreditBatch(t *testing.T) {
	ctx := t.Context()
	store := relaystoretest.New(t)
	dir := t.TempDir()
	const did = "did:plc:billingtestaaaaaaaaaaaaa"
	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{DID: did, Status: relaystore.StatusActive}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	old := now.Add(-45 * 24 * time.Hour)
	// Outside the enforced cohort: acceptance commits the uncharged marker.
	if err := store.ReplaceCreditBudgets(ctx, relaystore.CreditBudgetSnapshot{
		Revision: 1, GeneratedAt: now, ExpiresAt: now.Add(time.Hour), EnforcementActive: true,
		Accounts: []relaystore.CreditBudgetAccount{{DID: "did:plc:outsidecohortaaaaaaaaaaaa", Enforced: true, SpendableCredits: 100}},
	}); err != nil {
		t.Fatal(err)
	}
	const creditID = "msg_unpromoted"
	rowID, err := store.InsertCreditBatchMessageWithBounceRoute(ctx, &relaystore.Message{
		MemberDID: did, FromAddr: "alice@sender.example.test", ToAddr: "recipient@example.test",
		MessageID: "msg_unpromoted", Status: relaystore.MsgQueued, CreatedAt: old,
	}, 0, creditID)
	if err != nil {
		t.Fatal(err)
	}
	spool := NewSpool(dir)
	spool.SetCreditAcceptanceChecker(func(id string) (bool, error) {
		return store.HasAcceptedCreditUsage(ctx, id)
	})
	entry := &QueueEntry{ID: rowID, MemberDID: did, To: NewRecipientFromEmail("recipient@example.test"), Data: []byte("private mail")}
	if err := spool.stageCreditEntry(entry, creditID); err != nil {
		t.Fatal(err)
	}
	accepted, err := store.ReserveCreditUsageCharged(ctx, relaystore.CreditUsage{
		MessageID: creditID, PayerDID: did, RecipientCount: 1, AcceptedAt: old,
	}, relaystore.CreditPolicy{Enforce: true})
	if err != nil || accepted {
		t.Fatalf("reserve = %t, %v; want uncharged acceptance", accepted, err)
	}
	// Promotion failed (or the process crashed before it): the .credit file
	// is still the only copy of the accepted message.
	if _, err := store.PurgeOldMessages(ctx, now.Add(-30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	var batches int
	if err := store.SQLDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM credit_accepted_batches WHERE message_id = ?`, creditID).Scan(&batches); err != nil {
		t.Fatal(err)
	}
	if batches != 1 {
		t.Fatalf("accepted batch rows after purge = %d, want 1: an unpromoted .credit file is still the only copy", batches)
	}
	if msg, err := store.GetMessage(ctx, rowID); err != nil || msg == nil {
		t.Fatalf("queued message row after purge: %v, %v; want kept", msg, err)
	}
	if _, err := os.Stat(filepath.Join(dir, fmt.Sprintf("%d.credit", rowID))); err != nil {
		t.Fatalf(".credit file after purge: %v", err)
	}
	// Restart promotes the accepted .credit file.
	recovered := NewSpool(dir)
	recovered.SetCreditAcceptanceChecker(func(id string) (bool, error) {
		return store.HasAcceptedCreditUsage(ctx, id)
	})
	recovered.SetRejectedMessageDeleter(func(id int64) error {
		return store.DeleteRejectedMessage(ctx, id)
	})
	loaded, err := recovered.LoadAll()
	if err != nil || len(loaded) != 1 || loaded[0].ID != rowID {
		t.Fatalf("restart loaded %d entries, %v; want the accepted recipient", len(loaded), err)
	}
	// Once delivered, the row and its acceptance bookkeeping age out.
	if err := store.UpdateMessageStatus(ctx, rowID, relaystore.MsgSent, 250); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PurgeOldMessages(ctx, now.Add(-30*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if msg, err := store.GetMessage(ctx, rowID); err != nil || msg != nil {
		t.Fatalf("sent message after purge: %v, %v; want deleted", msg, err)
	}
	if err := store.SQLDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM credit_accepted_batches WHERE message_id = ?`, creditID).Scan(&batches); err != nil {
		t.Fatal(err)
	}
	if batches != 0 {
		t.Fatalf("accepted batch rows after terminal purge = %d, want 0", batches)
	}
	var memberships int
	if err := store.SQLDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM credit_batch_messages WHERE message_row_id = ?`, rowID).Scan(&memberships); err != nil {
		t.Fatal(err)
	}
	if memberships != 0 {
		t.Fatalf("batch memberships after terminal purge = %d, want 0", memberships)
	}
}
