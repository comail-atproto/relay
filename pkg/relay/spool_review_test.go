// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func reviewFixture(t *testing.T) (*Queue, *Spool, *QueueEntry) {
	t.Helper()
	spool := NewSpool(t.TempDir())
	entry := &QueueEntry{ID: 104, MemberDID: "did:plc:review", From: "sender@example.test", To: NewRecipientFromEmail("recipient@example.test"), Data: []byte("private review body"), Attempts: 1}
	if err := spool.Write(entry); err != nil {
		t.Fatal(err)
	}
	file, err := spool.beginAttempt(entry.ID)
	if err != nil {
		t.Fatal(err)
	}
	file.Close()
	queue := NewQueue(nil, QueueConfig{})
	queue.SetSpool(spool)
	queue.SetMetrics(NewMetrics(prometheus.NewRegistry()))
	return queue, spool, entry
}

func TestDeliveryReviewExcludesActiveSMTP(t *testing.T) {
	spool := NewSpool(t.TempDir())
	entry := &QueueEntry{ID: 103, Data: []byte("private review body")}
	if err := spool.Write(entry); err != nil {
		t.Fatal(err)
	}
	started, finish, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	queue := NewQueue(nil, QueueConfig{DeliverFunc: func(context.Context, *QueueEntry, string) DeliveryResult {
		close(started)
		<-finish
		return DeliveryResult{Status: DeliveryStatusUncertain}
	}})
	queue.SetSpool(spool)
	queue.SetMetrics(NewMetrics(prometheus.NewRegistry()))
	go func() { defer close(done); queue.deliver(t.Context(), entry) }()
	<-started
	entries, err := queue.ListDeliveryReview()
	if err != nil || len(entries) != 0 {
		t.Errorf("active attempt was listed: %v %v", entries, err)
	}
	if err := queue.ResolveDeliveryReview(entry.ID, "", "discard", nil); !errors.Is(err, ErrDeliveryInProgress) {
		t.Errorf("active discard = %v", err)
	}
	if got := testutil.ToFloat64(queue.metrics.DeliveryReviewEntries); got != 0 {
		t.Errorf("active review gauge = %v", got)
	}
	close(finish)
	<-done
	entries, err = queue.ListDeliveryReview()
	if err != nil || len(entries) != 1 {
		t.Fatalf("stranded entry not listed: %v %v", entries, err)
	}
	if got := testutil.ToFloat64(queue.metrics.DeliveryReviewEntries); got != 1 {
		t.Errorf("stranded review gauge = %v", got)
	}
}

func TestDeliveryReviewRequeueKeepsAuthorizationAndRetryBudget(t *testing.T) {
	queue, spool, entry := reviewFixture(t)
	retry := *entry
	retry.Attempts = 3
	if err := spool.write(&retry); err != nil {
		t.Fatal(err)
	} // interrupted known retry, both names
	called := false
	queue.SetReleaseAuthorizer(func(context.Context, *QueueEntry) error { return &ReleaseAuthorizationError{Reason: "revoked"} })
	queue.deliverFunc = func(context.Context, *QueueEntry, string) DeliveryResult {
		called = true
		return DeliveryResult{Status: "sent"}
	}
	if err := queue.ResolveDeliveryReview(entry.ID, reviewVersion(t, queue, entry.ID), "requeue", func(got *QueueEntry) error {
		if got.Attempts != 3 {
			t.Errorf("retry count = %d", got.Attempts)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if queue.Depth() != 1 {
		t.Fatalf("requeue depth = %d", queue.Depth())
	}
	entries, err := spool.LoadAll()
	if err != nil || len(entries) != 1 || entries[0].Attempts != 3 {
		t.Fatalf("retry not durable: %v %v", entries, err)
	}
	queue.processReady(t.Context())
	if called {
		t.Error("operator requeue bypassed sender authorization")
	}
	if spool.Exists(entry.ID) {
		t.Error("authorization rejection did not finish the entry")
	}
}

func TestDeliveryReviewRejectsConflictingBody(t *testing.T) {
	queue, spool, entry := reviewFixture(t)
	other := *entry
	other.Data = []byte("different private body")
	if err := spool.write(&other); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"requeue", "discard"} {
		if err := queue.ResolveDeliveryReview(entry.ID, reviewVersion(t, queue, entry.ID), action, nil); !errors.Is(err, ErrDeliveryReviewConflict) {
			t.Errorf("%s conflict = %v", action, err)
		}
	}
	if !spool.Exists(entry.ID) {
		t.Error("conflict removed the body")
	}
}

func TestDeliveryReviewFailureStaysForReview(t *testing.T) {
	queue, spool, entry := reviewFixture(t)
	if err := os.Mkdir(filepath.Join(spool.dir, "104.msg.tmp"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := queue.ResolveDeliveryReview(entry.ID, reviewVersion(t, queue, entry.ID), "requeue", nil); err == nil {
		t.Fatal("failed write reported success")
	}
	if queue.Depth() != 0 {
		t.Error("failed write requeued in memory")
	}
	entries, err := queue.ListDeliveryReview()
	if err != nil || len(entries) != 1 {
		t.Errorf("failed retry lost review evidence: %v %v", entries, err)
	}
	if got := testutil.ToFloat64(queue.metrics.DeliveryReviewEntries); got != 1 {
		t.Errorf("failed retry review gauge = %v", got)
	}
}

func TestDeliveryReviewDiscardAndReadFailure(t *testing.T) {
	queue, spool, entry := reviewFixture(t)
	if err := queue.ResolveDeliveryReview(entry.ID, reviewVersion(t, queue, entry.ID), "discard", nil); err != nil {
		t.Fatal(err)
	}
	if spool.Exists(entry.ID) || queue.Depth() != 0 {
		t.Fatal("discard left an eligible body")
	}
	if got := testutil.ToFloat64(queue.metrics.DeliveryReviewEntries); got != 0 {
		t.Errorf("discard gauge = %v", got)
	}
	if err := os.Remove(spool.dir); err != nil {
		t.Fatal(err)
	}
	if !math.IsNaN(testutil.ToFloat64(queue.metrics.DeliveryReviewEntries)) {
		t.Error("unreadable count appeared known")
	}
	if got := testutil.ToFloat64(queue.metrics.DeliveryReviewReadable); got != 0 {
		t.Errorf("unreadable spool reported healthy: %v", got)
	}
}

func TestDeliveryReviewStartupReportsOriginalOwner(t *testing.T) {
	_, spool, entry := reviewFixture(t)
	var got DeliveryResult
	queue := NewQueue(func(result DeliveryResult) { got = result }, QueueConfig{})
	queue.SetSpool(spool)
	count, err := queue.LoadSpool()
	if err != nil || count != 0 {
		t.Fatalf("startup loaded uncertain body: %d %v", count, err)
	}
	if got.Status != DeliveryStatusUncertain || got.EntryID != entry.ID || got.MemberDID != entry.MemberDID || got.Recipient != entry.To.Email {
		t.Errorf("recovered result = %+v", got)
	}
}

func reviewVersion(t *testing.T, queue *Queue, id int64) string {
	t.Helper()
	entries, err := queue.ListDeliveryReview()
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.ID == id {
			return entry.Version
		}
	}
	t.Fatalf("review entry %d is missing", id)
	return ""
}

func TestDeliveryReviewRejectsReplayedDecisionAfterAnotherAttempt(t *testing.T) {
	queue, _, entry := reviewFixture(t)
	version := reviewVersion(t, queue, entry.ID)
	queue.deliverFunc = func(context.Context, *QueueEntry, string) DeliveryResult {
		return DeliveryResult{Status: DeliveryStatusUncertain}
	}
	if err := queue.ResolveDeliveryReview(entry.ID, version, "requeue", nil); err != nil {
		t.Fatal(err)
	}
	queue.processReady(t.Context())
	if got := reviewVersion(t, queue, entry.ID); got == version {
		t.Fatal("another attempt reused the old review version")
	}
	if err := queue.ResolveDeliveryReview(entry.ID, version, "requeue", nil); !errors.Is(err, ErrDeliveryReviewChanged) {
		t.Errorf("replayed decision = %v", err)
	}
	if queue.Depth() != 0 {
		t.Error("replayed decision queued another send")
	}
}

func TestDeliveryReviewFinalSyncFailureDoesNotStrandEligibleRetry(t *testing.T) {
	queue, spool, entry := reviewFixture(t)
	version := reviewVersion(t, queue, entry.ID)
	failed := errors.New("directory sync failed")
	spool.syncDirectory = func(*os.File) error { return failed }
	err := queue.ResolveDeliveryReview(entry.ID, version, "requeue", nil)
	if !errors.Is(err, failed) {
		t.Fatalf("sync error = %v", err)
	}
	if queue.Depth() != 1 {
		t.Fatal("eligible file lost its in-memory owner")
	}
	entries, err := spool.LoadAll()
	if err != nil || len(entries) != 1 {
		t.Fatalf("retry file missing: %v %v", entries, err)
	}
	spool.syncDirectory = nil
	queue.deliverFunc = func(context.Context, *QueueEntry, string) DeliveryResult {
		return DeliveryResult{Status: DeliveryStatusUncertain}
	}
	queue.processReady(t.Context())
	if err := queue.ResolveDeliveryReview(entry.ID, version, "requeue", nil); !errors.Is(err, ErrDeliveryReviewChanged) {
		t.Errorf("old decision after an uncertain write = %v", err)
	}
}

func TestDeliveryReviewReadersDoNotHideStrandedMail(t *testing.T) {
	queue, spool, entry := reviewFixture(t)
	file, err := lockSpoolFile(filepath.Join(spool.dir, "104.uncertain"), syscall.LOCK_SH)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	entries, err := queue.ListDeliveryReview()
	if err != nil || len(entries) != 1 {
		t.Fatalf("read lease hid retained mail: %v %v", entries, err)
	}
	if got := testutil.ToFloat64(queue.metrics.DeliveryReviewEntries); got != 1 {
		t.Errorf("read lease hid review gauge: %v", got)
	}
	if got := testutil.ToFloat64(queue.metrics.DeliveryReviewReadable); got != 1 {
		t.Errorf("read lease made scan unhealthy: %v", got)
	}
	if err := queue.ResolveDeliveryReview(entry.ID, entries[0].Version, "discard", nil); !errors.Is(err, ErrDeliveryInProgress) {
		t.Errorf("mutation ignored active reader: %v", err)
	}
}
