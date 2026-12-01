// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSentDeliverer returns a DeliverFunc that records every delivered
// entry ID (under mu) and reports a clean "sent" result, so scheduling
// tests can assert release timing without touching the network.
func fakeSentDeliverer() (DeliverFunc, *[]int64, *sync.Mutex) {
	var (
		delivered []int64
		mu        sync.Mutex
	)
	fn := func(_ context.Context, entry *QueueEntry, _ string) DeliveryResult {
		mu.Lock()
		delivered = append(delivered, entry.ID)
		mu.Unlock()
		return DeliveryResult{EntryID: entry.ID, MemberDID: entry.MemberDID, Recipient: entry.To.Email, Status: "sent"}
	}
	return fn, &delivered, &mu
}

// deliveredIDs returns a snapshot of the IDs captured by a
// fakeSentDeliverer so tests can assert on it without juggling the mutex.
func deliveredIDs(ids *[]int64, mu *sync.Mutex) []int64 {
	mu.Lock()
	defer mu.Unlock()
	return append([]int64(nil), *ids...)
}

// TestScheduledForDelaysRelease pins (a): an entry with a ScheduledFor in
// the future is NOT released by processReady until its time, then IS.
func TestScheduledForDelaysRelease(t *testing.T) {
	deliver, ids, mu := fakeSentDeliverer()
	q := NewQueue(nil, QueueConfig{DeliverFunc: deliver, Workers: 1})
	ctx := context.Background()

	future := time.Now().Add(300 * time.Millisecond)
	if err := q.Enqueue(&QueueEntry{
		ID:           1,
		To:           NewRecipientFromEmail("x@y.com"),
		MemberDID:    "did:plc:a",
		ScheduledFor: future,
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	// Before the scheduled time: processReady must hold the entry back.
	q.processReady(ctx)
	if got := deliveredIDs(ids, mu); len(got) != 0 {
		t.Fatalf("entry released before ScheduledFor: delivered %v", got)
	}
	if q.Depth() != 1 {
		t.Errorf("depth = %d, want 1 (entry should still be queued)", q.Depth())
	}

	// After the scheduled time: processReady must release it.
	time.Sleep(350 * time.Millisecond)
	q.processReady(ctx)
	if got := deliveredIDs(ids, mu); len(got) != 1 || got[0] != 1 {
		t.Fatalf("entry not released after ScheduledFor: delivered %v, want [1]", got)
	}
	if q.Depth() != 0 {
		t.Errorf("depth = %d, want 0 after release", q.Depth())
	}
}

// TestHoldUntilDelaysRelease pins (c): a HoldUntil in the future holds
// the entry out of processReady until the hold lapses.
func TestHoldUntilDelaysRelease(t *testing.T) {
	deliver, ids, mu := fakeSentDeliverer()
	q := NewQueue(nil, QueueConfig{DeliverFunc: deliver, Workers: 1})
	ctx := context.Background()

	hold := time.Now().Add(300 * time.Millisecond)
	// Set HoldUntil directly on the entry; Enqueue leaves a non-zero
	// HoldUntil alone (the undo-window stamp only fires when the entry's
	// HoldUntil is zero), so this pins the gate itself.
	if err := q.Enqueue(&QueueEntry{
		ID:        2,
		To:        NewRecipientFromEmail("x@y.com"),
		MemberDID: "did:plc:a",
		HoldUntil: hold,
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	q.processReady(ctx)
	if got := deliveredIDs(ids, mu); len(got) != 0 {
		t.Fatalf("entry released before HoldUntil: delivered %v", got)
	}
	if q.Depth() != 1 {
		t.Errorf("depth = %d, want 1 (entry held)", q.Depth())
	}

	time.Sleep(350 * time.Millisecond)
	q.processReady(ctx)
	if got := deliveredIDs(ids, mu); len(got) != 1 || got[0] != 2 {
		t.Fatalf("entry not released after HoldUntil: delivered %v, want [2]", got)
	}
}

// TestUndoSendWindowStampedByEnqueue verifies the QueueConfig.UndoSendWindow
// path: Enqueue stamps HoldUntil = now + window when the window is > 0,
// and leaves it zero otherwise.
func TestUndoSendWindowStampedByEnqueue(t *testing.T) {
	q := NewQueue(nil, QueueConfig{UndoSendWindow: 5 * time.Second})
	before := time.Now()
	entry := &QueueEntry{ID: 1, To: NewRecipientFromEmail("x@y.com"), MemberDID: "did:plc:a"}
	if err := q.Enqueue(entry); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if entry.HoldUntil.IsZero() {
		t.Fatal("HoldUntil not stamped when UndoSendWindow > 0")
	}
	if got, want := entry.HoldUntil, before.Add(5*time.Second); got.Before(want.Add(-time.Second)) || got.After(want.Add(time.Second)) {
		t.Errorf("HoldUntil = %s, want ~%s", got, want)
	}

	// Zero window → no stamp.
	q2 := NewQueue(nil, QueueConfig{})
	e2 := &QueueEntry{ID: 2, To: NewRecipientFromEmail("x@y.com"), MemberDID: "did:plc:a"}
	if err := q2.Enqueue(e2); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if !e2.HoldUntil.IsZero() {
		t.Errorf("HoldUntil = %s, want zero when UndoSendWindow disabled", e2.HoldUntil)
	}
}

// TestUndoSendBeforeReleaseRemovesEntryAndSpool pins (d): UndoSend before
// the entry is released removes it from the in-memory queue AND deletes
// its spool file, and the message is NEVER delivered.
func TestUndoSendBeforeReleaseRemovesEntryAndSpool(t *testing.T) {
	dir := t.TempDir()
	sp := NewSpool(dir)
	deliver, ids, mu := fakeSentDeliverer()
	q := NewQueue(nil, QueueConfig{DeliverFunc: deliver, Workers: 1})
	q.SetSpool(sp)
	ctx := context.Background()

	// Hold the entry well past the test window so processReady can't
	// release it before we undo.
	if err := q.Enqueue(&QueueEntry{
		ID:        42,
		To:        NewRecipientFromEmail("x@y.com"),
		MemberDID: "did:plc:owner",
		HoldUntil: time.Now().Add(1 * time.Hour),
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if !sp.Exists(42) {
		t.Fatal("spool file should exist after enqueue")
	}

	if err := q.UndoSend(42, "did:plc:owner"); err != nil {
		t.Fatalf("UndoSend: %v", err)
	}

	// Spool file gone, queue empty.
	if sp.Exists(42) {
		t.Error("spool file should be removed after UndoSend")
	}
	if q.Depth() != 0 {
		t.Errorf("depth = %d, want 0 after UndoSend", q.Depth())
	}

	// Run a sweep: the undone message must never be delivered.
	q.processReady(ctx)
	if got := deliveredIDs(ids, mu); len(got) != 0 {
		t.Fatalf("undone message was delivered: %v", got)
	}
}

// TestUndoSendAfterReleaseReturnsErrAlreadySent pins (e): once
// processReady has released an entry to a delivery worker, UndoSend
// returns ErrAlreadySent.
func TestUndoSendAfterReleaseReturnsErrAlreadySent(t *testing.T) {
	dir := t.TempDir()
	sp := NewSpool(dir)
	deliver, ids, mu := fakeSentDeliverer()
	q := NewQueue(nil, QueueConfig{DeliverFunc: deliver, Workers: 1})
	q.SetSpool(sp)
	ctx := context.Background()

	if err := q.Enqueue(&QueueEntry{
		ID:        7,
		To:        NewRecipientFromEmail("x@y.com"),
		MemberDID: "did:plc:owner",
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	// Release + deliver it.
	q.processReady(ctx)
	if got := deliveredIDs(ids, mu); len(got) != 1 || got[0] != 7 {
		t.Fatalf("entry not delivered: %v", got)
	}

	err := q.UndoSend(7, "did:plc:owner")
	if err != ErrAlreadySent {
		t.Fatalf("UndoSend after release = %v, want ErrAlreadySent", err)
	}
}

// TestUndoSendRefusesForeignMember pins (f): a member can only undo their
// OWN queued message; undoing another member's entry is refused with
// ErrNotOwner and leaves the entry + spool intact.
func TestUndoSendRefusesForeignMember(t *testing.T) {
	dir := t.TempDir()
	sp := NewSpool(dir)
	deliver, ids, mu := fakeSentDeliverer()
	q := NewQueue(nil, QueueConfig{DeliverFunc: deliver, Workers: 1})
	q.SetSpool(sp)
	ctx := context.Background()

	if err := q.Enqueue(&QueueEntry{
		ID:        9,
		To:        NewRecipientFromEmail("x@y.com"),
		MemberDID: "did:plc:alice",
		HoldUntil: time.Now().Add(1 * time.Hour),
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	err := q.UndoSend(9, "did:plc:mallory")
	if err != ErrNotOwner {
		t.Fatalf("UndoSend foreign member = %v, want ErrNotOwner", err)
	}

	// Entry + spool must be untouched.
	if q.Depth() != 1 {
		t.Errorf("depth = %d, want 1 (foreign undo must not remove entry)", q.Depth())
	}
	if !sp.Exists(9) {
		t.Error("spool file must remain after refused foreign UndoSend")
	}
	// And a later sweep still delivers it (not silently dropped).
	// Force the hold to lapse by replacing it — exercise the real path
	// instead: just confirm the entry is still queued for its owner.
	if got := deliveredIDs(ids, mu); len(got) != 0 {
		t.Fatalf("foreign undo attempt should not deliver: %v", got)
	}
	_ = ctx
}

// TestCancelScheduledAliasesUndoSend verifies CancelScheduled shares the
// member-scoped removal contract with UndoSend (same core, same errors).
func TestCancelScheduledAliasesUndoSend(t *testing.T) {
	dir := t.TempDir()
	sp := NewSpool(dir)
	q := NewQueue(nil, QueueConfig{Workers: 1})
	q.SetSpool(sp)

	if err := q.Enqueue(&QueueEntry{
		ID:           55,
		To:           NewRecipientFromEmail("x@y.com"),
		MemberDID:    "did:plc:owner",
		ScheduledFor: time.Now().Add(1 * time.Hour),
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	if err := q.CancelScheduled(55, "did:plc:owner"); err != nil {
		t.Fatalf("CancelScheduled: %v", err)
	}
	if q.Depth() != 0 || sp.Exists(55) {
		t.Fatalf("CancelScheduled did not remove entry+spool: depth=%d exists=%v", q.Depth(), sp.Exists(55))
	}

	// Foreign member → ErrNotOwner (after re-queuing).
	if err := q.Enqueue(&QueueEntry{
		ID:           56,
		To:           NewRecipientFromEmail("x@y.com"),
		MemberDID:    "did:plc:owner",
		ScheduledFor: time.Now().Add(1 * time.Hour),
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if err := q.CancelScheduled(56, "did:plc:other"); err != ErrNotOwner {
		t.Fatalf("CancelScheduled foreign = %v, want ErrNotOwner", err)
	}
}

// TestSpoolOldFormatLoadsAndSendsImmediately pins (b) backward-compat: a
// spool file written by a pre-#1365 binary (no scheduled_for / hold_until
// fields) loads with zero-time scheduling gates and is delivered
// immediately by processReady — exactly as before the feature landed.
func TestSpoolOldFormatLoadsAndSendsImmediately(t *testing.T) {
	dir := t.TempDir()
	sp := NewSpool(dir)

	// Literal bytes a pre-#1365 binary would have written: bare-string
	// "to", base64 data, no scheduled_for, no hold_until.
	legacy := []byte(`{"id":777,"from":"a@b.com","to":"c@d.com","data":"SGVsbG8=","member_did":"did:plc:old"}`)
	if err := os.WriteFile(filepath.Join(dir, "777.msg"), legacy, 0600); err != nil {
		t.Fatalf("write legacy file: %v", err)
	}

	entries, err := sp.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("LoadAll = %d entries, want 1", len(entries))
	}
	got := entries[0]
	if !got.ScheduledFor.IsZero() {
		t.Errorf("ScheduledFor = %s, want zero (old-format file has no field)", got.ScheduledFor)
	}
	if !got.HoldUntil.IsZero() {
		t.Errorf("HoldUntil = %s, want zero (old-format file has no field)", got.HoldUntil)
	}

	// Load into a queue and prove it sends immediately — no gating.
	deliver, ids, mu := fakeSentDeliverer()
	q := NewQueue(nil, QueueConfig{DeliverFunc: deliver, Workers: 1})
	q.SetSpool(sp)
	if _, err := q.LoadSpool(); err != nil {
		t.Fatalf("LoadSpool: %v", err)
	}
	q.processReady(context.Background())
	if got := deliveredIDs(ids, mu); len(got) != 1 || got[0] != 777 {
		t.Fatalf("old-format entry not delivered immediately: %v, want [777]", got)
	}
}

// TestSpoolRoundTripsScheduledForAndHoldUntil verifies the new fields
// survive Write → LoadAll, and that zero values stay zero (omitempty
// round-trip).
func TestSpoolRoundTripsScheduledForAndHoldUntil(t *testing.T) {
	dir := t.TempDir()
	sp := NewSpool(dir)

	sched := time.Date(2026, 7, 4, 12, 30, 0, 0, time.UTC)
	hold := time.Date(2026, 7, 4, 12, 30, 5, 0, time.UTC)
	if err := sp.Write(&QueueEntry{
		ID:           10,
		From:         "a@b.com",
		To:           NewRecipientFromEmail("c@d.com"),
		Data:         []byte("hi"),
		MemberDID:    "did:plc:x",
		ScheduledFor: sched,
		HoldUntil:    hold,
	}); err != nil {
		t.Fatalf("Write: %v", err)
	}
	// Zero-gate entry round-trips to zero.
	if err := sp.Write(&QueueEntry{
		ID:        11,
		From:      "a@b.com",
		To:        NewRecipientFromEmail("e@f.com"),
		Data:      []byte("hi2"),
		MemberDID: "did:plc:y",
	}); err != nil {
		t.Fatalf("Write: %v", err)
	}

	entries, err := sp.LoadAll()
	if err != nil {
		t.Fatalf("LoadAll: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("LoadAll = %d, want 2", len(entries))
	}
	byID := map[int64]*QueueEntry{}
	for _, e := range entries {
		byID[e.ID] = e
	}
	if !byID[10].ScheduledFor.Equal(sched) {
		t.Errorf("ID 10 ScheduledFor = %s, want %s", byID[10].ScheduledFor, sched)
	}
	if !byID[10].HoldUntil.Equal(hold) {
		t.Errorf("ID 10 HoldUntil = %s, want %s", byID[10].HoldUntil, hold)
	}
	if !byID[11].ScheduledFor.IsZero() || !byID[11].HoldUntil.IsZero() {
		t.Errorf("ID 11 gates = %s/%s, want zero/zero", byID[11].ScheduledFor, byID[11].HoldUntil)
	}
}

// TestParseSendAt covers (g): the X-Comail-Send-At header is parsed into
// ScheduledFor, out-of-range values are rejected, and a missing header
// yields the zero time (immediate send).
func TestParseSendAt(t *testing.T) {
	now := time.Date(2026, 6, 27, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name    string
		data    []byte
		wantErr bool
		// wantZero asserts the returned time is zero (immediate send).
		wantZero bool
		// wantTime, when non-zero, asserts the exact returned time.
		wantTime time.Time
	}{
		{
			name:     "missing header → immediate",
			data:     []byte("Subject: hi\r\n\r\nbody\r\n"),
			wantZero: true,
		},
		{
			name:     "empty header value → immediate",
			data:     []byte("X-Comail-Send-At:  \r\nSubject: hi\r\n\r\nbody\r\n"),
			wantZero: true,
		},
		{
			name:     "valid future → scheduled",
			data:     []byte("X-Comail-Send-At: 2026-06-27T12:05:00Z\r\nSubject: hi\r\n\r\nbody\r\n"),
			wantTime: time.Date(2026, 6, 27, 12, 5, 0, 0, time.UTC),
		},
		{
			name:     "valid future with fractional → scheduled",
			data:     []byte("X-Comail-Send-At: 2026-06-27T12:05:00.500Z\r\nSubject: hi\r\n\r\nbody\r\n"),
			wantTime: time.Date(2026, 6, 27, 12, 5, 0, 500000000, time.UTC),
		},
		{
			name:     "within past tolerance → clamped to immediate",
			data:     []byte("X-Comail-Send-At: 2026-06-27T11:59:30Z\r\nSubject: hi\r\n\r\nbody\r\n"),
			wantZero: true, // 30s in the past < 2min tolerance → send now
		},
		{
			name:    "clearly in the past → rejected",
			data:    []byte("X-Comail-Send-At: 2026-06-20T00:00:00Z\r\nSubject: hi\r\n\r\nbody\r\n"),
			wantErr: true,
		},
		{
			name:    "beyond 30-day horizon → rejected",
			data:    []byte("X-Comail-Send-At: 2026-08-28T00:00:00Z\r\nSubject: hi\r\n\r\nbody\r\n"),
			wantErr: true,
		},
		{
			name:    "unparseable → rejected",
			data:    []byte("X-Comail-Send-At: next tuesday\r\nSubject: hi\r\n\r\nbody\r\n"),
			wantErr: true,
		},
		{
			name:     "case-insensitive header name",
			data:     []byte("x-comail-send-at: 2026-06-27T12:05:00Z\r\nSubject: hi\r\n\r\nbody\r\n"),
			wantTime: time.Date(2026, 6, 27, 12, 5, 0, 0, time.UTC),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseSendAt(tt.data, now)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ParseSendAt err = nil, want error; got time %s", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseSendAt err = %v, want nil", err)
			}
			if tt.wantZero && !got.IsZero() {
				t.Errorf("ParseSendAt = %s, want zero time", got)
			}
			if !tt.wantZero && !got.Equal(tt.wantTime) {
				t.Errorf("ParseSendAt = %s, want %s", got, tt.wantTime)
			}
		})
	}

	// Boundary: exactly 30 days out is accepted; 30 days + 1 second rejected.
	edge := now.Add(MaxScheduleHorizon)
	if got, err := ParseSendAt([]byte("X-Comail-Send-At: "+edge.Format(time.RFC3339)+"\r\n\r\n"), now); err != nil || !got.Equal(edge) {
		t.Errorf("30-day boundary: got %s err=%v, want %s", got, err, edge)
	}
	over := now.Add(MaxScheduleHorizon + time.Second)
	if _, err := ParseSendAt([]byte("X-Comail-Send-At: "+over.Format(time.RFC3339)+"\r\n\r\n"), now); err == nil {
		t.Error("30-day+1s should be rejected")
	}
}

// TestStripSendAtHeaderRemovesHeader pins (g) header-stripping: after
// StripSendAtHeader the X-Comail-Send-At line is gone (not leaked to
// recipients / not covered by DKIM), the body is preserved, and other
// headers are untouched.
func TestStripSendAtHeaderRemovesHeader(t *testing.T) {
	in := []byte("From: a@b.com\r\nX-Comail-Send-At: 2026-06-27T12:05:00Z\r\nSubject: hi\r\n\r\nbody line\r\n")
	out := StripSendAtHeader(in)

	if strings.Contains(string(out), "X-Comail-Send-At") {
		t.Errorf("header not stripped: %q", out)
	}
	if strings.Contains(strings.ToLower(string(out)), "comail-send-at") {
		t.Errorf("header not stripped (case-insensitive): %q", out)
	}
	if !strings.Contains(string(out), "Subject: hi") {
		t.Errorf("unrelated header dropped: %q", out)
	}
	if !strings.Contains(string(out), "body line") {
		t.Errorf("body altered: %q", out)
	}
	if !strings.Contains(string(out), "From: a@b.com") {
		t.Errorf("From header dropped: %q", out)
	}
}

// TestParseThenStripSendAtHeaderEndToEnd mirrors the intake wiring: the
// header is read into a ScheduledFor value and then stripped from the
// bytes that get DKIM-signed and queued.
func TestParseThenStripSendAtHeaderEndToEnd(t *testing.T) {
	now := time.Date(2026, 6, 27, 12, 0, 0, 0, time.UTC)
	in := []byte("X-Comail-Send-At: 2026-06-27T13:00:00Z\r\nSubject: hello\r\n\r\nbody\r\n")

	sched, err := ParseSendAt(in, now)
	if err != nil {
		t.Fatalf("ParseSendAt: %v", err)
	}
	if want := time.Date(2026, 6, 27, 13, 0, 0, 0, time.UTC); !sched.Equal(want) {
		t.Errorf("sched = %s, want %s", sched, want)
	}
	stripped := StripSendAtHeader(in)
	if strings.Contains(strings.ToLower(string(stripped)), "comail-send-at") {
		t.Errorf("header leaked into stripped bytes: %q", stripped)
	}
}

// TestScheduledEntrySurvivesRestartNotEarly pins the crash-recovery
// contract for scheduled send (#1365): a ScheduledFor entry durably
// persisted by Queue#1 must NOT be delivered early by Queue#2 after a
// restart — the scheduled gate survives the spool round-trip. This is
// the delivery-critical inverse of TestSpoolOldFormatLoadsAndSendsImmediately.
func TestScheduledEntrySurvivesRestartNotEarly(t *testing.T) {
	dir := t.TempDir()
	sp := NewSpool(dir)

	// Queue#1: enqueue a far-future scheduled entry (simulating a crash
	// before the worker runs). The spool Write happens in Enqueue.
	q1 := NewQueue(nil, QueueConfig{})
	q1.SetSpool(sp)
	future := time.Now().Add(1 * time.Hour)
	if err := q1.Enqueue(&QueueEntry{
		ID:           100,
		To:           NewRecipientFromEmail("x@y.com"),
		MemberDID:    "did:plc:survive",
		ScheduledFor: future,
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	// "Crash": drop q1 without running it. The spool is all that matters.
	q1 = nil

	// Queue#2: recover from spool and prove the scheduled gate holds.
	deliver, ids, mu := fakeSentDeliverer()
	q2 := NewQueue(nil, QueueConfig{DeliverFunc: deliver, Workers: 1})
	q2.SetSpool(sp)
	loaded, err := q2.LoadSpool()
	if err != nil {
		t.Fatalf("LoadSpool: %v", err)
	}
	if loaded != 1 {
		t.Fatalf("LoadSpool = %d, want 1", loaded)
	}
	// processReady must NOT release the still-scheduled entry.
	q2.processReady(context.Background())
	if got := deliveredIDs(ids, mu); len(got) != 0 {
		t.Fatalf("scheduled entry delivered early after restart: %v", got)
	}
	if q2.Depth() != 1 {
		t.Errorf("depth = %d, want 1 (scheduled entry must survive)", q2.Depth())
	}
}
