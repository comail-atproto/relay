// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestQueueMaxSize(t *testing.T) {
	q := NewQueue(nil, QueueConfig{MaxSize: 3})

	// First 3 should succeed
	for i := 0; i < 3; i++ {
		err := q.Enqueue(&QueueEntry{ID: int64(i), To: NewRecipientFromEmail("test@example.com")})
		if err != nil {
			t.Fatalf("enqueue %d should succeed: %v", i, err)
		}
	}

	// 4th should be rejected
	err := q.Enqueue(&QueueEntry{ID: 3, To: NewRecipientFromEmail("test@example.com")})
	if err == nil {
		t.Fatal("enqueue should fail when queue is full")
	}
}

func TestQueueMaxSizeZeroIsUnlimited(t *testing.T) {
	q := NewQueue(nil, QueueConfig{})
	// maxSize 0 = no limit (default behavior)

	for i := 0; i < 100; i++ {
		err := q.Enqueue(&QueueEntry{ID: int64(i), To: NewRecipientFromEmail("test@example.com")})
		if err != nil {
			t.Fatalf("enqueue %d should succeed with no limit: %v", i, err)
		}
	}

	if q.Depth() != 100 {
		t.Errorf("depth = %d, want 100", q.Depth())
	}
}

func TestQueueSpoolWriteOnEnqueue(t *testing.T) {
	dir := t.TempDir()
	sp := NewSpool(dir)
	q := NewQueue(nil, QueueConfig{})
	q.SetSpool(sp)

	q.Enqueue(&QueueEntry{ID: 42, From: "a@b.com", To: NewRecipientFromEmail("c@d.com"), Data: []byte("msg"), MemberDID: "did:plc:x"})

	// Spool file should exist
	if _, err := os.Stat(filepath.Join(dir, "42.msg")); err != nil {
		t.Fatalf("spool file should exist after enqueue: %v", err)
	}
}

func TestQueueLoadSpool(t *testing.T) {
	dir := t.TempDir()
	sp := NewSpool(dir)

	// Simulate a previous run that wrote spool files
	sp.Write(&QueueEntry{ID: 10, From: "a@b.com", To: NewRecipientFromEmail("c@d.com"), Data: []byte("msg1"), MemberDID: "did:plc:a"})
	sp.Write(&QueueEntry{ID: 20, From: "a@b.com", To: NewRecipientFromEmail("e@f.com"), Data: []byte("msg2"), MemberDID: "did:plc:b"})

	// New queue on "restart"
	q := NewQueue(nil, QueueConfig{})
	q.SetSpool(sp)

	reloaded, err := q.LoadSpool()
	if err != nil {
		t.Fatalf("LoadSpool: %v", err)
	}
	if reloaded != 2 {
		t.Errorf("reloaded = %d, want 2", reloaded)
	}
	if q.Depth() != 2 {
		t.Errorf("depth = %d, want 2", q.Depth())
	}
}

func TestQueueNoSpoolIsNoOp(t *testing.T) {
	q := NewQueue(nil, QueueConfig{})
	// No spool set — enqueue and load should work without errors
	q.Enqueue(&QueueEntry{ID: 1, From: "a@b.com", To: NewRecipientFromEmail("c@d.com"), Data: []byte("msg")})

	reloaded, err := q.LoadSpool()
	if err != nil {
		t.Fatalf("LoadSpool without spool: %v", err)
	}
	if reloaded != 0 {
		t.Errorf("reloaded = %d, want 0", reloaded)
	}
}

func TestHasCapacity(t *testing.T) {
	q := NewQueue(nil, QueueConfig{MaxSize: 5})

	if !q.HasCapacity(5) {
		t.Error("empty queue should have capacity for 5")
	}
	if q.HasCapacity(6) {
		t.Error("empty queue should NOT have capacity for 6 with maxSize=5")
	}

	// Fill 3 slots
	for i := 0; i < 3; i++ {
		q.Enqueue(&QueueEntry{ID: int64(i), To: NewRecipientFromEmail("a@b.com")})
	}

	if !q.HasCapacity(2) {
		t.Error("3/5 queue should have capacity for 2 more")
	}
	if q.HasCapacity(3) {
		t.Error("3/5 queue should NOT have capacity for 3 more")
	}
}

func TestHasCapacityUnlimited(t *testing.T) {
	q := NewQueue(nil, QueueConfig{}) // maxSize 0 = unlimited

	if !q.HasCapacity(1000000) {
		t.Error("unlimited queue should always have capacity")
	}
}

func TestSmtpCode(t *testing.T) {
	tests := []struct {
		err  error
		want int
	}{
		{nil, 0},
		{errors.New("550 mailbox not found"), 550},
		{errors.New("421 service not available"), 421},
		{errors.New("250 OK"), 250},
		{errors.New("no code here"), 0},
		{errors.New("5xx bad"), 0}, // non-digit in position 1
		{errors.New("55"), 0},      // too short
		{errors.New(""), 0},        // empty
		{errors.New("123 some msg"), 123},
	}

	for _, tt := range tests {
		got := smtpCode(tt.err)
		if got != tt.want {
			errStr := "<nil>"
			if tt.err != nil {
				errStr = tt.err.Error()
			}
			t.Errorf("smtpCode(%q) = %d, want %d", errStr, got, tt.want)
		}
	}
}

func TestQueueSpoolRemovedOnQueueFull(t *testing.T) {
	dir := t.TempDir()
	sp := NewSpool(dir)
	q := NewQueue(nil, QueueConfig{MaxSize: 1})
	q.SetSpool(sp)

	// Fill the queue
	q.Enqueue(&QueueEntry{ID: 1, From: "a@b.com", To: NewRecipientFromEmail("c@d.com"), Data: []byte("msg1")})

	// Second enqueue should fail AND spool file should be cleaned up
	err := q.Enqueue(&QueueEntry{ID: 2, From: "a@b.com", To: NewRecipientFromEmail("c@d.com"), Data: []byte("msg2")})
	if err == nil {
		t.Fatal("enqueue should fail when queue is full")
	}

	// Spool file for ID=2 should NOT exist (cleaned up on rejection)
	if _, statErr := os.Stat(filepath.Join(dir, "2.msg")); statErr == nil {
		t.Error("spool file for rejected entry should have been removed")
	}
}
