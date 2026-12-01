// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestQueueLostDataReplyDoesNotTryAnotherMXOrRestart(t *testing.T) {
	server := startMockSMTP(t, mockBehavior{lostReply: true})
	defer server.close()
	spoolDir := t.TempDir()
	spool := NewSpool(spoolDir)
	var result DeliveryResult
	calls := 0
	q := NewQueue(func(r DeliveryResult) { result = r }, QueueConfig{
		LookupMX: func(context.Context, string) ([]*net.MX, error) {
			return []*net.MX{{Host: "first.example", Pref: 10}, {Host: "second.example", Pref: 20}}, nil
		},
		DialMX: func(ctx context.Context, host string) (net.Conn, error) {
			calls++
			return (&net.Dialer{}).DialContext(ctx, "tcp", server.addr)
		},
	})
	q.SetSpool(spool)
	entry := &QueueEntry{ID: 93, From: "sender@example.test", To: NewRecipientFromEmail("recipient@example.test"), Data: []byte("Subject: test\r\n\r\nbody\r\n")}
	if err := spool.Write(entry); err != nil {
		t.Fatal(err)
	}
	q.deliver(context.Background(), entry)
	if calls != 1 {
		t.Errorf("SMTP connections = %d, want one", calls)
	}
	if result.Status != "delivery_uncertain" {
		t.Errorf("result = %+v, want delivery_uncertain", result)
	}
	if q.Depth() != 0 {
		t.Errorf("uncertain message was requeued")
	}
	loaded, err := NewSpool(spoolDir).LoadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 0 {
		t.Errorf("restart would retry %d messages", len(loaded))
	}
	held, err := os.ReadFile(filepath.Join(spoolDir, "93.uncertain"))
	if err != nil || len(held) == 0 {
		t.Errorf("body not retained: %v", err)
	}
	var saved spoolEntry
	if err := json.Unmarshal(held, &saved); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(saved.Data, entry.Data) {
		t.Error("retained body changed")
	}
	if err := spool.Write(entry); err == nil {
		t.Error("new submission replaced an uncertain attempt")
	}
	if !spool.Exists(entry.ID) {
		t.Error("recovery check cannot find retained message")
	}
}

func TestQueueKnownDataReplyKeepsNormalRetryPolicy(t *testing.T) {
	for _, tc := range []struct {
		code    int
		status  string
		pending int
	}{{250, "sent", 0}, {451, "", 1}, {550, "bounced", 0}} {
		t.Run(fmt.Sprint(tc.code), func(t *testing.T) {
			server := startMockSMTP(t, mockBehavior{dataCode: tc.code})
			defer server.close()
			spool := NewSpool(t.TempDir())
			var result DeliveryResult
			q := NewQueue(func(r DeliveryResult) { result = r }, QueueConfig{
				LookupMX: func(context.Context, string) ([]*net.MX, error) { return []*net.MX{{Host: "mx.example"}}, nil },
				DialMX: func(ctx context.Context, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", server.addr)
				},
			})
			q.SetSpool(spool)
			entry := &QueueEntry{ID: 94, From: "sender@example.test", To: NewRecipientFromEmail("recipient@example.test"), Data: []byte("Subject: test\r\n\r\nbody\r\n")}
			if err := spool.write(entry); err != nil {
				t.Fatal(err)
			}
			q.deliver(context.Background(), entry)
			if result.Status != tc.status {
				t.Errorf("result = %+v, want %q", result, tc.status)
			}
			loaded, err := spool.LoadAll()
			if err != nil {
				t.Fatal(err)
			}
			if len(loaded) != tc.pending || q.Depth() != tc.pending {
				t.Errorf("disk=%d memory=%d, want %d", len(loaded), q.Depth(), tc.pending)
			}
			if _, err := os.Stat(filepath.Join(spool.dir, "94.uncertain")); !os.IsNotExist(err) {
				t.Errorf("known outcome left uncertain file: %v", err)
			}
		})
	}
}

func TestSpoolInterruptedAttemptNeedsReview(t *testing.T) {
	spool := NewSpool(t.TempDir())
	entry := &QueueEntry{ID: 95, Data: []byte("retained body")}
	if err := spool.Write(entry); err != nil {
		t.Fatal(err)
	}
	file, err := spool.beginAttempt(entry.ID)
	if err != nil {
		t.Fatal(err)
	}
	file.Close()
	// Simulate a crash before an SMTP result or while restoring a retry.
	for _, both := range []bool{false, true} {
		if both {
			if err := spool.write(entry); err != nil {
				t.Fatal(err)
			}
		}
		loaded, err := NewSpool(spool.dir).LoadAll()
		if err != nil {
			t.Fatal(err)
		}
		if len(loaded) != 0 {
			t.Error("an interrupted attempt became eligible after restart")
		}
	}
	if file, err := spool.beginAttempt(entry.ID); err == nil {
		file.Close()
		t.Error("second attempt replaced the review record")
	}
	if err := spool.requeue(entry); err != nil {
		t.Fatal(err)
	}
	loaded, err := spool.LoadAll()
	if err != nil || len(loaded) != 1 {
		t.Fatalf("known retry not recovered: %d %v", len(loaded), err)
	}
}

func TestQueueSpoolFailurePreventsSMTP(t *testing.T) {
	called := false
	q := NewQueue(nil, QueueConfig{DeliverFunc: func(context.Context, *QueueEntry, string) DeliveryResult {
		called = true
		return DeliveryResult{Status: "sent"}
	}})
	q.SetSpool(NewSpool(t.TempDir()))
	q.deliver(context.Background(), &QueueEntry{ID: 96})
	if called {
		t.Fatal("SMTP ran without a durable attempt record")
	}
}

func TestSpoolRemoveIncludesUncertainBody(t *testing.T) {
	spool := NewSpool(t.TempDir())
	entry := &QueueEntry{ID: 97, Data: []byte("private body")}
	if err := spool.Write(entry); err != nil {
		t.Fatal(err)
	}
	file, err := spool.beginAttempt(entry.ID)
	if err != nil {
		t.Fatal(err)
	}
	file.Close()
	if err := spool.Remove(entry.ID); err != nil {
		t.Fatal(err)
	}
	if spool.Exists(entry.ID) {
		t.Error("removed delivery is still present")
	}
	files, err := os.ReadDir(spool.dir)
	if err != nil || len(files) != 0 {
		t.Errorf("private body remains: files=%d error=%v", len(files), err)
	}
}
