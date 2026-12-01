// SPDX-License-Identifier: AGPL-3.0-or-later

package notify

import (
	"bytes"
	"context"
	"errors"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// Delivery logs retain the recipient domain for provider triage while hashing
// identity with loghash.Recipient. Neither success nor failure may log raw email.
// This test cannot run in parallel because it replaces the global log writer.
func TestQueueDeliveryLogsRedactRecipient(t *testing.T) {
	// Deterministic salt so the expected hash is stable across runs.
	loghash.SetSalt([]byte("queue-pii-test-salt"))
	t.Cleanup(func() { loghash.SetSalt(nil) })

	const sentinel = "secret-subscriber@gmail.com"
	redacted := loghash.Recipient(sentinel)
	// Guard the test's own premise: the redacted form must not contain
	// the local-part, and must keep the domain.
	if strings.Contains(redacted, "secret-subscriber") {
		t.Fatalf("loghash.Recipient leaked local-part: %q", redacted)
	}
	if !strings.HasSuffix(redacted, "@gmail.com") {
		t.Fatalf("loghash.Recipient dropped domain: %q", redacted)
	}

	cases := []struct {
		name      string
		deliver   DeliverFunc
		wantInLog string // the marker line we expect to be emitted
	}{
		{
			name:      "delivered",
			deliver:   func(context.Context, relaystore.Notification) error { return nil },
			wantInLog: "notify.queue.delivered:",
		},
		{
			name:      "deliver_failed",
			deliver:   func(context.Context, relaystore.Notification) error { return errors.New("smtp 451 try again") },
			wantInLog: "notify.queue.deliver_failed:",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newTestStore(t)
			ctx := context.Background()
			if _, err := s.EnqueueNotification(ctx, relaystore.NotificationKindWelcome, sentinel, map[string]any{"domain": "ex.com"}); err != nil {
				t.Fatalf("EnqueueNotification: %v", err)
			}

			var buf bytes.Buffer
			prevW, prevF := log.Writer(), log.Flags()
			log.SetOutput(&buf)
			log.SetFlags(0)
			t.Cleanup(func() { log.SetOutput(prevW); log.SetFlags(prevF) })

			NewQueueWorker(s, c.deliver, time.Second).RunOnce(ctx)

			out := buf.String()
			if !strings.Contains(out, c.wantInLog) {
				t.Fatalf("expected %q line in log, got:\n%s", c.wantInLog, out)
			}
			if strings.Contains(out, sentinel) {
				t.Errorf("raw recipient PII leaked into notify log: %q\nfull log:\n%s", sentinel, out)
			}
			if !strings.Contains(out, redacted) {
				t.Errorf("expected redacted recipient %q in log, got:\n%s", redacted, out)
			}
		})
	}
}
