// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// Signed bounce replays must not inflate reputation counters or hide new
// address-failure evidence. The rig uses the production reputation handlers.

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sentinel"
)

type bounceReplayRig struct {
	store  *relaystore.Store
	server *InboundServer
	signer *VERPSigner
	now    time.Time
	did    string

	mu    sync.Mutex
	hard  int
	soft  int
	fails []error
}

func newBounceReplayRig(t *testing.T) *bounceReplayRig {
	t.Helper()
	store, err := preparedRelayStore(t)
	if err != nil {
		t.Fatalf("relaystore: %v", err)
	}
	t.Cleanup(func() { store.Close() })

	rig := &bounceReplayRig{
		store: store,
		now:   time.Date(2026, 9, 23, 9, 0, 0, 0, time.UTC),
		did:   "did:plc:bouncereplayvictim",
	}
	if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{
		DID: rig.did, Status: relaystore.StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: rig.now, UpdatedAt: rig.now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}

	engine := sentinel.New(store, sentinel.Config{Enabled: true}, nil)
	if engine == nil {
		t.Fatal("sentinel engine not constructed")
	}
	engine.SetClock(func() time.Time { return rig.now })
	processor := NewBounceProcessor(store, DefaultBounceConfig())

	onBounce := func(ctx context.Context, memberDID, recipient, bounceType, status, details string) {
		rig.mu.Lock()
		defer rig.mu.Unlock()
		if bounceType != "hard" {
			rig.soft++
			if err := processor.RecordSoftBounce(ctx, memberDID, recipient, details); err != nil {
				rig.fails = append(rig.fails, err)
			}
			return
		}
		rig.hard++
		engine.RecordBounce(ctx, memberDID, recipient)
		if _, err := processor.RecordBounce(ctx, memberDID, recipient, details); err != nil {
			rig.fails = append(rig.fails, err)
		}
		if _, err := processor.RecordAddressFailure(ctx, memberDID, recipient, status, details); err != nil {
			rig.fails = append(rig.fails, err)
		}
	}
	lookup := func(_ context.Context, hash string) (string, bool) {
		if hash == MemberHashFromDID(rig.did) {
			return rig.did, true
		}
		return "", false
	}

	rig.signer = NewVERPSigner([]byte("bounce-replay-test-key-32-bytes!"))
	rig.signer.now = func() time.Time { return rig.now }
	rig.server = NewInboundServer(InboundConfig{Domain: "atmos.email"}, onBounce, lookup)
	rig.server.SetVERPSigner(rig.signer)
	rig.server.SetBounceReplayGuard(store)
	rig.server.SetBounceAddressFailureHandler(func(ctx context.Context, memberDID, recipient, status, details string) {
		rig.mu.Lock()
		defer rig.mu.Unlock()
		if _, err := processor.RecordAddressFailure(ctx, memberDID, recipient, status, details); err != nil {
			rig.fails = append(rig.fails, err)
		}
	})
	return rig
}

// deliver hands one DSN for rcpt to processBounce, as Data() does after
// classifying the envelope recipient.
func (rig *bounceReplayRig) deliver(rcpt, recipient, action, status string) inboundLogDraft {
	dsn := "Content-Type: multipart/report; report-type=delivery-status; boundary=\"b1\"\r\n" +
		"From: mailer-daemon@mx.external.test\r\n" +
		"To: " + rcpt + "\r\n" +
		"\r\n" +
		"--b1\r\n" +
		"Content-Type: text/plain\r\n" +
		"\r\n" +
		"Delivery report.\r\n" +
		"\r\n" +
		"--b1\r\n" +
		"Content-Type: message/delivery-status\r\n" +
		"\r\n" +
		"Reporting-MTA: dns; mx.external.test\r\n" +
		"\r\n" +
		"Final-Recipient: rfc822; " + recipient + "\r\n" +
		"Action: " + action + "\r\n" +
		"Status: " + status + "\r\n" +
		"Diagnostic-Code: smtp; " + status + " mailbox report\r\n" +
		"\r\n" +
		"--b1--\r\n"
	sess := &inboundSession{server: rig.server, from: ""}
	return sess.processBounce(rcpt, []byte(dsn))
}

func (rig *bounceReplayRig) counts(t *testing.T) (hard, soft int, windowBounces int64) {
	t.Helper()
	rig.mu.Lock()
	hard, soft = rig.hard, rig.soft
	for _, err := range rig.fails {
		t.Errorf("bounce handler error: %v", err)
	}
	rig.mu.Unlock()
	p, err := rig.store.GetSentinelProfile(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	return hard, soft, p.WindowBounces
}

func TestSignedBounceReplay_CountsOnce(t *testing.T) {
	rig := newBounceReplayRig(t)
	const recipient = "victim@external.test"
	rcpt := rig.signer.ReturnPath(rig.did, recipient, "atmos.email")

	const replays = 5
	for i := 0; i < replays; i++ {
		draft := rig.deliver(rcpt, recipient, "failed", "5.1.1")
		want := "processed"
		if i > 0 {
			want = "dropped"
		}
		if draft.disposition != want {
			t.Errorf("delivery %d disposition = %q, want %q", i, draft.disposition, want)
		}
	}
	// Replays days later, while the address still verifies, stay no-ops.
	rig.now = rig.now.Add(5 * 24 * time.Hour)
	rig.deliver(rcpt, recipient, "failed", "5.1.1")

	hard, _, windowBounces := rig.counts(t)
	if hard != 1 {
		t.Errorf("BounceProcessor saw %d hard bounces from %d copies of one signed bounce, want 1", hard, replays+1)
	}
	if windowBounces != 1 {
		t.Errorf("Sentinel window_bounces = %d after %d copies of one signed bounce, want 1", windowBounces, replays+1)
	}
}

func TestSignedBounceReplay_DistinctBouncesStillCount(t *testing.T) {
	rig := newBounceReplayRig(t)
	const recipient = "victim@external.test"
	day1 := rig.signer.ReturnPath(rig.did, recipient, "atmos.email")

	// RFC 3464 allows a "delayed" report and then a "failed" report for
	// the same message; the final failure must not be swallowed.
	rig.deliver(day1, recipient, "delayed", "4.2.2")
	rig.deliver(day1, recipient, "failed", "5.1.1")
	// A different recipient on the same day is a different bounce.
	other := rig.signer.ReturnPath(rig.did, "other@external.test", "atmos.email")
	rig.deliver(other, "other@external.test", "failed", "5.1.1")
	// A new message the next day carries a fresh address and counts.
	rig.now = rig.now.Add(24 * time.Hour)
	day2 := rig.signer.ReturnPath(rig.did, recipient, "atmos.email")
	if day2 == day1 {
		t.Fatal("next-day return path did not change")
	}
	rig.deliver(day2, recipient, "failed", "5.1.1")

	hard, soft, windowBounces := rig.counts(t)
	if hard != 3 || soft != 1 {
		t.Errorf("handler saw hard=%d soft=%d, want hard=3 soft=1", hard, soft)
	}
	if windowBounces != 3 {
		t.Errorf("Sentinel window_bounces = %d, want 3", windowBounces)
	}
}

func TestSignedBounceReplay_LaterAddressFailureStillSuppresses(t *testing.T) {
	rig := newBounceReplayRig(t)
	const recipient = "victim@external.test"
	rcpt := rig.signer.ReturnPath(rig.did, recipient, "atmos.email")

	rig.deliver(rcpt, recipient, "failed", "5.7.1")
	if suppressed, err := rig.store.IsSuppressed(t.Context(), rig.did, recipient); err != nil || suppressed {
		t.Fatalf("policy rejection suppression = %v, %v; want false, nil", suppressed, err)
	}
	for i := 0; i < 3; i++ {
		rig.deliver(rcpt, recipient, "failed", "5.1.1")
	}
	if suppressed, err := rig.store.IsSuppressed(t.Context(), rig.did, recipient); err != nil || !suppressed {
		t.Fatalf("later address failure suppression = %v, %v; want true, nil", suppressed, err)
	}
	hard, _, windowBounces := rig.counts(t)
	if hard != 1 || windowBounces != 1 {
		t.Fatalf("hard=%d window_bounces=%d, want one counted hard bounce", hard, windowBounces)
	}
	rows, err := rig.store.ListSuppressions(t.Context(), rig.did)
	if err != nil || len(rows) != 1 {
		t.Fatalf("suppressions = %d, %v; want one durable row", len(rows), err)
	}
}

func TestSignedBounceReplay_AddressFailureMatchesSignedRecipient(t *testing.T) {
	rig := newBounceReplayRig(t)
	const recipient = "victim@external.test"
	const other = "other@external.test"
	rcpt := rig.signer.ReturnPath(rig.did, recipient, "atmos.email")
	rig.deliver(rcpt, recipient, "failed", "5.7.1")
	rig.deliver(rcpt, other, "failed", "5.1.1")
	if suppressed, err := rig.store.IsSuppressed(t.Context(), rig.did, other); err != nil || suppressed {
		t.Fatalf("mismatched recipient suppression = %v, %v; want false, nil", suppressed, err)
	}
	rig.deliver(rcpt, recipient, "failed", "5.1.1")
	if suppressed, err := rig.store.IsSuppressed(t.Context(), rig.did, recipient); err != nil || !suppressed {
		t.Fatalf("signed recipient suppression = %v, %v; want true, nil", suppressed, err)
	}
	hard, _, windowBounces := rig.counts(t)
	if hard != 1 || windowBounces != 1 {
		t.Fatalf("hard=%d window_bounces=%d, want one counted hard bounce", hard, windowBounces)
	}
}
