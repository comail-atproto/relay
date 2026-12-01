// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// End-to-end contract for the inbound DSN → BounceProcessor → member-
// status pipeline.
//
// The pieces are individually well-tested:
//   - dsn_test.go: ParseDSN (hard/soft, classify, recipient extraction)
//   - arf/parser_test.go: ARF Parse (Gmail/Yahoo, malformed, CRLF)
//   - inbound_test.go: VERP routing, postmaster acceptance, forwarding
//   - inbound_fbl_test.go: FBL emission paths
//   - bounce_test.go: RecordBounce thresholds (warn/suspend/below-min)
//
// What none of those tests pin is the integration: a DSN delivered over
// the inbound SMTP wire must (a) reach the BounceHandler with the right
// classification, (b) cause RecordBounce to insert a feedback_events
// row, and (c) cause UpdateMemberStatus to fire when the bounce rate
// crosses the suspend threshold. The cmd/relay/inbound.go glue wires
// these together; this test file mirrors that wiring and pins the
// observable behavior end-to-end.
//
// Why mirror the wiring rather than test cmd/relay/inbound.go directly:
// the production wiring lives in package main and wraps the handler
// with metrics + Osprey emission alongside RecordBounce. We're pinning
// the bounce-pipeline contract specifically — RecordBounce's role and
// the resulting member-status transition. A regression that drops the
// RecordBounce call from the production handler trips here because the
// fixture composes the same pieces; a regression that drops Osprey
// emission would NOT trip here, but that's covered separately by the
// FBL tests and isn't part of the bounce-pipeline contract.

import (
	"context"
	"fmt"
	gosmtp "net/smtp"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

// bouncePipelineRig wires testInboundServer + a real BounceProcessor
// against a real in-memory relaystore. The onBounce handler exactly
// mirrors the cmd/relay/inbound.go production wiring's bounce-record
// path (no Osprey/metrics — those aren't part of the contract under
// test). After construction the rig has a single active member ready
// for sent/bounced message seeding.
type bouncePipelineRig struct {
	addr      string
	cleanup   func()
	store     *relaystore.Store
	processor *BounceProcessor
	did       string

	mu      sync.Mutex
	actions []string // captures action returned by RecordBounce per call
	errs    []error  // captures errors from RecordBounce per call
}

// newBouncePipelineRig stands up an inbound SMTP server with the given
// bounce-rate thresholds. The seeded member's DID is fixed across tests
// so the per-rig VERP address is predictable.
func newBouncePipelineRig(t *testing.T, cfg BounceConfig) *bouncePipelineRig {
	t.Helper()

	store, err := preparedRelayStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { store.Close() })

	const did = "did:plc:bouncepipelineabcdefg"
	if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{
		DID:         did,
		Status:      relaystore.StatusActive,
		HourlyLimit: 100,
		DailyLimit:  1000,
		CreatedAt:   time.Now().UTC(),
		UpdatedAt:   time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}

	processor := NewBounceProcessor(store, cfg)

	rig := &bouncePipelineRig{
		store:     store,
		processor: processor,
		did:       did,
	}

	memberLookup := func(_ context.Context, hash string) (string, bool) {
		if hash == MemberHashFromDID(did) {
			return did, true
		}
		return "", false
	}

	onBounce := func(ctx context.Context, memberDID, recipient, _bounceType, status, details string) {
		action, err := processor.RecordBounce(ctx, memberDID, recipient, details)
		if err == nil {
			// Mirrors cmd/relay/inbound.go: an address-level permanent
			// failure also writes a suppression row (#542).
			_, err = processor.RecordAddressFailure(ctx, memberDID, recipient, status, details)
		}
		rig.mu.Lock()
		rig.actions = append(rig.actions, action)
		rig.errs = append(rig.errs, err)
		rig.mu.Unlock()
	}

	addr, cleanup := testInboundServer(t, onBounce, memberLookup)
	rig.addr = addr
	rig.cleanup = cleanup
	return rig
}

// seedMessages inserts `total` messages for the rig's member with
// `bounced` of them in MsgBounced status. Mirrors insertTestMessages
// from bounce_test.go but uses the rig's configurable DID.
func (rig *bouncePipelineRig) seedMessages(t *testing.T, total, bounced int) {
	t.Helper()
	now := time.Now().UTC()
	for i := 0; i < total; i++ {
		status := relaystore.MsgSent
		if i < bounced {
			status = relaystore.MsgBounced
		}
		smtpCode := 0
		if status == relaystore.MsgBounced {
			smtpCode = 550
		}
		if _, err := rig.store.InsertMessage(t.Context(), &relaystore.Message{
			MemberDID: rig.did,
			FromAddr:  "alice@example.com",
			ToAddr:    "victim@external.test",
			MessageID: fmt.Sprintf("<seed-%d@example.com>", i),
			Status:    status,
			SMTPCode:  smtpCode,
			CreatedAt: now.Add(-time.Duration(i) * time.Minute),
		}); err != nil {
			t.Fatalf("InsertMessage %d: %v", i, err)
		}
	}
}

// sendDSN delivers a synthetic hard-bounce DSN to the rig's inbound
// listener, addressed to the member's VERP. Returns once the SMTP DATA
// command has been ack'd by the server. Callers should sleep briefly
// after this to let the async handler land.
func (rig *bouncePipelineRig) sendDSN(t *testing.T, recipient string) {
	t.Helper()
	rig.sendDSNWithStatus(t, recipient, "5.1.1", "smtp; 550 5.1.1 User unknown")
}

// sendDSNWithStatus is sendDSN with the RFC 3464 Status and
// Diagnostic-Code fields under test control, so a policy-block DSN and an
// address-failure DSN can be told apart on the far side of the wire.
func (rig *bouncePipelineRig) sendDSNWithStatus(t *testing.T, recipient, status, diag string) {
	t.Helper()
	memberHash := MemberHashFromDID(rig.did)
	recipientHash := RecipientHashFromAddr(recipient)
	verpAddr := fmt.Sprintf("bounces+%s+%s@atmos.email", memberHash, recipientHash)

	dsn := "Content-Type: multipart/report; report-type=delivery-status; boundary=\"b1\"\r\n" +
		"From: mailer-daemon@mx.external.test\r\n" +
		"To: " + verpAddr + "\r\n" +
		"\r\n" +
		"--b1\r\n" +
		"Content-Type: text/plain\r\n" +
		"\r\n" +
		"Delivery to " + recipient + " failed permanently.\r\n" +
		"\r\n" +
		"--b1\r\n" +
		"Content-Type: message/delivery-status\r\n" +
		"\r\n" +
		"Reporting-MTA: dns; mx.external.test\r\n" +
		"\r\n" +
		"Final-Recipient: rfc822; " + recipient + "\r\n" +
		"Action: failed\r\n" +
		"Status: " + status + "\r\n" +
		"Diagnostic-Code: " + diag + "\r\n" +
		"\r\n" +
		"--b1--\r\n"

	if err := gosmtp.SendMail(rig.addr, nil, "mailer-daemon@mx.external.test", []string{verpAddr}, []byte(dsn)); err != nil {
		t.Fatalf("SendMail: %v", err)
	}
	// onBounce runs synchronously inside Data() but the SMTP server's
	// goroutine model means there's still a brief gap between the SMTP
	// 250 response and the handler completing on the server side. 100ms
	// matches the existing inbound_test.go convention.
	time.Sleep(100 * time.Millisecond)
}

// lastAction returns the most recent action recorded by onBounce.
func (rig *bouncePipelineRig) lastAction() (string, error) {
	rig.mu.Lock()
	defer rig.mu.Unlock()
	if len(rig.actions) == 0 {
		return "", nil
	}
	return rig.actions[len(rig.actions)-1], rig.errs[len(rig.errs)-1]
}

// recordedBounces returns the number of times onBounce was invoked for
// the rig's member. RecordBounce always attempts to insert a
// feedback_events row before evaluating thresholds (bounce.go:67), so
// the handler-call count is equivalent to the audit-row count for the
// purposes of this contract — and avoids needing a public store method
// to count feedback_events directly.
func (rig *bouncePipelineRig) recordedBounces() int {
	rig.mu.Lock()
	defer rig.mu.Unlock()
	return len(rig.actions)
}

// memberStatus returns the rig member's current Status from the store.
func (rig *bouncePipelineRig) memberStatus(t *testing.T) string {
	t.Helper()
	m, err := rig.store.GetMember(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if m == nil {
		t.Fatal("member missing")
	}
	return m.Status
}

// TestInboundBouncePipeline_AutoSuspend pins the load-bearing contract:
// when an inbound DSN pushes the member's bounce rate past the suspend
// threshold, the member transitions to StatusSuspended in the store.
//
// Drives the same threshold semantics as TestRecordBounceAutoSuspend but
// arrives through the SMTP wire, exercising VERP parsing, ParseDSN,
// member-hash lookup, and the onBounce → RecordBounce wiring.
func TestInboundBouncePipeline_AutoSuspend(t *testing.T) {
	rig := newBouncePipelineRig(t, BounceConfig{
		WarningBounceRate: 0.05,
		SuspendBounceRate: 0.10,
		MinSendsForBounce: 20,
		BounceWindowHours: 24,
	})
	defer rig.cleanup()

	// 20 sent, 3 already bounced = 15% rate, comfortably above 10%.
	// The fresh DSN drives the count to 4/20 = 20%, which still
	// exceeds the threshold and triggers UpdateMemberStatus.
	rig.seedMessages(t, 20, 3)

	rig.sendDSN(t, "victim@external.test")

	if got := rig.memberStatus(t); got != relaystore.StatusSuspended {
		t.Errorf("member status = %q, want %q after auto-suspend",
			got, relaystore.StatusSuspended)
	}
	if action, err := rig.lastAction(); err != nil {
		t.Errorf("RecordBounce error: %v", err)
	} else if action != "suspended" {
		t.Errorf("action = %q, want %q", action, "suspended")
	}
}

// TestInboundBouncePipeline_Warning pins the in-between branch: a
// bounce rate above WarningBounceRate but below SuspendBounceRate
// returns "warning" and does NOT suspend the member.
func TestInboundBouncePipeline_Warning(t *testing.T) {
	rig := newBouncePipelineRig(t, BounceConfig{
		WarningBounceRate: 0.05,
		SuspendBounceRate: 0.50, // far above what we'll hit
		MinSendsForBounce: 10,
		BounceWindowHours: 24,
	})
	defer rig.cleanup()

	// 20 sent, 2 bounced = 10% rate — above 5% warning, below 50% suspend.
	rig.seedMessages(t, 20, 2)

	rig.sendDSN(t, "victim@external.test")

	if got := rig.memberStatus(t); got != relaystore.StatusActive {
		t.Errorf("member status = %q, want %q (warning must not suspend)",
			got, relaystore.StatusActive)
	}
	if action, err := rig.lastAction(); err != nil {
		t.Errorf("RecordBounce error: %v", err)
	} else if action != "warning" {
		t.Errorf("action = %q, want %q", action, "warning")
	}
}

// TestInboundBouncePipeline_BelowMinimum pins the new-member-protection
// branch: bounce-rate evaluation requires at least MinSendsForBounce
// sends in the window. With fewer sends, the rate isn't statistically
// meaningful and RecordBounce returns "none" — the member stays active
// even if the small sample shows a high apparent rate.
func TestInboundBouncePipeline_BelowMinimum(t *testing.T) {
	rig := newBouncePipelineRig(t, BounceConfig{
		WarningBounceRate: 0.05,
		SuspendBounceRate: 0.10,
		MinSendsForBounce: 50,
		BounceWindowHours: 24,
	})
	defer rig.cleanup()

	// 5 sent, 5 bounced = 100% rate — but only 5 sends, far below the
	// 50-send minimum. Without the floor a brand-new member sending one
	// bad message would auto-suspend; that's a footgun.
	rig.seedMessages(t, 5, 5)

	rig.sendDSN(t, "victim@external.test")

	if got := rig.memberStatus(t); got != relaystore.StatusActive {
		t.Errorf("member status = %q, want %q (below-minimum must not suspend)",
			got, relaystore.StatusActive)
	}
	if action, err := rig.lastAction(); err != nil {
		t.Errorf("RecordBounce error: %v", err)
	} else if action != "none" {
		t.Errorf("action = %q, want %q (below-minimum)", action, "none")
	}
}

// TestInboundBouncePipeline_FeedbackEventInserted pins the audit-trail
// contract: every processed bounce, regardless of whether it triggered
// an action, must land a feedback_events row. Operators rely on this
// table to investigate sender complaints; a regression that skips the
// insert under certain conditions silently truncates the audit log.
func TestInboundBouncePipeline_FeedbackEventInserted(t *testing.T) {
	rig := newBouncePipelineRig(t, BounceConfig{
		WarningBounceRate: 0.50,
		SuspendBounceRate: 0.90,
		MinSendsForBounce: 20,
		BounceWindowHours: 24,
	})
	defer rig.cleanup()

	rig.seedMessages(t, 20, 0) // clean record, no action will fire

	if pre := rig.recordedBounces(); pre != 0 {
		t.Fatalf("pre-test recorded bounces = %d, want 0", pre)
	}

	rig.sendDSN(t, "victim@external.test")

	if post := rig.recordedBounces(); post != 1 {
		t.Errorf("recorded bounces after one DSN = %d, want 1", post)
	}
	// RecordBounce returns ("none", nil) when there's no threshold action
	// — the audit insert still ran (bounce.go:67-75 inserts before the
	// threshold check). A non-nil err here would mean the handler was
	// reached but the store call failed.
	if action, err := rig.lastAction(); err != nil {
		t.Errorf("RecordBounce error: %v", err)
	} else if action != "none" {
		t.Errorf("action = %q, want %q", action, "none")
	}
}

// TestInboundBouncePipeline_UnknownMemberSkipsRecord pins the negative
// path: if the VERP memberHash doesn't match any seeded member, the
// onBounce handler is never called, so no feedback_events row is
// inserted. This guards against attribution drift — a stray bounce for
// a deleted member must not fall through to a different member's
// audit trail.
func TestInboundBouncePipeline_UnknownMemberSkipsRecord(t *testing.T) {
	rig := newBouncePipelineRig(t, BounceConfig{
		WarningBounceRate: 0.05,
		SuspendBounceRate: 0.10,
		MinSendsForBounce: 20,
		BounceWindowHours: 24,
	})
	defer rig.cleanup()

	// Construct a VERP for a non-existent member. The lookup func only
	// resolves rig.did's hash; any other hash returns (_, false).
	bogusVerp := "bounces+deadbeef0000+abcdef@atmos.email"
	dsn := "Content-Type: text/plain\r\nFrom: mailer@mx.external.test\r\nTo: " + bogusVerp + "\r\n\r\nbounce\r\n"

	if err := gosmtp.SendMail(rig.addr, nil, "mailer-daemon@mx.external.test", []string{bogusVerp}, []byte(dsn)); err != nil {
		t.Fatalf("SendMail: %v", err)
	}
	time.Sleep(100 * time.Millisecond)

	if count := rig.recordedBounces(); count != 0 {
		t.Errorf("recorded bounces for unknown-member VERP = %d, want 0 (must not attribute)", count)
	}
	if got := rig.memberStatus(t); got != relaystore.StatusActive {
		t.Errorf("rig member status = %q, want %q (unknown bounce must not affect any member)",
			got, relaystore.StatusActive)
	}
}

// TestInboundBouncePipeline_NonDSNTreatedAsHardBounce pins that a
// non-DSN message landing on a VERP address still records a bounce —
// some sending receivers send unstructured "delivery failed" notes
// rather than RFC 3464 DSN. Existing TestInboundNonDSNTreatedAsHardBounce
// asserts the bounceType in the callback; this test asserts the
// downstream effect: a feedback_events row is still written.
func TestInboundBouncePipeline_NonDSNTreatedAsHardBounce(t *testing.T) {
	rig := newBouncePipelineRig(t, BounceConfig{
		WarningBounceRate: 0.50,
		SuspendBounceRate: 0.90,
		MinSendsForBounce: 20,
		BounceWindowHours: 24,
	})
	defer rig.cleanup()

	rig.seedMessages(t, 20, 0)

	memberHash := MemberHashFromDID(rig.did)
	recipientHash := RecipientHashFromAddr("victim@external.test")
	verpAddr := fmt.Sprintf("bounces+%s+%s@atmos.email", memberHash, recipientHash)

	// Plain-text "delivery failed" — NOT a multipart/report DSN. ParseDSN
	// returns nil; processBounce falls back to bounceType="hard".
	body := "Subject: Delivery failure\r\nFrom: mailer-daemon@mx.external.test\r\nTo: " + verpAddr + "\r\n\r\nYour message was rejected.\r\n"
	if err := gosmtp.SendMail(rig.addr, nil, "mailer-daemon@mx.external.test", []string{verpAddr}, []byte(body)); err != nil {
		t.Fatalf("SendMail: %v", err)
	}
	time.Sleep(100 * time.Millisecond)

	if count := rig.recordedBounces(); count != 1 {
		t.Errorf("recorded bounces for non-DSN VERP = %d, want 1 (non-DSN must still record)", count)
	}
	// The "hard" fallback feeds the rate only. With no parsed status and
	// no recipient it must not write a suppression row (#542).
	if sups, err := rig.store.ListSuppressions(t.Context(), rig.did); err != nil || len(sups) != 0 {
		t.Errorf("suppressions after non-DSN bounce = %d (err=%v), want 0", len(sups), err)
	}
}

// TestInboundBouncePipeline_AddressFailureWritesSuppression pins the #542
// contract end to end through the SMTP wire: the DSN Status field reaches
// the handler separately from the diagnostic text, and only an
// address-level permanent failure writes a source='bounce' suppression
// row. A policy-block DSN is still a hard bounce for the member's rate and
// leaves the suppression list alone.
func TestInboundBouncePipeline_AddressFailureWritesSuppression(t *testing.T) {
	rig := newBouncePipelineRig(t, BounceConfig{
		WarningBounceRate: 0.50,
		SuspendBounceRate: 0.90,
		MinSendsForBounce: 20,
		BounceWindowHours: 24,
	})
	defer rig.cleanup()

	rig.seedMessages(t, 20, 0)

	rig.sendDSNWithStatus(t, "gone@external.test", "5.1.1", "smtp; 550 5.1.1 User unknown")
	rig.sendDSNWithStatus(t, "blocked@external.test", "5.7.1", "smtp; 550 5.7.1 Message rejected by policy")
	// The diagnostic does not repeat the code here: the Status field
	// alone has to carry it to the writer.
	rig.sendDSNWithStatus(t, "disabled@external.test", "5.2.1", "smtp; 550 Requested action not taken")
	rig.sendDSNWithStatus(t, "generic-policy@external.test", "5.0.0", "smtp; 550 5.7.1 sender domain does not exist")
	rig.sendDSNWithStatus(t, "generic-gone@external.test", "5.0.0", "smtp; 550 5.1.1 Requested action not taken")
	rig.sendDSNWithStatus(t, "sender-failure@external.test", "5.0.0", "smtp; 550 sender domain does not exist")
	rig.sendDSNWithStatus(t, "conflicting@external.test", "5.1.1", "smtp; 550 5.7.1 User unknown to policy engine")

	if count := rig.recordedBounces(); count != 7 {
		t.Fatalf("recorded bounces = %d, want 7 (every DSN is still a bounce for the rate)", count)
	}
	rig.mu.Lock()
	for i, err := range rig.errs {
		if err != nil {
			t.Errorf("bounce %d: handler error %v", i, err)
		}
	}
	rig.mu.Unlock()

	for addr, want := range map[string]bool{
		"gone@external.test":           true,
		"blocked@external.test":        false,
		"disabled@external.test":       true,
		"generic-policy@external.test": false,
		"generic-gone@external.test":   true,
		"sender-failure@external.test": false,
		"conflicting@external.test":    false,
	} {
		got, err := rig.store.IsSuppressed(t.Context(), rig.did, addr)
		if err != nil {
			t.Fatalf("IsSuppressed(%s): %v", addr, err)
		}
		if got != want {
			t.Errorf("IsSuppressed(%s) = %v, want %v", addr, got, want)
		}
	}
	sups, err := rig.store.ListSuppressions(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("ListSuppressions: %v", err)
	}
	for _, s := range sups {
		if s.Source != relaystore.SuppressionSourceBounce {
			t.Errorf("suppression %s source = %q, want %q", s.RecipientAddr, s.Source, relaystore.SuppressionSourceBounce)
		}
	}
}
