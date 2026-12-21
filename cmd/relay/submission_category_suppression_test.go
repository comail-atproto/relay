// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/emersion/go-smtp"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/sentinel"
)

// Consent applies to untagged mail even without an unsubscribe handler.
func TestAcceptWithOutcomes_UntaggedMailIsSuppressionChecked(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)

	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])

	const recipient = "bob@example.test"
	if err := rig.store.InsertSuppression(t.Context(), rig.did, recipient, relaystore.SuppressionSourceUnsubscribePost); err != nil {
		t.Fatalf("InsertSuppression: %v", err)
	}

	_, err = rig.h.AcceptWithOutcomes(t.Context(), member, "alice@"+rig.domain,
		[]string{recipient}, []byte(minimalRFC5322(rig.domain)))
	if err == nil {
		t.Fatal("untagged mail to a suppressed recipient was accepted; the suppression bypass is open")
	}
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
		t.Fatalf("untagged send to suppressed recipient = %v, want SMTP 550", err)
	}
	if !strings.Contains(smtpErr.Message, "unsubscribed") {
		t.Errorf("rejection message = %q, want it to name the unsubscribe", smtpErr.Message)
	}
	if depth := rig.h.queue.Depth(); depth != 0 {
		t.Fatalf("queue depth = %d, want 0 — nothing may be enqueued for a suppressed recipient", depth)
	}
}

func TestAcceptWithOutcomes_TransactionalSuppressionBypass(t *testing.T) {
	for _, tc := range []struct {
		name         string
		failEnqueue  bool
		wantBypasses int64
	}{
		{"queued", false, 1},
		{"spool write failed", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testTransactionalSuppressionBypass(t, tc.failEnqueue, tc.wantBypasses)
		})
	}
}

func testTransactionalSuppressionBypass(t *testing.T, failEnqueue bool, wantBypasses int64) {
	t.Helper()
	rig := newSendAPITestRig(t).withPipeline(t)
	rig.h.sentinel = sentinel.New(rig.store, sentinel.Config{Enabled: true}, nil)
	if failEnqueue {
		rig.h.queue.SetSpool(relay.NewSpool(filepath.Join(t.TempDir(), "missing")))
	}

	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])

	const recipient = "bob@example.test"
	if err := rig.store.InsertSuppression(t.Context(), rig.did, recipient, relaystore.SuppressionSourceUnsubscribePost); err != nil {
		t.Fatalf("InsertSuppression: %v", err)
	}

	msg := "X-Atmos-Category: mfa-otp\r\n" + minimalRFC5322(rig.domain)
	outcomes, err := rig.h.AcceptWithOutcomes(t.Context(), member, "alice@"+rig.domain,
		[]string{recipient}, []byte(msg))
	if err != nil {
		t.Fatalf("mfa-otp send to suppressed recipient = %v, want acceptance", err)
	}
	if len(outcomes) != 1 {
		t.Fatalf("outcomes = %d, want 1", len(outcomes))
	}
	if err := outcomes[0].Err; failEnqueue {
		if err == nil || !strings.Contains(err.Error(), "spool write") {
			t.Fatalf("recipient error = %v, want spool write error", err)
		}
	} else if err != nil {
		t.Fatalf("recipient error = %v, want acceptance", err)
	}
	profile, err := rig.store.GetSentinelProfile(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("GetSentinelProfile: %v", err)
	}
	if profile.WindowSuppressionBypasses != wantBypasses || profile.WindowSends != 1 {
		t.Errorf("window has %d bypasses and %d attempted sends, want %d and 1",
			profile.WindowSuppressionBypasses, profile.WindowSends, wantBypasses)
	}
}

func TestPDSSubmissionCountsOnlyAcceptedTransactionalBypasses(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	rig.h.sentinel = sentinel.New(rig.store, sentinel.Config{Enabled: true}, nil)
	member := lookupAuthMember(t, rig)
	recipients := []string{"blocked@example.test", "deferred@example.test", "sent@example.test", "sent@other.example"}
	for _, recipient := range recipients {
		if err := rig.store.InsertSuppression(t.Context(), rig.did, recipient, relaystore.SuppressionSourceUnsubscribePost); err != nil {
			t.Fatal(err)
		}
	}
	q := relay.NewQueue(nil, relay.QueueConfig{
		ReleaseAuthorizer: func(_ context.Context, entry *relay.QueueEntry) error {
			switch entry.To.Email {
			case recipients[0]:
				return &relay.ReleaseAuthorizationError{Reason: "domain_control_invalid"}
			case recipients[1]:
				return &relay.ReleaseAuthorizationError{Temporary: true, Reason: "domain_control_unavailable"}
			default:
				return nil
			}
		},
	})
	deliver := func(ctx context.Context, entry *relay.QueueEntry) relay.DeliveryResult {
		return q.DeliverInboxLocalPDS(ctx, entry, func(_ context.Context, entry *relay.QueueEntry) (relay.DeliveryResult, bool) {
			if entry.To.Email == recipients[0] || entry.To.Email == recipients[1] {
				t.Errorf("recipient %q reached delivery without authorization", entry.To.Email)
			}
			return relay.DeliveryResult{Status: "sent"}, true
		})
	}
	msg := "X-Atmos-Category: mfa-otp\r\n" + minimalRFC5322(rig.domain)
	results, err := rig.h.acceptPDSWithOutcomes(t.Context(), member, "alice@"+rig.domain, recipients, []byte(msg), deliver)
	if err != nil || len(results) != 4 || results[0].Status != relay.DeliveryStatusAuthorizationBlocked ||
		results[1].Status != relay.DeliveryStatusAuthorizationDeferred || results[2].Status != "sent" || results[3].Status != "sent" {
		t.Fatalf("results = %+v, %v, want blocked, deferred and two sent", results, err)
	}
	profile, err := rig.store.GetSentinelProfile(t.Context(), rig.did)
	if err != nil || profile.WindowSuppressionBypasses != 2 || profile.WindowSends != 4 {
		t.Fatalf("profile = %+v, %v, want two bypasses and four attempted sends", profile, err)
	}
}

func TestAcceptWithOutcomes_TransactionalCannotBypassComplaintSuppression(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])
	const recipient = "bob@example.test"
	if err := rig.store.InsertSuppression(t.Context(), rig.did, recipient, "complaint"); err != nil {
		t.Fatalf("InsertSuppression: %v", err)
	}
	_, err = rig.h.AcceptWithOutcomes(t.Context(), member, "alice@"+rig.domain,
		[]string{recipient}, []byte("X-Atmos-Category: mfa-otp\r\n"+minimalRFC5322(rig.domain)))
	if err == nil {
		t.Fatal("mfa-otp send bypassed complaint suppression")
	}
}

func TestAcceptWithOutcomes_TransactionalCannotBypassUnknownSource(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatal(err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])
	const recipient = "legacy@example.test"
	if err := rig.store.InsertSuppression(t.Context(), rig.did, recipient, "legacy-unknown"); err != nil {
		t.Fatal(err)
	}
	_, err = rig.h.AcceptWithOutcomes(t.Context(), member, "alice@"+rig.domain,
		[]string{recipient}, []byte("X-Atmos-Category: mfa-otp\r\n"+minimalRFC5322(rig.domain)))
	if err == nil {
		t.Fatal("mfa-otp send bypassed a legacy suppression with unknown source")
	}
}

func TestAcceptWithOutcomes_CategoryClaimIsRecorded(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)

	mwd, err := rig.h.Lookup(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	member := buildSendAuthMember(mwd, &mwd.Domains[0])

	for _, tc := range []struct {
		name, header, recipient, want string
	}{
		{"tagged mfa-otp", "X-Atmos-Category: mfa-otp\r\n", "otp@example.test", "mfa-otp"},
		{"tagged bulk", "X-Atmos-Category: Bulk\r\n", "bulk@example.test", "bulk"},
		{"untagged", "", "plain@example.test", ""},
		{"unrecognized", "X-Atmos-Category: newsletter\r\n", "novel@example.test", ""},
	} {
		msg := tc.header + minimalRFC5322(rig.domain)
		if _, err := rig.h.AcceptWithOutcomes(t.Context(), member, "alice@"+rig.domain,
			[]string{tc.recipient}, []byte(msg)); err != nil {
			t.Fatalf("%s: AcceptWithOutcomes: %v", tc.name, err)
		}
	}

	rows, err := rig.store.ListSentEmailsForMember(t.Context(), rig.did, relaystore.SentEmailsFilter{}, 10, 0)
	if err != nil {
		t.Fatalf("ListSentEmailsForMember: %v", err)
	}
	got := map[string]string{}
	for _, r := range rows {
		got[r.ToAddr] = r.Category
	}
	want := map[string]string{
		"otp@example.test":   "mfa-otp",
		"bulk@example.test":  "bulk",
		"plain@example.test": "",
		"novel@example.test": "",
	}
	for to, cat := range want {
		if g, ok := got[to]; !ok {
			t.Errorf("no messages row for %s", to)
		} else if g != cat {
			t.Errorf("messages.category for %s = %q, want %q", to, g, cat)
		}
	}
}
