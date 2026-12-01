// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/emersion/go-smtp"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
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

// An unsubscribe must not block later user-initiated login messages.
func TestAcceptWithOutcomes_TransactionalStillBypassesSuppression(t *testing.T) {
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

	msg := "X-Atmos-Category: mfa-otp\r\n" + minimalRFC5322(rig.domain)
	outcomes, err := rig.h.AcceptWithOutcomes(t.Context(), member, "alice@"+rig.domain,
		[]string{recipient}, []byte(msg))
	if err != nil {
		t.Fatalf("mfa-otp send to suppressed recipient = %v, want acceptance", err)
	}
	if len(outcomes) != 1 {
		t.Fatalf("outcomes = %d, want 1", len(outcomes))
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
