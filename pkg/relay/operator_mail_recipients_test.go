// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relay/dmarc"
)

func TestOperatorMailRecipients(t *testing.T) {
	for _, tc := range []struct {
		name       string
		recipients OperatorMailRecipients
		mailbox    string
		want       string
	}{
		{"legacy fallback", nil, "dmarc", "operator@example.org"},
		{"configured", OperatorMailRecipients{"dmarc": "reports@example.org"}, "dmarc", "reports@example.org"},
		{"unconfigured category", OperatorMailRecipients{"dmarc": "reports@example.org"}, "abuse", "operator@example.org"},
		{"explicitly disabled", OperatorMailRecipients{"dmarc": ""}, "dmarc", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.recipients.Recipient(tc.mailbox, "operator@example.org"); got != tc.want {
				t.Fatalf("recipient = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestInbound_OperatorMailRecipients(t *testing.T) {
	for _, mailbox := range []string{"postmaster", "abuse", "dmarc", "tls-reports"} {
		t.Run(mailbox, func(t *testing.T) {
			forwarder := &recordingForwarder{}
			server := &InboundServer{domain: "atmos.email"}
			server.SetOperatorForwarding(forwarder, "fallback@example.org")
			server.SetOperatorMailRecipients(OperatorMailRecipients{mailbox: mailbox + "@example.org"})
			session := newTestInboundSession(t, server, "sender@example.net")
			draft := session.processOperator(mailbox+"@atmos.email", []byte("Subject: operator message\r\n\r\nbody\r\n"))
			call := forwarder.lastCall()
			if draft.disposition != "forwarded" || call == nil || call.to != mailbox+"@example.org" {
				t.Fatalf("mailbox %s: disposition %q, forward %+v", mailbox, draft.disposition, call)
			}
		})
	}
}

func TestInbound_DMARCRecipientPreservesIngestion(t *testing.T) {
	forwarder := &recordingForwarder{}
	server := &InboundServer{domain: "atmos.email"}
	server.SetOperatorForwarding(forwarder, "fallback@example.org")
	server.SetOperatorMailRecipients(OperatorMailRecipients{"postmaster": "postmaster@example.org", "dmarc": "reports@example.org"})
	called := false
	server.SetDMARCHandler(func(_ context.Context, _ int64, _ *dmarc.AggregateReport) error {
		called = true
		return nil
	})
	message := authenticatedDMARCFixture(t, server)
	session := newTestInboundSession(t, server, "noreply-dmarc-support@google.com")
	draft := session.processOperator("postmaster@atmos.email", message)
	call := forwarder.lastCall()
	if !called || draft.classification != "dmarc-aggregate" || call == nil || call.to != "reports@example.org" {
		t.Fatalf("handler %t, classification %q, forward %+v", called, draft.classification, call)
	}
}
