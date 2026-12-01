// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relay"

	"github.com/emersion/go-smtp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestAcceptWithOutcomesRejectsExampleDomainBeforeQueueing(t *testing.T) {
	rig := newSendAPITestRig(t)
	rig.h.metrics = relay.NewMetrics(prometheus.NewRegistry())
	member := &relay.AuthMember{DID: rig.did, Domain: rig.domain}

	before := testutil.ToFloat64(rig.h.metrics.MessagesRejected.WithLabelValues("recipient_domain_nonmail"))
	outcomes, err := rig.h.AcceptWithOutcomes(
		t.Context(), member, "alice@"+rig.domain,
		[]string{"migrated@example.com"},
		[]byte("Subject: test\r\n\r\nbody\r\n"),
	)
	if err == nil {
		t.Fatal("AcceptWithOutcomes accepted example.com recipient")
	}
	if outcomes != nil {
		t.Errorf("outcomes = %#v, want nil", outcomes)
	}
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) {
		t.Fatalf("error type = %T, want *smtp.SMTPError", err)
	}
	if smtpErr.Code != 556 || smtpErr.EnhancedCode != (smtp.EnhancedCode{5, 1, 10}) {
		t.Errorf("SMTP response = %d %v, want 556 5.1.10", smtpErr.Code, smtpErr.EnhancedCode)
	}
	after := testutil.ToFloat64(rig.h.metrics.MessagesRejected.WithLabelValues("recipient_domain_nonmail"))
	if delta := after - before; delta != 1 {
		t.Errorf("recipient-domain rejection metric delta = %v, want 1", delta)
	}
}
