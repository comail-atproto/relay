// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relay/dmarc"
)

func TestUnauthenticatedDMARCReportCannotReachTrustedHandler(t *testing.T) {
	srv := &InboundServer{domain: "atmos.email"}
	srv.SetDMARCReportVerifier(&DMARCReportVerifier{TrustedDomains: []string{"google.com"}})
	calls := 0
	srv.SetDMARCHandler(func(context.Context, int64, *dmarc.AggregateReport) error { calls++; return nil })
	sess := newTestInboundSession(t, srv, "attacker@untrusted.example")
	sess.remoteIP = "192.0.2.123"
	sess.processOperator("postmaster@atmos.email", dmarcReportInlineCRLF)
	if calls != 0 {
		t.Fatal("unsigned report from arbitrary sender reached the ingestion/alert handler as google.com")
	}
}
