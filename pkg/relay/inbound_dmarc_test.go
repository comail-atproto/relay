// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/comail-atproto/comail-relay/pkg/relay/dmarc"
)

// dmarcReportInlineCRLF is the inline DMARC fixture with CRLF line endings —
// the shape a message actually has after arriving over SMTP (the wire protocol
// is CRLF). The raw `dmarcReportInline` const uses bare-LF (Go backtick
// literal), which the SMTP-smuggling guard (chainlink #1372) correctly rejects;
// real inbound mail never reaches processOperator with bare-LF, so the tests
// feed the realistic CRLF form.
var dmarcReportInlineCRLF = []byte(strings.ReplaceAll(dmarcReportInline, "\n", "\r\n"))

// dmarcInboundLogger is an InboundLogger that also implements the optional
// InboundLoggerWithID extension — the DMARC path uses this to capture the
// row ID for the handler. Plain LogInbound is still satisfied for the
// non-DMARC code paths.
type dmarcInboundLogger struct {
	mu      sync.Mutex
	entries []InboundLogEntry
	nextID  int64
}

func (l *dmarcInboundLogger) LogInbound(_ context.Context, e InboundLogEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, e)
}

func (l *dmarcInboundLogger) LogInboundReturningID(_ context.Context, e InboundLogEntry) (int64, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.nextID++
	l.entries = append(l.entries, e)
	return l.nextID, true
}

func (l *dmarcInboundLogger) get() []InboundLogEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]InboundLogEntry, len(l.entries))
	copy(out, l.entries)
	return out
}

// dmarcReportInline is a small DMARC aggregate report wrapped in an
// RFC 5322 message body (Content-Type: application/xml) — the same shape
// some smaller reporters use when they inline XML rather than zipping it.
const dmarcReportInline = `From: noreply-dmarc-support@google.com
To: postmaster@atmos.email
Subject: Report domain: example.com Submitter: google.com Report-ID: <example-report-77777>
Content-Type: application/xml

<?xml version="1.0" encoding="UTF-8" ?>
<feedback>
  <report_metadata>
    <org_name>google.com</org_name>
    <email>noreply-dmarc-support@google.com</email>
    <report_id>example-report-77777</report_id>
    <date_range>
      <begin>1700000000</begin>
      <end>1700086400</end>
    </date_range>
  </report_metadata>
  <policy_published>
    <domain>example.com</domain>
    <adkim>r</adkim>
    <aspf>r</aspf>
    <p>none</p>
    <pct>100</pct>
  </policy_published>
  <record>
    <row>
      <source_ip>203.0.113.10</source_ip>
      <count>3</count>
      <policy_evaluated>
        <disposition>none</disposition>
        <dkim>pass</dkim>
        <spf>pass</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>example.com</header_from>
    </identifiers>
    <auth_results>
      <dkim>
        <domain>example.com</domain>
        <selector>s1</selector>
        <result>pass</result>
      </dkim>
      <spf>
        <domain>example.com</domain>
        <scope>mfrom</scope>
        <result>pass</result>
      </spf>
    </auth_results>
  </record>
</feedback>
`

// stubForwarder records every Forward call so we can verify operator
// forwarding still happens on the DMARC path.
type stubForwarder struct {
	mu    sync.Mutex
	calls int
}

func (f *stubForwarder) Forward(_ context.Context, _ string, _ string, _ []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return nil
}

func (f *stubForwarder) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// TestInbound_DMARC_HandlerInvokedAndForwards confirms:
//   - The handler fires exactly once with the parsed report.
//   - The inbound row is classified as dmarc-aggregate.
//   - Operator forwarding still happens (DMARC detection augments the
//     operator path, never replaces it).
func TestInbound_DMARC_HandlerInvokedAndForwards(t *testing.T) {
	var (
		mu     sync.Mutex
		calls  int
		gotRpt *dmarc.AggregateReport
		gotID  int64
	)
	handler := func(_ context.Context, inboundID int64, r *dmarc.AggregateReport) error {
		mu.Lock()
		defer mu.Unlock()
		calls++
		gotRpt = r
		gotID = inboundID
		return nil
	}

	fwd := &stubForwarder{}
	logger := &dmarcInboundLogger{}

	srv := &InboundServer{
		domain:            "atmos.email",
		forwarder:         fwd,
		operatorForwardTo: "ops@example.org",
	}
	srv.SetInboundLogger(logger)
	reportBytes := authenticatedDMARCFixture(t, srv)
	srv.SetDMARCHandler(handler)

	sess := newTestInboundSession(t, srv, "noreply-dmarc-support@google.com")
	draft := sess.processOperator("postmaster@atmos.email", reportBytes)
	// The standard log path runs after processOperator. The DMARC handler
	// path writes its own row eagerly and signals "don't double-write" via
	// the draft. Either way, exactly one row must land in the logger.
	sess.writeInboundLog("postmaster@atmos.email", reportBytes, draft)

	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("handler called %d times, want 1", calls)
	}
	if gotRpt == nil {
		t.Fatal("handler received nil report")
	}
	if gotRpt.ReportMetadata.OrgName != "google.com" {
		t.Errorf("report org = %q, want google.com", gotRpt.ReportMetadata.OrgName)
	}
	if gotRpt.PolicyPublished.Domain != "example.com" {
		t.Errorf("report domain = %q, want example.com", gotRpt.PolicyPublished.Domain)
	}
	if gotID == 0 {
		t.Errorf("handler inbound_id = 0, want non-zero (logger returned an ID)")
	}

	if fwd.count() != 1 {
		t.Errorf("forwarder calls = %d, want 1 (operator forwarding must still run)", fwd.count())
	}

	entries := logger.get()
	if len(entries) != 1 {
		t.Fatalf("log entries = %d, want 1", len(entries))
	}
	if entries[0].Classification != "dmarc-aggregate" {
		t.Errorf("classification = %q, want dmarc-aggregate", entries[0].Classification)
	}
}

// TestInbound_DMARC_NoHandlerStillClassifies confirms a missing handler
// is a no-op (no panic) and the row is still classified as dmarc-aggregate.
func TestInbound_DMARC_NoHandlerStillClassifies(t *testing.T) {
	fwd := &stubForwarder{}
	logger := &dmarcInboundLogger{}

	srv := &InboundServer{
		domain:            "atmos.email",
		forwarder:         fwd,
		operatorForwardTo: "ops@example.org",
	}
	srv.SetInboundLogger(logger)
	reportBytes := authenticatedDMARCFixture(t, srv)
	// Deliberately no SetDMARCHandler call.

	sess := newTestInboundSession(t, srv, "noreply-dmarc-support@google.com")
	draft := sess.processOperator("postmaster@atmos.email", reportBytes)
	sess.writeInboundLog("postmaster@atmos.email", reportBytes, draft)

	entries := logger.get()
	if len(entries) != 1 {
		t.Fatalf("log entries = %d, want 1", len(entries))
	}
	if entries[0].Classification != "dmarc-aggregate" {
		t.Errorf("classification = %q, want dmarc-aggregate", entries[0].Classification)
	}
	if fwd.count() != 1 {
		t.Errorf("forwarder calls = %d, want 1", fwd.count())
	}
}

// TestInbound_DMARC_NonReportTakesOperatorPath confirms non-DMARC operator
// mail is unaffected: the DMARC handler is NOT invoked and the row is
// classified as the existing "operator" default.
func TestInbound_DMARC_NonReportTakesOperatorPath(t *testing.T) {
	called := false
	handler := func(_ context.Context, _ int64, _ *dmarc.AggregateReport) error {
		called = true
		return nil
	}

	fwd := &stubForwarder{}
	logger := &dmarcInboundLogger{}

	srv := &InboundServer{
		domain:            "atmos.email",
		forwarder:         fwd,
		operatorForwardTo: "ops@example.org",
	}
	srv.SetInboundLogger(logger)
	reportBytes := authenticatedDMARCFixture(t, srv)
	srv.SetDMARCHandler(handler)

	_ = reportBytes
	plainOperatorMail := []byte("From: someone@example.com\r\n" +
		"To: postmaster@atmos.email\r\n" +
		"Subject: please look at this\r\n" +
		"\r\n" +
		"Hi there, your relay rejected my mail.\r\n")

	sess := newTestInboundSession(t, srv, "someone@example.com")
	draft := sess.processOperator("postmaster@atmos.email", plainOperatorMail)
	sess.writeInboundLog("postmaster@atmos.email", plainOperatorMail, draft)

	if called {
		t.Error("DMARC handler invoked on non-DMARC operator mail")
	}
	entries := logger.get()
	if len(entries) != 1 {
		t.Fatalf("log entries = %d, want 1", len(entries))
	}
	if entries[0].Classification != "operator" {
		t.Errorf("classification = %q, want operator", entries[0].Classification)
	}
	if fwd.count() != 1 {
		t.Errorf("forwarder calls = %d, want 1", fwd.count())
	}
}

// TestInbound_DMARC_HandlerErrorDoesNotBreakForward confirms a handler
// returning an error is logged but does NOT prevent operator forwarding
// or reject the SMTP delivery (returning an SMTP error here would force
// reporters to retry — they don't, and we'd lose the report).
func TestInbound_DMARC_HandlerErrorDoesNotBreakForward(t *testing.T) {
	handler := func(_ context.Context, _ int64, _ *dmarc.AggregateReport) error {
		return context.DeadlineExceeded // arbitrary non-nil error
	}

	fwd := &stubForwarder{}
	logger := &dmarcInboundLogger{}

	srv := &InboundServer{
		domain:            "atmos.email",
		forwarder:         fwd,
		operatorForwardTo: "ops@example.org",
	}
	srv.SetInboundLogger(logger)
	reportBytes := authenticatedDMARCFixture(t, srv)
	srv.SetDMARCHandler(handler)

	sess := newTestInboundSession(t, srv, "noreply-dmarc-support@google.com")
	draft := sess.processOperator("postmaster@atmos.email", reportBytes)
	sess.writeInboundLog("postmaster@atmos.email", reportBytes, draft)

	if fwd.count() != 1 {
		t.Errorf("forwarder calls = %d, want 1 (handler error must not block forwarding)", fwd.count())
	}
	entries := logger.get()
	if len(entries) != 1 {
		t.Fatalf("log entries = %d, want 1", len(entries))
	}
	if entries[0].Classification != "dmarc-aggregate" {
		t.Errorf("classification = %q, want dmarc-aggregate", entries[0].Classification)
	}
}

func authenticatedDMARCFixture(t *testing.T, srv *InboundServer) []byte {
	t.Helper()
	keys, err := GenerateDKIMKeys("report")
	if err != nil {
		t.Fatal(err)
	}
	srv.SetDMARCReportVerifier(&DMARCReportVerifier{TrustedDomains: []string{"google.com"}, LookupTXT: func(_ context.Context, name string) ([]string, error) {
		if strings.HasPrefix(name, keys.RSASelectorName()+".") {
			return []string{keys.RSADNSRecord()}, nil
		}
		return []string{keys.EdDNSRecord()}, nil
	}})
	data, err := NewDKIMSigner(keys, "google.com").Sign(strings.NewReader(string(dmarcReportInlineCRLF)))
	if err != nil {
		t.Fatal(err)
	}
	return data
}
