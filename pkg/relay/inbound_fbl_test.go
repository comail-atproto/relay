// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeInboundSession gives us direct access to processFBL without
// standing up an SMTP listener. Exercises the classification branch and
// the handler path together.
func newTestInboundSession(t *testing.T, srv *InboundServer, fromAddr string) *inboundSession {
	t.Helper()
	return &inboundSession{server: srv, from: fromAddr}
}

func TestInbound_FBL_EmitsComplaint(t *testing.T) {
	var (
		mu  sync.Mutex
		got []complaintCall
	)
	handler := func(ctx context.Context, memberDID, senderDomain, recipientDomain, fbType, ua string, arrival time.Time) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, complaintCall{memberDID, senderDomain, recipientDomain, fbType, ua, arrival})
	}

	srv := &InboundServer{domain: "atmos.email"}
	srv.SetFBL(handler, func(ctx context.Context, did string) bool {
		return did == "did:plc:aaaaaaaabbbbbbbbcccccccc"
	})
	keys, err := GenerateDKIMKeys("test")
	if err != nil {
		t.Fatal(err)
	}
	srv.SetFBLAllowedCIDRs([]string{"66.102.0.0/16"})
	srv.SetFBLVerifier(makeFBLVerifier(keys, "example.com"))
	srv.SetFBLReportProcessor(&testFBLProcessor{})

	sess := newTestInboundSession(t, srv, "feedback@gmail.com")
	sess.remoteIP = "66.102.0.1"
	sess.processFBL("fbl@atmos.email", buildSignedFBL(t, "did:plc:aaaaaaaabbbbbbbbcccccccc", "example.com", NewDKIMSigner(keys, "example.com")))

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("want 1 complaint, got %d", len(got))
	}
	c := got[0]
	if c.memberDID != "did:plc:aaaaaaaabbbbbbbbcccccccc" {
		t.Errorf("member DID = %q", c.memberDID)
	}
	if c.feedbackType != "abuse" {
		t.Errorf("feedback-type = %q", c.feedbackType)
	}
	if c.senderDomain != "example.com" {
		t.Errorf("sender domain = %q", c.senderDomain)
	}
	if c.recipientDomain != "gmail.com" {
		t.Errorf("recipient domain = %q", c.recipientDomain)
	}
	if !strings.Contains(c.providerUA, "Gmail") {
		t.Errorf("provider UA = %q", c.providerUA)
	}
}

func TestInbound_FBL_RejectsUnknownMember(t *testing.T) {
	called := false
	handler := func(ctx context.Context, _, _, _, _, _ string, _ time.Time) { called = true }

	srv := &InboundServer{domain: "atmos.email"}
	// memberExists always returns false — the report names a DID we've
	// never issued. Could be a spoof, could be old data. Either way: drop.
	srv.SetFBL(handler, func(ctx context.Context, did string) bool { return false })

	sess := newTestInboundSession(t, srv, "feedback@gmail.com")
	sess.processFBL("fbl@atmos.email", []byte(gmailFBLFixture))

	if called {
		t.Error("onComplaint fired for unknown member — spoofing guard broken")
	}
}

func TestInbound_FBL_DropsUnattributed(t *testing.T) {
	// No X-Atmos-Member-Did in the original message — we can't attribute
	// this complaint. The handler must not fire.
	called := false
	srv := &InboundServer{domain: "atmos.email"}
	srv.SetFBL(
		func(context.Context, string, string, string, string, string, time.Time) { called = true },
		nil,
	)

	sess := newTestInboundSession(t, srv, "feedback@gmail.com")
	sess.processFBL("fbl@atmos.email", []byte(gmailFBLNoMemberHeader))

	if called {
		t.Error("onComplaint fired without a member DID")
	}
}

func TestInbound_FBL_IgnoresNonARFMail(t *testing.T) {
	called := false
	srv := &InboundServer{domain: "atmos.email"}
	srv.SetFBL(
		func(context.Context, string, string, string, string, string, time.Time) { called = true },
		nil,
	)

	sess := newTestInboundSession(t, srv, "someone@gmail.com")
	sess.processFBL("fbl@atmos.email", []byte("From: a@b\r\n\r\nplain message"))

	if called {
		t.Error("onComplaint fired on non-ARF message")
	}
}

func TestInbound_FBL_NoHandler_SilentlyAccepts(t *testing.T) {
	// If SetFBL was never called, processFBL must still parse and log
	// without panicking — operators see the report in the logs even when
	// the complaint pipeline isn't wired yet.
	srv := &InboundServer{domain: "atmos.email"}
	sess := newTestInboundSession(t, srv, "feedback@gmail.com")
	// Should not panic; no handler to invoke.
	sess.processFBL("fbl@atmos.email", []byte(gmailFBLFixture))
}

func TestClassifyRcpt_FBLAddress(t *testing.T) {
	srv := &InboundServer{domain: "atmos.email"}
	sess := newTestInboundSession(t, srv, "anyone@example.com")

	rcpt, err := sess.classifyRcpt("fbl@atmos.email")
	if err != nil {
		t.Fatalf("classify: %v", err)
	}
	if rcpt.class != rcptFBL {
		t.Errorf("class = %d, want rcptFBL (%d)", rcpt.class, rcptFBL)
	}
}

type complaintCall struct {
	memberDID       string
	senderDomain    string
	recipientDomain string
	feedbackType    string
	providerUA      string
	arrival         time.Time
}

// Inbound fixtures: same shape as the ARF tests but inlined here so the
// inbound test can run without importing the arf package.
const gmailFBLFixture = `From: feedback@gmail.com
To: fbl@atmos.email
Content-Type: multipart/report; report-type=feedback-report; boundary="B"

--B
Content-Type: text/plain

abuse report
--B
Content-Type: message/feedback-report

Feedback-Type: abuse
User-Agent: Gmail-Feedback-Loop/1.0
Version: 1
Original-Mail-From: bounces+abc@atmos.email
Original-Rcpt-To: complainer@gmail.com
Arrival-Date: Tue, 15 Apr 2026 10:23:45 -0700
Reported-Domain: example.com
Source-IP: 203.0.113.77

--B
Content-Type: message/rfc822

Message-Id: <out-99@atmos.email>
From: Sender <sender@example.com>
To: complainer@gmail.com
Subject: test
X-Atmos-Member-Did: did:plc:aaaaaaaabbbbbbbbcccccccc

test body

--B--
`

const gmailFBLNoMemberHeader = `From: feedback@gmail.com
To: fbl@atmos.email
Content-Type: multipart/report; report-type=feedback-report; boundary="B"

--B
Content-Type: text/plain

abuse report
--B
Content-Type: message/feedback-report

Feedback-Type: abuse
User-Agent: Gmail-Feedback-Loop/1.0
Version: 1
Reported-Domain: example.com

--B
Content-Type: message/rfc822

Message-Id: <out-100@atmos.email>
From: Sender <sender@example.com>
Subject: test

--B--
`
