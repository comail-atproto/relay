// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// Tests for FBL authenticity gate.
//
// Attack scenario pinned here:
//   An attacker crafts a valid multipart/report ARF message with
//   X-Atmos-Member-Did: <victimDID> in the embedded Part-3 message/rfc822.
//   They POST it to fbl@atmos.email (port 25, unauthenticated).
//   Without an authenticity gate, processFBL attributes the complaint to
//   the victim and calls onComplaint → RecordComplaint → Sentinel
//   complaint_surge → auto-suspend.
//
// These tests verify that:
//   (a) A forged FBL (no DKIM on the embedded original) does NOT call
//       onComplaint when an FBLVerifier is configured.
//   (b) A valid FBL (embedded original carries a valid relay DKIM signature)
//       DOES call onComplaint as before.
//   (c) Missing verifiers and invalid source policies fail attribution closed.
//   (d) IP allowlist: when fblAllowedCIDRs is configured, a message from an
//       IP not in the list does NOT call onComplaint; one from a listed IP does.

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/internal/relay/arf"
	"github.com/emersion/go-msgauth/dkim"
)

type testFBLProcessor struct {
	mu           sync.Mutex
	seen         map[string]bool
	senderDomain string
}

func (c *testFBLProcessor) ProcessFBLReport(_ context.Context, memberDID, senderDomain, messageID, originalRecipient, recipientHash, feedbackType, _ string) (bool, bool, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = make(map[string]bool)
	}
	key := memberDID + "|" + messageID
	if c.seen[key] {
		return false, false, false, nil
	}
	c.seen[key] = true
	c.senderDomain = senderDomain
	return true, false, false, nil
}

// buildSignedFBL constructs a full ARF FBL message where the embedded
// Part-3 message/rfc822 is DKIM-signed with the provided signer.
func buildSignedFBL(t *testing.T, memberDID, signerDomain string, signer *DKIMSigner) []byte {
	return buildSignedFBLWithDuplicateCritical(t, memberDID, signerDomain, signer, false)
}

func buildSignedFBLWithDuplicateCritical(t *testing.T, memberDID, signerDomain string, signer *DKIMSigner, duplicate bool) []byte {
	t.Helper()

	inner := "From: sender@" + signerDomain + "\r\n" +
		"To: victim@gmail.com\r\n" +
		"Message-ID: <fbl-test@example.test>\r\n" +
		"Subject: test\r\n" +
		"X-Atmos-Member-Did: " + memberDID + "\r\n" +
		"\r\n" +
		"test body\r\n"
	if duplicate {
		inner = strings.Replace(inner, "X-Atmos-Member-Did: "+memberDID+"\r\n", "X-Atmos-Member-Did: "+memberDID+"\r\nX-Atmos-Member-Did: "+memberDID+"\r\n", 1)
	}

	signed, err := signer.Sign(strings.NewReader(inner))
	if err != nil {
		t.Fatalf("sign inner message: %v", err)
	}

	var fbl bytes.Buffer
	fbl.WriteString("From: feedback@gmail.com\r\n")
	fbl.WriteString("To: fbl@atmos.email\r\n")
	fbl.WriteString("Content-Type: multipart/report; report-type=feedback-report; boundary=\"FB\"\r\n")
	fbl.WriteString("\r\n")
	fbl.WriteString("--FB\r\n")
	fbl.WriteString("Content-Type: text/plain\r\n")
	fbl.WriteString("\r\nThis is an abuse report.\r\n")
	fbl.WriteString("--FB\r\n")
	fbl.WriteString("Content-Type: message/feedback-report\r\n")
	fbl.WriteString("\r\n")
	fbl.WriteString("Feedback-Type: abuse\r\n")
	fbl.WriteString("User-Agent: Gmail-Feedback-Loop/1.0\r\n")
	fbl.WriteString("Version: 1\r\n")
	fbl.WriteString("Reported-Domain: " + signerDomain + "\r\n")
	fbl.WriteString("Original-Rcpt-To: victim@gmail.com\r\n")
	fbl.WriteString("\r\n")
	fbl.WriteString("--FB\r\n")
	fbl.WriteString("Content-Type: message/rfc822\r\n")
	fbl.WriteString("\r\n")
	fbl.Write(signed)
	fbl.WriteString("\r\n")
	fbl.WriteString("--FB--\r\n")
	return fbl.Bytes()
}

// buildForgedFBL constructs an ARF FBL message with the given memberDID
// in the embedded Part-3 header but no DKIM signature (attacker's message).
func buildForgedFBL(memberDID string) []byte {
	inner := "From: sender@example.com\r\n" +
		"To: victim@gmail.com\r\n" +
		"Subject: test\r\n" +
		"X-Atmos-Member-Did: " + memberDID + "\r\n" +
		"\r\nbody\r\n"

	var fbl bytes.Buffer
	fbl.WriteString("From: feedback@gmail.com\r\n")
	fbl.WriteString("To: fbl@atmos.email\r\n")
	fbl.WriteString("Content-Type: multipart/report; report-type=feedback-report; boundary=\"FB\"\r\n")
	fbl.WriteString("\r\n")
	fbl.WriteString("--FB\r\n")
	fbl.WriteString("Content-Type: text/plain\r\n")
	fbl.WriteString("\r\nAbuse report.\r\n")
	fbl.WriteString("--FB\r\n")
	fbl.WriteString("Content-Type: message/feedback-report\r\n")
	fbl.WriteString("\r\n")
	fbl.WriteString("Feedback-Type: abuse\r\n")
	fbl.WriteString("User-Agent: Attacker/1.0\r\n")
	fbl.WriteString("Version: 1\r\n")
	fbl.WriteString("Reported-Domain: example.com\r\n")
	fbl.WriteString("\r\n")
	fbl.WriteString("--FB\r\n")
	fbl.WriteString("Content-Type: message/rfc822\r\n")
	fbl.WriteString("\r\n")
	fbl.WriteString(inner)
	fbl.WriteString("--FB--\r\n")
	return fbl.Bytes()
}

// makeFBLVerifier returns an FBLVerifier that checks for a valid DKIM
// signature with d=signerDomain using the provided DKIMKeys for in-memory
// verification (no DNS lookup needed).
func makeFBLVerifier(keys *DKIMKeys, signerDomain string) FBLVerifier {
	rsaRecord := keys.RSADNSRecord()
	edRecord := keys.EdDNSRecord()
	rsaSel := keys.RSASelectorName()
	edSel := keys.EdSelectorName()

	lookupTXT := func(domain string) ([]string, error) {
		switch domain {
		case rsaSel + "._domainkey." + signerDomain:
			return []string{rsaRecord}, nil
		case edSel + "._domainkey." + signerDomain:
			return []string{edRecord}, nil
		default:
			return nil, nil
		}
	}

	return func(originalMsgBytes []byte) bool {
		verifs, err := dkim.VerifyWithOptions(bytes.NewReader(originalMsgBytes), &dkim.VerifyOptions{
			LookupTXT: lookupTXT,
		})
		if err != nil && err != dkim.ErrTooManySignatures {
			return false
		}
		for _, v := range verifs {
			if v.Err == nil && strings.EqualFold(v.Domain, signerDomain) && fblTestDkimCoversIdentity(v.HeaderKeys) {
				return true
			}
		}
		return false
	}
}

func fblTestDkimCoversIdentity(keys []string) bool {
	covered := make(map[string]bool, len(keys))
	for _, key := range keys {
		covered[strings.ToLower(key)] = true
	}
	return covered["message-id"] && covered["x-atmos-member-did"]
}

// TestFBLAuth_ForgedNoDKIM_NotAttributed pins the core of C1:
// an attacker-crafted FBL message with no DKIM on the embedded original
// must NOT trigger onComplaint when an FBLVerifier is wired.
func TestFBLAuth_ForgedNoDKIM_NotAttributed(t *testing.T) {
	keys, err := GenerateDKIMKeys("atmos20260610")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys: %v", err)
	}

	const victimDID = "did:plc:victimAAAAAAAAAAAAAAAAA"

	var mu sync.Mutex
	var complaints []string

	srv := &InboundServer{domain: "atmos.email"}
	srv.onComplaint = func(_ context.Context, memberDID, _, _, _, _ string, _ time.Time) {
		mu.Lock()
		complaints = append(complaints, memberDID)
		mu.Unlock()
	}
	srv.memberByDID = func(_ context.Context, did string) bool { return did == victimDID }
	srv.fblVerifier = makeFBLVerifier(keys, "atmos.email")
	srv.SetFBLAllowedCIDRs([]string{"66.102.0.0/16"})
	srv.SetFBLReportProcessor(&testFBLProcessor{})

	sess := &inboundSession{server: srv, from: "feedback@gmail.com", remoteIP: "66.102.0.1"}

	forged := buildForgedFBL(victimDID)
	draft := sess.processFBL("fbl@atmos.email", forged)

	mu.Lock()
	defer mu.Unlock()

	if len(complaints) != 0 {
		t.Errorf("onComplaint called %d time(s) for forged FBL — C1 not fixed, Sentinel poisoning possible", len(complaints))
	}
	if draft.disposition != "unattributed" {
		t.Errorf("disposition = %q, want unattributed for forged FBL", draft.disposition)
	}
}

// TestFBLAuth_ValidDKIM_IsAttributed verifies that a genuine FBL —
// where the embedded original carries a valid relay DKIM signature —
// still fires onComplaint normally. We must not break legitimate attribution.
func TestFBLAuth_ValidDKIM_IsAttributed(t *testing.T) {
	keys, err := GenerateDKIMKeys("atmos20260610")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys: %v", err)
	}

	const victimDID = "did:plc:victimAAAAAAAAAAAAAAAAA"
	signer := NewDKIMSigner(keys, "atmos.email")

	var mu sync.Mutex
	var complaints []string

	srv := &InboundServer{domain: "atmos.email"}
	srv.onComplaint = func(_ context.Context, memberDID, _, _, _, _ string, _ time.Time) {
		mu.Lock()
		complaints = append(complaints, memberDID)
		mu.Unlock()
	}
	srv.memberByDID = func(_ context.Context, did string) bool { return did == victimDID }
	srv.fblVerifier = makeFBLVerifier(keys, "atmos.email")
	srv.SetFBLAllowedCIDRs([]string{"66.102.0.0/16"})
	processor := &testFBLProcessor{}
	srv.SetFBLReportProcessor(processor)

	sess := &inboundSession{server: srv, from: "feedback@gmail.com", remoteIP: "66.102.0.1"}

	validFBL := buildSignedFBL(t, victimDID, "atmos.email", signer)
	validFBL = bytes.Replace(validFBL, []byte("Reported-Domain: atmos.email"), []byte("Reported-Domain: other.example.test"), 1)
	draft := sess.processFBL("fbl@atmos.email", validFBL)
	if processor.senderDomain != "atmos.email" {
		t.Errorf("complaint domain = %q, want signed From domain", processor.senderDomain)
	}

	mu.Lock()
	defer mu.Unlock()

	if len(complaints) != 1 {
		t.Errorf("onComplaint called %d time(s), want 1 for valid DKIM FBL", len(complaints))
	}
	if draft.disposition != "processed" {
		t.Errorf("disposition = %q, want %q for valid FBL", draft.disposition, "processed")
	}
}

func TestFBLAuth_ReplayedOriginalMovesReputationOnce(t *testing.T) {
	keys, err := GenerateDKIMKeys("atmos20260610")
	if err != nil {
		t.Fatal(err)
	}
	const memberDID = "did:plc:fblreplayAAAAAAAAAAAA"
	srv := &InboundServer{domain: "atmos.email"}
	srv.memberByDID = func(_ context.Context, did string) bool { return did == memberDID }
	srv.fblVerifier = makeFBLVerifier(keys, "atmos.email")
	srv.SetFBLAllowedCIDRs([]string{"66.102.0.0/16"})
	srv.SetFBLReportProcessor(&testFBLProcessor{})
	complaints := 0
	srv.onComplaint = func(context.Context, string, string, string, string, string, time.Time) { complaints++ }
	sess := &inboundSession{server: srv, from: "feedback@gmail.com", remoteIP: "66.102.0.1"}
	report := buildSignedFBL(t, memberDID, "atmos.email", NewDKIMSigner(keys, "atmos.email"))
	variant := bytes.ReplaceAll(report, []byte(`boundary="FB"`), []byte(`boundary="changed"`))
	variant = bytes.ReplaceAll(variant, []byte("--FB"), []byte("--changed"))
	variant = bytes.Replace(variant, []byte("From: feedback@gmail.com\r\n"), []byte("From: feedback@gmail.com\r\nMessage-ID: <outer-variant@example.test>\r\n"), 1)
	for _, attempt := range [][]byte{report, variant, report} {
		sess.processFBL("fbl@atmos.email", attempt)
	}
	if complaints != 1 {
		t.Fatalf("replayed signed original changed reputation %d times, want 1", complaints)
	}
}

func TestFBLAuth_NonComplaintDoesNotConsumeLaterAbuse(t *testing.T) {
	keys, err := GenerateDKIMKeys("atmos20260610")
	if err != nil {
		t.Fatal(err)
	}
	const memberDID = "did:plc:notspamAAAAAAAAAAAA"
	srv := &InboundServer{domain: "atmos.email"}
	srv.memberByDID = func(_ context.Context, did string) bool { return did == memberDID }
	srv.fblVerifier = makeFBLVerifier(keys, "atmos.email")
	srv.SetFBLAllowedCIDRs([]string{"66.102.0.0/16"})
	processor := &testFBLProcessor{}
	srv.SetFBLReportProcessor(processor)
	complaints := 0
	srv.onComplaint = func(context.Context, string, string, string, string, string, time.Time) { complaints++ }
	sess := &inboundSession{server: srv, from: "feedback@gmail.com", remoteIP: "66.102.0.1"}
	abuse := buildSignedFBL(t, memberDID, "atmos.email", NewDKIMSigner(keys, "atmos.email"))
	notSpam := bytes.Replace(abuse, []byte("Feedback-Type: abuse"), []byte("Feedback-Type: not-spam"), 1)
	ignored := sess.processFBL("fbl@atmos.email", notSpam)
	processed := sess.processFBL("fbl@atmos.email", abuse)
	if ignored.disposition != "ignored" || processed.disposition != "processed" || complaints != 1 {
		t.Fatalf("not-spam then abuse: dispositions=%q,%q complaints=%d; want ignored,processed,1", ignored.disposition, processed.disposition, complaints)
	}
	processor.mu.Lock()
	defer processor.mu.Unlock()
	if len(processor.seen) != 1 {
		t.Fatalf("processor claims=%d, want one abuse claim", len(processor.seen))
	}
}

func TestFBLAuth_RejectsDKIMValidDuplicateAttributionHeaders(t *testing.T) {
	keys, err := GenerateDKIMKeys("atmos20260610")
	if err != nil {
		t.Fatal(err)
	}
	const memberDID = "did:plc:duplicatedidAAAAAAAAAA"
	verifier := makeFBLVerifier(keys, "atmos.email")
	reportBytes := buildSignedFBLWithDuplicateCritical(t, memberDID, "atmos.email", NewDKIMSigner(keys, "atmos.email"), true)
	report, err := arf.Parse(reportBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !verifier(report.OriginalRaw) {
		t.Fatal("fixture original is not cryptographically DKIM-valid")
	}
	srv := &InboundServer{domain: "atmos.email"}
	srv.memberByDID = func(_ context.Context, did string) bool { return did == memberDID }
	srv.fblVerifier = verifier
	srv.SetFBLAllowedCIDRs([]string{"66.102.0.0/16"})
	srv.SetFBLReportProcessor(&testFBLProcessor{})
	complaints := 0
	srv.onComplaint = func(context.Context, string, string, string, string, string, time.Time) { complaints++ }
	draft := (&inboundSession{server: srv, from: "feedback@gmail.com", remoteIP: "66.102.0.1"}).processFBL("fbl@atmos.email", reportBytes)
	if complaints != 0 || draft.disposition != "unattributed" {
		t.Fatalf("duplicate signed attribution headers: complaints=%d disposition=%q", complaints, draft.disposition)
	}
}

func TestFBLAuth_ValidDKIMWithoutSourcePolicyIsAttributed(t *testing.T) {
	keys, err := GenerateDKIMKeys("atmos20260610")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys: %v", err)
	}
	const memberDID = "did:plc:sourcepolicyAAAAAAAAAAAA"
	srv := &InboundServer{domain: "atmos.email", fblReportProcessor: &testFBLProcessor{}}
	srv.fblVerifier = makeFBLVerifier(keys, "atmos.email")
	srv.memberByDID = func(_ context.Context, did string) bool { return did == memberDID }
	var complaints int
	srv.onComplaint = func(context.Context, string, string, string, string, string, time.Time) { complaints++ }

	sess := &inboundSession{server: srv, from: "feedback@gmail.com", remoteIP: "66.102.0.1"}
	draft := sess.processFBL("fbl@atmos.email", buildSignedFBL(t, memberDID, "atmos.email", NewDKIMSigner(keys, "atmos.email")))
	if complaints != 1 || draft.disposition != "processed" {
		t.Fatalf("DKIM-only default lost attribution: complaints=%d disposition=%q", complaints, draft.disposition)
	}
}

func TestSetFBLAllowedCIDRs_InvalidPolicyFailsClosed(t *testing.T) {
	srv := &InboundServer{}
	if srv.SetFBLAllowedCIDRs([]string{"209.85.0.0/16", "not-a-cidr"}) {
		t.Fatal("invalid mixed source policy reported enabled")
	}
	if len(srv.fblAllowedCIDRs) != 0 {
		t.Fatalf("invalid policy retained %d parsed CIDR(s)", len(srv.fblAllowedCIDRs))
	}
}

// Missing original-message verification must leave SMTP delivery accepted
// while withholding complaint attribution.
func TestFBLAuth_NoVerifier_FailsClosed(t *testing.T) {
	const victimDID = "did:plc:aaaaaaaabbbbbbbbcccccccc"

	var mu sync.Mutex
	var complaints []string

	srv := &InboundServer{domain: "atmos.email"}
	srv.onComplaint = func(_ context.Context, memberDID, _, _, _, _ string, _ time.Time) {
		mu.Lock()
		complaints = append(complaints, memberDID)
		mu.Unlock()
	}
	srv.memberByDID = func(_ context.Context, did string) bool { return did == victimDID }
	// A nil verifier fails closed for attribution.

	sess := &inboundSession{server: srv, from: "feedback@gmail.com", remoteIP: "209.85.128.1"}

	draft := sess.processFBL("fbl@atmos.email", []byte(gmailFBLFixture))

	mu.Lock()
	defer mu.Unlock()

	if len(complaints) != 0 {
		t.Errorf("onComplaint called %d time(s) without a verifier, want 0", len(complaints))
	}
	if draft.disposition == "processed" {
		t.Errorf("disposition = %q, want accepted log-only result", draft.disposition)
	}
}

// TestFBLAuth_IPAllowlist_BlockedIP verifies that when an IP allowlist is
// configured, a source IP not in the list does NOT trigger onComplaint.
func TestFBLAuth_IPAllowlist_BlockedIP(t *testing.T) {
	const victimDID = "did:plc:aaaaaaaabbbbbbbbcccccccc"

	var mu sync.Mutex
	var complaints []string

	srv := &InboundServer{domain: "atmos.email"}
	srv.onComplaint = func(_ context.Context, memberDID, _, _, _, _ string, _ time.Time) {
		mu.Lock()
		complaints = append(complaints, memberDID)
		mu.Unlock()
	}
	srv.memberByDID = func(_ context.Context, did string) bool { return did == victimDID }
	srv.SetFBLAllowedCIDRs([]string{"209.85.0.0/16"})
	srv.fblVerifier = func([]byte) bool { return true }

	sess := &inboundSession{server: srv, from: "feedback@evil.example", remoteIP: "1.2.3.4"}

	draft := sess.processFBL("fbl@atmos.email", []byte(gmailFBLFixture))

	mu.Lock()
	defer mu.Unlock()

	if len(complaints) != 0 {
		t.Errorf("IP allowlist: onComplaint fired from non-listed IP — allowlist not enforced")
	}
	if draft.disposition != "unattributed" {
		t.Errorf("IP allowlist: disposition = %q, want unattributed for blocked IP", draft.disposition)
	}
}

// TestFBLAuth_IPAllowlist_AllowedIP verifies that when an IP allowlist is
// configured, a source IP IN the list still triggers onComplaint normally.
func TestFBLAuth_IPAllowlist_AllowedIP(t *testing.T) {
	keys, err := GenerateDKIMKeys("atmos20260610")
	if err != nil {
		t.Fatal(err)
	}
	const victimDID = "did:plc:aaaaaaaabbbbbbbbcccccccc"

	var mu sync.Mutex
	var complaints []string

	srv := &InboundServer{domain: "atmos.email"}
	srv.onComplaint = func(_ context.Context, memberDID, _, _, _, _ string, _ time.Time) {
		mu.Lock()
		complaints = append(complaints, memberDID)
		mu.Unlock()
	}
	srv.memberByDID = func(_ context.Context, did string) bool { return did == victimDID }
	srv.SetFBLAllowedCIDRs([]string{"209.85.0.0/16"})
	srv.fblVerifier = makeFBLVerifier(keys, "atmos.email")
	srv.SetFBLReportProcessor(&testFBLProcessor{})

	sess := &inboundSession{server: srv, from: "feedback@gmail.com", remoteIP: "209.85.128.1"}

	draft := sess.processFBL("fbl@atmos.email", buildSignedFBL(t, victimDID, "atmos.email", NewDKIMSigner(keys, "atmos.email")))

	mu.Lock()
	defer mu.Unlock()

	if len(complaints) != 1 {
		t.Errorf("IP allowlist: onComplaint called %d times, want 1 from allowed source", len(complaints))
	}
	if draft.disposition != "processed" {
		t.Errorf("IP allowlist: disposition = %q, want processed for authenticated report", draft.disposition)
	}
}

// TestFBLAuth_IPAllowlist_Empty_FailsClosed verifies that an empty
// allowlist accepts and logs but never attributes the report.
func TestFBLAuth_IPAllowlist_Empty_FailsClosed(t *testing.T) {
	const victimDID = "did:plc:aaaaaaaabbbbbbbbcccccccc"

	var mu sync.Mutex
	var complaints []string

	srv := &InboundServer{domain: "atmos.email"}
	srv.onComplaint = func(_ context.Context, memberDID, _, _, _, _ string, _ time.Time) {
		mu.Lock()
		complaints = append(complaints, memberDID)
		mu.Unlock()
	}
	srv.memberByDID = func(_ context.Context, did string) bool { return did == victimDID }
	// An empty source policy fails closed for attribution.

	sess := &inboundSession{server: srv, from: "feedback@gmail.com", remoteIP: "1.2.3.4"}

	draft := sess.processFBL("fbl@atmos.email", []byte(gmailFBLFixture))

	mu.Lock()
	defer mu.Unlock()

	if len(complaints) != 0 {
		t.Errorf("empty allowlist called onComplaint %d time(s), want 0", len(complaints))
	}
	if draft.disposition == "processed" {
		t.Errorf("empty allowlist disposition = %q, want log-only", draft.disposition)
	}
}
