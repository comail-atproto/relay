// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// captureOpMail is a test sink that records the last send attempt so
// individual tests can make targeted assertions about envelope, headers,
// and body.
type captureOpMail struct {
	lastCtx      OpMailContext
	lastEnvelope OpMailEnvelope
	lastData     []byte
	returnErr    error
}

func (c *captureOpMail) send(ctx OpMailContext, env OpMailEnvelope, data []byte) error {
	c.lastCtx = ctx
	c.lastEnvelope = env
	c.lastData = data
	return c.returnErr
}

func newTestOpMailer() (*OpMailer, *captureOpMail) {
	cap := &captureOpMail{}
	m := NewOpMailer(OpMailContext{RelayDomain: "atmos.email"}, nil, cap.send)
	return m, cap
}

// operator ping must use ops@<relay>, carry the DID/domain/email, and
// name the review URL verbatim so operators can click through.
func TestOpMailer_OperatorPingRendersAllFields(t *testing.T) {
	m, cap := newTestOpMailer()
	data := OperatorPingData{
		DID:          "did:plc:abcdefghijklmnopqrstuvwx",
		Domain:       "mail.example.com",
		ContactEmail: "alice@example.com",
		ReviewURL:    "https://relay.example.com:8080/ui/member/did:plc:abcdefghijklmnopqrstuvwx",
	}
	msgID, err := m.SendOperatorPing(OpMailContext{RelayDomain: "atmos.email"}, "ops-team@example.org", data)
	if err != nil {
		t.Fatalf("SendOperatorPing: %v", err)
	}
	if msgID == "" {
		t.Fatal("empty message id")
	}

	if cap.lastEnvelope.From != "ops@atmos.email" {
		t.Errorf("From envelope = %q, want ops@atmos.email", cap.lastEnvelope.From)
	}
	if cap.lastEnvelope.To != "ops-team@example.org" {
		t.Errorf("To envelope = %q, want ops-team@example.org", cap.lastEnvelope.To)
	}

	body := string(cap.lastData)
	wantSubstrings := []string{
		"From: ops@atmos.email\r\n",
		"To: ops-team@example.org\r\n",
		"Subject: New member pending: mail.example.com\r\n",
		"List-Unsubscribe: <mailto:unsubscribe@atmos.email>\r\n",
		"MIME-Version: 1.0\r\n",
		"X-Atmos-System-Mail: operator_ping\r\n",
		"Auto-Submitted: auto-generated\r\n",
		"DID:     did:plc:abcdefghijklmnopqrstuvwx",
		"Domain:  mail.example.com",
		"Email:   alice@example.com",
		"Review and approve at:",
		data.ReviewURL,
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(body, want) {
			t.Errorf("operator_ping body missing %q", want)
		}
	}
}

func TestOpMailer_OperatorPingShowsMissingContact(t *testing.T) {
	m, cap := newTestOpMailer()
	data := OperatorPingData{
		DID:          "did:plc:abcdefghijklmnopqrstuvwx",
		Domain:       "no-email.example",
		ContactEmail: "",
		ReviewURL:    "https://example/ui/member/x",
	}
	if _, err := m.SendOperatorPing(OpMailContext{RelayDomain: "atmos.email"}, "ops@example.org", data); err != nil {
		t.Fatalf("SendOperatorPing: %v", err)
	}
	body := string(cap.lastData)
	if !strings.Contains(body, "Email:   (not provided)") {
		t.Errorf("missing-email placeholder not rendered; body:\n%s", body)
	}
}

func TestOpMailer_OperatorPingRejectsEmptyRecipient(t *testing.T) {
	m, _ := newTestOpMailer()
	_, err := m.SendOperatorPing(OpMailContext{RelayDomain: "atmos.email"}, "", OperatorPingData{Domain: "x.example"})
	if err == nil {
		t.Fatal("expected error when recipient is empty")
	}
}

func TestOpMailer_MemberWelcomeRendersAllFields(t *testing.T) {
	m, cap := newTestOpMailer()
	data := MemberWelcomeData{Domain: "mail.example.com"}
	if _, err := m.SendMemberWelcome(OpMailContext{RelayDomain: "atmos.email"}, "alice@example.com", data); err != nil {
		t.Fatalf("SendMemberWelcome: %v", err)
	}

	if cap.lastEnvelope.From != "welcome@atmos.email" {
		t.Errorf("From envelope = %q, want welcome@atmos.email", cap.lastEnvelope.From)
	}
	if cap.lastEnvelope.To != "alice@example.com" {
		t.Errorf("To envelope = %q, want alice@example.com", cap.lastEnvelope.To)
	}

	body := string(cap.lastData)
	wantSubstrings := []string{
		"Subject: Welcome to comail: mail.example.com is approved\r\n",
		"From: welcome@atmos.email\r\n",
		"List-Unsubscribe: <mailto:unsubscribe@atmos.email>\r\n",
		"X-Atmos-System-Mail: member_welcome\r\n",
		"Your domain mail.example.com is approved and ready to send",
		"Your reputation is yours",
		"https://comail.at/account",
		"https://docs.comail.at/docs",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(body, want) {
			t.Errorf("member_welcome body missing %q", want)
		}
	}

	// Security gate: the welcome body must never contain the API key
	// prefix or a literal api-key string. Defense-in-depth: the template
	// doesn't reference these fields at all.
	forbidden := []string{"atmos_", "api_key"}
	for _, banned := range forbidden {
		if strings.Contains(body, banned) {
			t.Errorf("member_welcome body leaks credential-shaped text %q", banned)
		}
	}
}

func TestOpMailer_MemberWelcomeSkipsWithoutContact(t *testing.T) {
	m, cap := newTestOpMailer()
	_, err := m.SendMemberWelcome(OpMailContext{RelayDomain: "atmos.email"}, "", MemberWelcomeData{Domain: "x.example"})
	if !errors.Is(err, ErrNoContactEmail) {
		t.Errorf("err = %v, want ErrNoContactEmail", err)
	}
	if cap.lastData != nil {
		t.Error("send was invoked despite empty recipient")
	}
}

func TestOpMailer_KeyRegeneratedRenders(t *testing.T) {
	m, cap := newTestOpMailer()
	if _, err := m.SendKeyRegenerated(OpMailContext{RelayDomain: "atmos.email"}, "alice@example.com", KeyRegeneratedData{Domain: "mail.example.com"}); err != nil {
		t.Fatalf("SendKeyRegenerated: %v", err)
	}
	body := string(cap.lastData)
	wantSubstrings := []string{
		"Subject: Your comail API key was regenerated\r\n",
		"From: welcome@atmos.email\r\n",
		"X-Atmos-System-Mail: key_regenerated\r\n",
		"Your comail API key for mail.example.com was regenerated by an operator.",
		"If you didn't request this, contact your operator immediately.",
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(body, want) {
			t.Errorf("key_regenerated body missing %q", want)
		}
	}
}

func TestOpMailer_KeyRegeneratedSkipsWithoutContact(t *testing.T) {
	m, _ := newTestOpMailer()
	_, err := m.SendKeyRegenerated(OpMailContext{RelayDomain: "atmos.email"}, "", KeyRegeneratedData{Domain: "x.example"})
	if !errors.Is(err, ErrNoContactEmail) {
		t.Errorf("err = %v, want ErrNoContactEmail", err)
	}
}

// Wire format: every system mail must use CRLF line endings after the
// header/body boundary so receiving MTAs don't reject us for bare-LF.
func TestOpMailer_BodyUsesCRLF(t *testing.T) {
	m, cap := newTestOpMailer()
	if _, err := m.SendMemberWelcome(OpMailContext{RelayDomain: "atmos.email"}, "alice@example.com", MemberWelcomeData{Domain: "mail.example.com"}); err != nil {
		t.Fatalf("SendMemberWelcome: %v", err)
	}
	// Find the header/body boundary (blank line).
	idx := bytes.Index(cap.lastData, []byte("\r\n\r\n"))
	if idx < 0 {
		t.Fatal("no header/body boundary found — message is not RFC 5322 shaped")
	}
	body := cap.lastData[idx+4:]
	// Any bare LF in the body would indicate improper normalization.
	for i := 0; i < len(body); i++ {
		if body[i] == '\n' && (i == 0 || body[i-1] != '\r') {
			t.Fatalf("body contains bare LF at offset %d — SMTP wire format requires CRLF", i)
		}
	}
}

// Send errors must propagate so callers can log them; we don't swallow.
func TestOpMailer_PropagatesSendErrors(t *testing.T) {
	cap := &captureOpMail{returnErr: errors.New("mx down")}
	m := NewOpMailer(OpMailContext{RelayDomain: "atmos.email"}, nil, cap.send)
	_, err := m.SendOperatorPing(OpMailContext{RelayDomain: "atmos.email"}, "ops@example.org", OperatorPingData{Domain: "x.example"})
	if err == nil {
		t.Fatal("expected error when send returns non-nil")
	}
	if !strings.Contains(err.Error(), "mx down") {
		t.Errorf("err = %v, want it to wrap 'mx down'", err)
	}
}

// Empty relay domain must fail fast — without it, alignment and EHLO
// would be wrong and receivers would reject.
func TestOpMailer_EmptyRelayDomainRejected(t *testing.T) {
	cap := &captureOpMail{}
	m := NewOpMailer(OpMailContext{RelayDomain: ""}, nil, cap.send)
	_, err := m.SendOperatorPing(OpMailContext{RelayDomain: ""}, "ops@example.org", OperatorPingData{Domain: "x.example"})
	if err == nil {
		t.Fatal("expected error when relay domain is empty")
	}
}

func TestOpMailer_MetricsRecordedOnSend(t *testing.T) {
	metrics := NewMetrics(prometheus.NewRegistry())
	cap := &captureOpMail{}
	ctx := OpMailContext{RelayDomain: "atmos.email"}
	m := NewOpMailer(ctx, nil, cap.send, WithOpMailMetrics(metrics))

	_, err := m.SendMemberWelcome(ctx, "alice@example.com", MemberWelcomeData{Domain: "example.com"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	val := testutil.ToFloat64(metrics.OpMailSent.WithLabelValues("member_welcome"))
	if val != 1 {
		t.Errorf("OpMailSent(member_welcome) = %v, want 1", val)
	}
	val = testutil.ToFloat64(metrics.OpMailFailed.WithLabelValues("member_welcome"))
	if val != 0 {
		t.Errorf("OpMailFailed(member_welcome) = %v, want 0", val)
	}
}

// TestEmailVerification_Subject_MatchesPageCopy pins the subject so it
// stays aligned with the SignupVerifyPending / SignupCheckEmail copy
// that tells the user to "look for the email titled 'Verify your
// comail account.'" The legacy subject ("atmos.email — verify
// your contact email") didn't match what the page told users to scan
// their inbox for. P0 from the signup-flow UX audit.
func TestEmailVerification_Subject_MatchesPageCopy(t *testing.T) {
	m, cap := newTestOpMailer()
	_, err := m.SendEmailVerification(
		OpMailContext{RelayDomain: "atmos.email"},
		"alice@example.com",
		EmailVerificationData{
			Domain:    "mail.example.com",
			VerifyURL: "https://atmos.email/verify-email?token=t",
		},
	)
	if err != nil {
		t.Fatalf("SendEmailVerification: %v", err)
	}
	body := string(cap.lastData)
	want := "Subject: Verify your comail account\r\n"
	if !strings.Contains(body, want) {
		t.Errorf("subject mismatch: want %q in headers, body=\n%s", want, body)
	}
}

func TestOpMailer_MetricsRecordedOnFailure(t *testing.T) {
	metrics := NewMetrics(prometheus.NewRegistry())
	cap := &captureOpMail{returnErr: errors.New("mx down")}
	ctx := OpMailContext{RelayDomain: "atmos.email"}
	m := NewOpMailer(ctx, nil, cap.send, WithOpMailMetrics(metrics))

	_, err := m.SendMemberWelcome(ctx, "alice@example.com", MemberWelcomeData{Domain: "example.com"})
	if err == nil {
		t.Fatal("expected error")
	}

	val := testutil.ToFloat64(metrics.OpMailFailed.WithLabelValues("member_welcome"))
	if val != 1 {
		t.Errorf("OpMailFailed(member_welcome) = %v, want 1", val)
	}
	val = testutil.ToFloat64(metrics.OpMailSent.WithLabelValues("member_welcome"))
	if val != 0 {
		t.Errorf("OpMailSent(member_welcome) = %v, want 0", val)
	}
}

// TestEmailVerification_SignupBody_DoesNotMentionDomain pins the
// account-first signup verification template: the user has no domain
// at signup time, so the body must not say "for your domain" / "your
// comail domain X". This is the audit's P1 — the previous
// implementation reused the contact-domain template and stuffed the
// user's handle into the {domain} slot, producing copy like "your
// comail domain alice.bsky.social".
func TestEmailVerification_SignupBody_DoesNotMentionDomain(t *testing.T) {
	m, cap := newTestOpMailer()
	data := SignupVerificationData{
		VerifyURL: "https://atmospheremail.com/verify-email?did=did%3Aplc%3Aabc&token=tok",
	}
	if _, err := m.SendSignupVerification(OpMailContext{RelayDomain: "atmos.email"}, "alice@example.com", data); err != nil {
		t.Fatalf("SendSignupVerification: %v", err)
	}

	body := string(cap.lastData)

	// Audit-pinned forbidden phrasings: the signup-time email must not
	// imply the user has a domain on comail (they don't yet).
	forbidden := []string{
		"for your domain",
		"for your comail domain",
		"your comail domain",
		"contact email address for your",
	}
	for _, banned := range forbidden {
		if strings.Contains(body, banned) {
			t.Errorf("signup verification body contains forbidden phrase %q\nbody: %s", banned, body)
		}
	}

	// Must include the verification URL and a forward affordance.
	if !strings.Contains(body, data.VerifyURL) {
		t.Errorf("signup verification body missing verify URL\nbody: %s", body)
	}
	// Subject line should match the web copy users are told to look for
	// on /signup/verify-pending and /signup/check-email.
	if !strings.Contains(body, "Subject: Verify your comail account") {
		t.Errorf("signup verification subject must be 'Verify your comail account'\nbody: %s", body)
	}
	// Must use the dedicated kind so log lines / metrics distinguish
	// signup-time verification from the per-domain contact-email-change
	// flow that lives at SendEmailVerification.
	if !strings.Contains(body, "X-Atmos-System-Mail: signup_verification") {
		t.Errorf("signup verification body missing signup_verification kind header\nbody: %s", body)
	}
}

// TestEmailVerification_DomainContactBody_StillMentionsDomain pins the
// per-domain contact-email-change template: when a member changes the
// contact email on a registered domain we DO want to name the domain
// in the body so the member knows which one. This test guards against
// the Fix 1 refactor accidentally breaking the legacy template.
func TestEmailVerification_DomainContactBody_StillMentionsDomain(t *testing.T) {
	m, cap := newTestOpMailer()
	data := EmailVerificationData{
		Domain:    "mail.example.com",
		VerifyURL: "https://atmospheremail.com/verify-email?token=tok",
	}
	if _, err := m.SendEmailVerification(OpMailContext{RelayDomain: "atmos.email"}, "alice@example.com", data); err != nil {
		t.Fatalf("SendEmailVerification: %v", err)
	}
	body := string(cap.lastData)
	if !strings.Contains(body, "mail.example.com") {
		t.Errorf("domain-contact verification body must mention the domain; body: %s", body)
	}
	if !strings.Contains(body, data.VerifyURL) {
		t.Errorf("domain-contact verification body missing verify URL; body: %s", body)
	}
	// Distinct kind from signup_verification so metrics + ops logs can
	// distinguish "we wired up the wrong template" regressions.
	if !strings.Contains(body, "X-Atmos-System-Mail: email_verification") {
		t.Errorf("domain-contact verification body missing email_verification kind header; body: %s", body)
	}
}

// TestStagingOpMailSender_RoundtripsToCatcher pins the chainlink #383
// Phase 1 contract: StagingOpMailSender submits via plain SMTP (no
// MX lookup, no TLS) to the supplied addr. Reuses the fakeMTA helper
// from integration_deliver_test.go as a stand-in for mailpit's
// 127.0.0.1:1025 listener — both accept anonymous SMTP submissions
// and capture the wire bytes.
//
// What this test pins specifically:
//  1. The sender connects to the configured addr (proves we're not
//     doing MX lookup on env.To).
//  2. MAIL FROM, RCPT TO, and DATA reach the receiver intact.
//  3. The body bytes captured at the catcher equal the input data
//     byte-for-byte (no DKIM re-signing, no header rewrite — the
//     opmailer signs upstream and the sender is a dumb pipe).
func TestStagingOpMailSender_RoundtripsToCatcher(t *testing.T) {
	mta, addr, cleanup := startFakeMTA(t)
	defer cleanup()

	sender := StagingOpMailSender(addr)
	envelope := OpMailEnvelope{
		From: "postmaster@atmos.email",
		To:   "member@example.com",
	}
	body := []byte("From: postmaster@atmos.email\r\n" +
		"To: member@example.com\r\n" +
		"Subject: Verify your comail account\r\n" +
		"X-Atmos-System-Mail: email_verification\r\n" +
		"\r\n" +
		"Click here: https://staging.example.test/verify-email?token=fakeABC\r\n")

	if err := sender(OpMailContext{RelayDomain: "atmos.email"}, envelope, body); err != nil {
		t.Fatalf("StagingOpMailSender: %v", err)
	}

	mta.mu.Lock()
	defer mta.mu.Unlock()
	if len(mta.receivedMessages) != 1 {
		t.Fatalf("fakeMTA captured %d messages, want 1", len(mta.receivedMessages))
	}
	got := mta.receivedMessages[0]
	if got.from != envelope.From {
		t.Errorf("MAIL FROM = %q, want %q", got.from, envelope.From)
	}
	if len(got.to) != 1 || got.to[0] != envelope.To {
		t.Errorf("RCPT TO = %v, want [%q]", got.to, envelope.To)
	}
	if !bytes.Equal(got.data, body) {
		t.Errorf("captured body diverged from input — sender must not rewrite bytes")
	}
}

// TestStagingOpMailSender_NoListener pins the failure-loud contract:
// when the catcher isn't running (e.g. mailpit service crashed), the
// sender returns an error rather than silently dropping the mail.
// The opmailer's caller in admin.go logs-and-continues, so the user
// sees the same "we tried" UX as prod when MX is unreachable.
func TestStagingOpMailSender_NoListener(t *testing.T) {
	// 127.0.0.1:1 — port reserved as "unassigned" by IANA; will reject
	// connection attempts immediately.
	sender := StagingOpMailSender("127.0.0.1:1")
	err := sender(
		OpMailContext{RelayDomain: "atmos.email"},
		OpMailEnvelope{From: "p@atmos.email", To: "x@example.com"},
		[]byte("Subject: t\r\n\r\nbody\r\n"),
	)
	if err == nil {
		t.Fatal("StagingOpMailSender: expected error when catcher unreachable, got nil")
	}
}
