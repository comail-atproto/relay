// SPDX-License-Identifier: AGPL-3.0-or-later

// Package relay — system-mail helper.
//
// opmail is the relay's own outbound transactional path for mail it sends
// on its own behalf: operator pings when a new enrollment lands, welcomes
// when an operator approves a pending member, and regenerate-key
// notifications when the operator rotates a member's SMTP credential.
//
// These sends DO NOT go through the SMTP AUTH submission path. They are
// server-originated, not member-originated, so the ratelimit, warming
// tier, and per-member bookkeeping don't apply — they'd fight each other
// (a welcome email that trips the member's own rate counter would be
// absurd). Instead opmail renders a template, composes MIME headers,
// applies the DKIM signer, and hands off to a swappable `sendFunc` so
// tests can intercept without standing up a real MX.
//
// Every send carries:
//   - From: a fixed relay-managed address (ops@ or welcome@ at the relay
//     domain). Alignment with d=atmos.email DKIM comes from sharing that
//     domain in the From header and the signing selector.
//   - List-Unsubscribe: a mailto: pointing at unsubscribe@<relay domain>.
//     Operator-direction mail doesn't get a full unsub token; the header
//     is there to satisfy Gmail/Yahoo one-click-compliance heuristics and
//     because every legitimate transactional mailer includes it.
//   - A single DKIM signature with d=<relay domain>. We do not re-sign with
//     the member domain's keys because there is no per-member "From" here —
//     this mail originates from the relay itself.
package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

// opMailDeliveryTimeout bounds how long a system-mail send can block the
// call site that triggered it. Admin handlers fire these best-effort
// after they've already responded to the user, so a hung MX must not
// leak a goroutine indefinitely.
const opMailDeliveryTimeout = 30 * time.Second

// OperatorMailRecipients overrides the fallback recipient by mailbox or event.
// An absent entry preserves the fallback; an empty entry disables that category.
type OperatorMailRecipients map[string]string

func (r OperatorMailRecipients) Recipient(category, fallback string) string {
	if recipient, ok := r[category]; ok {
		return recipient
	}
	return fallback
}

// Reply-To value for user-facing system mail is configurable per
// deployment via OpMailer.SetSystemMailReplyTo (and ultimately
// cfg.SystemMailReplyTo / cfg.OperatorForwardTo). Lets a user who
// clicks "Reply" land in a monitored inbox even when the From-
// domain (e.g. hello@comail.at) has no apex MX yet — the apex-MX
// work is gated on either Cloudflare Email Routing or Resend
// Inbound setup, which we're deferring. Operator-internal kinds
// skip the Reply-To because operator-ping already goes to a
// monitored inbox via OperatorForwardTo, and FBL complaints are
// ESP-to-ESP traffic where Reply-To would be ignored anyway. Empty
// value omits the header entirely (replies fall back to the From:
// address).

// OpMailKind names the template used for a given system-mail send. Kept
// string-typed (not int) so log lines are self-describing.
type OpMailKind string

const (
	OpMailAccountsMessage OpMailKind = "accounts_message"
	// OpMailOperatorPing notifies the relay operator that a new enrollment
	// is waiting for review. Recipient is the operator-forward address.
	OpMailOperatorPing OpMailKind = "operator_ping"
	// OpMailMemberWelcome tells a newly-approved member they can send.
	// Recipient is the member's contact_email.
	OpMailMemberWelcome OpMailKind = "member_welcome"
	// OpMailKeyRegenerated tells a member their API key was rotated.
	// Recipient is the member's contact_email.
	OpMailKeyRegenerated OpMailKind = "key_regenerated"
	// OpMailFBLComplaint notifies the operator that a FBL/ARF complaint
	// was received for a member's sending domain.
	OpMailFBLComplaint OpMailKind = "fbl_complaint"
	// OpMailEmailVerification asks a member to verify their contact_email
	// by clicking a link. Recipient is the member's contact_email.
	OpMailEmailVerification OpMailKind = "email_verification"
	// OpMailSignupVerification asks a brand-new signup-time user to
	// verify the email they supplied at /signup/contact. Distinct from
	// OpMailEmailVerification because at signup time the user has no
	// domain yet — the body must not say "for your comail
	// domain X" (the audit's Fix 1).
	OpMailSignupVerification OpMailKind = "signup_verification"
	// OpMailDeletionScheduled is sent immediately after the user POSTs
	// /account/settings/delete/request — confirms the request and
	// gives the user the reactivate + export links. GDPR Phase B
	// (chainlink #471 / #468).
	OpMailDeletionScheduled OpMailKind = "deletion_scheduled"
	// OpMailDeletionReminder fires from the hourly cleanup worker
	// roughly 7 days before the cooldown expires.
	OpMailDeletionReminder OpMailKind = "deletion_reminder"
	// OpMailDeletionExecuted fires immediately after the hard-delete
	// cron completes for a DID.
	OpMailDeletionExecuted OpMailKind = "deletion_executed"
)

// OpMailSendFunc is the swappable transport for system mail. Production
// wires this to a direct-MX deliver path; tests plug in a capture.
//
// The signature deliberately mirrors Forwarder's internal deliverFunc so
// we could share a transport later, but kept separate for now so a future
// opmail-specific concern (queueing, retries tuned differently) doesn't
// leak into the reply-forwarding path.
type OpMailSendFunc func(ctx OpMailContext, envelope OpMailEnvelope, data []byte) error

// OpMailContext is the ambient data a send needs — no request context
// because these sends are triggered from background-safe call sites
// (admin API handlers that have already responded to the user).
type OpMailContext struct {
	// RelayDomain is the operator DKIM domain (e.g. "atmos.email"). Used
	// for EHLO, the From header's domain half, and DKIM d=.
	RelayDomain string
}

// OpMailEnvelope is the SMTP-level addressing. Separate from the header
// From: so the transport layer doesn't have to re-parse RFC 5322.
type OpMailEnvelope struct {
	From string // envelope sender (e.g. "ops@atmos.email")
	To   string // envelope recipient
}

// OperatorPingData drives the operator_ping template.
type OperatorPingData struct {
	DID          string
	Domain       string
	ContactEmail string // may be empty — rendered as "(not provided)"
	ReviewURL    string // admin UI per-member detail URL
}

// MemberWelcomeData drives the member_welcome template.
type MemberWelcomeData struct {
	Domain string
}

// KeyRegeneratedData drives the key_regenerated template.
type KeyRegeneratedData struct {
	Domain string
}

// FBLComplaintData drives the fbl_complaint template.
type FBLComplaintData struct {
	MemberDID       string
	SenderDomain    string
	RecipientDomain string
	FeedbackType    string
	Provider        string
}

// EmailVerificationData drives the email_verification template — used
// when an existing member CHANGES the contact_email on a registered
// domain. The body names the domain so the member knows which one.
type EmailVerificationData struct {
	Domain    string
	VerifyURL string
}

// SignupVerificationData drives the signup_verification template —
// used at /signup/contact when a brand-new account is created and the
// user has no domain yet. Carries only the verification URL; the body
// is generic ("your comail account") so it never tries to name
// a domain that doesn't exist.
type SignupVerificationData struct {
	VerifyURL string
}

// DeletionScheduledData drives the deletion_scheduled template. All
// three URLs are absolute https:// URLs the caller assembles from
// PublicBaseURL + the appropriate path. DeletionDate is rendered
// verbatim in the body so the caller controls the timezone /
// formatting (typically "YYYY-MM-DD" UTC).
type DeletionScheduledData struct {
	Handle        string
	DeletionDate  string
	ReactivateURL string
	ExportURL     string
}

// DeletionReminderData drives the deletion_reminder template. Fired
// from the hourly cleanup worker when cooldown_ends_at - now ≈
// ReminderLead (7d). Shares the same field set as Scheduled — the
// only difference is copy.
type DeletionReminderData struct {
	Handle        string
	DeletionDate  string
	ReactivateURL string
	ExportURL     string
}

// DeletionExecutedData drives the deletion_executed template. Sent
// immediately after the hard-delete cron commits. ExportURL is the
// export-token-protected download link, which remains valid for the
// 30-day post-delete grace window the locked copy promises. The
// member row no longer exists when this fires, so contact_email is
// the captured snapshot from members.deletion_contact_email.
type DeletionExecutedData struct {
	Handle       string
	ExportURL    string
	RetentionURL string
}

// OpMailMetrics is the subset of Metrics that opmail needs.
type OpMailMetrics interface {
	RecordOpMailSent(kind string)
	RecordOpMailFailed(kind string)
}

// OpMailer renders and dispatches system mail. Built once at startup and
// shared across call sites (admin API enroll path, UI approve action,
// regenerate-key endpoint). Safe for concurrent use — every field is
// either set once at construction or assumed reentrant.
type OpMailer struct {
	ctx     OpMailContext
	signer  *DKIMSigner
	send    OpMailSendFunc
	metrics OpMailMetrics

	// systemMailReplyTo is the Reply-To value stamped on user-facing
	// kinds. Configured per deployment via SetSystemMailReplyTo —
	// cmd/relay wires it from cfg.SystemMailReplyTo (explicit) or
	// cfg.OperatorForwardTo (fallback). Empty string omits the header
	// (replies fall back to From:).
	systemMailReplyTo string

	// templates renders every body; defaults to the embedded set and
	// is replaced by SetMailTemplates for operator overrides.
	templates *mailTemplates

	// transport, when non-nil, routes USER-FACING system mail
	// (signup verification, welcome, key-regen, email-change
	// verification, GDPR deletion notices) through a structured-API
	// path (currently ResendTransport) instead of the direct-MX +
	// d=atmos.email DKIM path above. Operator-internal mail
	// (operator-ping, FBL complaints) always stays on the direct-MX
	// path regardless — that's the operator/protocol layer the
	// rebrand explicitly leaves untouched (chainlink #443 + #701).
	// Wired via SetTransport from cmd/relay when both RESEND_API_KEY
	// is set AND MAIL_TRANSPORT=resend.
	transport MailTransport
}

// kindIsUserFacing reports whether a given OpMailKind addresses a
// member directly (verification, welcome, key-regen, deletion notices)
// vs. an operator-internal channel (operator-ping, FBL complaint
// relay). User-facing kinds are eligible for the Resend transport when
// one is wired; operator-internal kinds always stay on direct-MX.
//
// The split is intentional: operator-internal mail uses d=atmos.email
// DKIM and lives in the protocol/operator layer the rebrand preserved.
// Routing those through Resend would change their DKIM domain to
// d=comail.at, breaking the FBL/operator-to-operator surface that
// receivers and providers are already configured against.
func kindIsUserFacing(kind OpMailKind) bool {
	switch kind {
	case OpMailAccountsMessage, OpMailMemberWelcome,
		OpMailKeyRegenerated,
		OpMailEmailVerification,
		OpMailSignupVerification,
		OpMailDeletionScheduled,
		OpMailDeletionReminder,
		OpMailDeletionExecuted:
		return true
	}
	// OpMailOperatorPing, OpMailFBLComplaint, and any future
	// operator-internal kind fall through to false.
	return false
}

// kindRoutesViaTransport reports whether a kind should ride the wired
// transport (Resend) when one is present. ONLY the verification emails do:
// they go to an address we have NOT confirmed yet (a brand-new signup, or a
// member adding/changing a contact email), so a typo, dead address, or
// spamtrap there must not touch the relay's warmed shared-IP reputation —
// Resend absorbs that risk on first contact.
//
// Other system mail (member welcome, key regeneration and deletion notices)
// goes to a verified, engaged recipient and rides the relay's own
// warmed IP, because routing our own mail through the shared sending
// reputation layer is the entire point of comail (chainlink #1169). Those
// kinds sign d=comail.at (From hello@comail.at, SPF-authorized for the relay
// IP) and keep the user-facing Reply-To via kindIsUserFacing. When no
// transport is wired, even the verification mail falls back to direct-MX.
func kindRoutesViaTransport(kind OpMailKind) bool {
	switch kind {
	case OpMailAccountsMessage, OpMailEmailVerification, OpMailSignupVerification:
		return true
	}
	return false
}

// NewOpMailer constructs a mailer. Pass a nil signer to disable DKIM for
// tests that only care about content; production ALWAYS provides a signer
// so receivers see a d=<relay domain> signature on every system mail.
//
// unsubscribeAddr is included for forward-compatibility but currently
// unused — the List-Unsubscribe value is derived from ctx.RelayDomain.
func NewOpMailer(ctx OpMailContext, signer *DKIMSigner, send OpMailSendFunc, opts ...func(*OpMailer)) *OpMailer {
	m := &OpMailer{ctx: ctx, signer: signer, send: send, templates: defaultMailTemplates}
	for _, o := range opts {
		o(m)
	}
	return m
}

// WithOpMailMetrics sets the metrics recorder for system-mail sends.
func WithOpMailMetrics(metrics OpMailMetrics) func(*OpMailer) {
	return func(m *OpMailer) { m.metrics = metrics }
}

// SetTransport wires a MailTransport (typically ResendTransport) used
// to dispatch user-facing system mail. When set, kinds for which
// kindIsUserFacing returns true route through the transport instead of
// the direct-MX path; operator-internal kinds (operator-ping, FBL
// complaint) continue on the direct-MX path regardless. Passing nil
// returns the OpMailer to single-path direct-MX mode.
//
// This is the load-bearing wiring point for chainlink #701: cmd/relay
// calls SetTransport(NewResendTransport(...)) only when both
// RESEND_API_KEY is set AND MAIL_TRANSPORT=resend, so a key landing
// in sops by itself is not a behaviour change — the operator opts in
// via env, can opt back out by clearing the env and redeploying.
func (m *OpMailer) SetTransport(t MailTransport) {
	m.transport = t
}

// SetSystemMailReplyTo configures the Reply-To value emitted on
// user-facing system mail. Pass empty string to disable (replies
// then fall back to the From: address). cmd/relay wires this from
// cfg.SystemMailReplyTo (if non-empty) else cfg.OperatorForwardTo
// — the operator's already-monitored inbox is a sensible default
// when no explicit override is set.
//
// Why a setter instead of a const: hardcoding a specific email
// address into the binary baked the operator's personal mailbox
// into the public source mirror, which is both privacy-leaky and
// inflexible for self-hosters. The Reply-To value is deployment
// configuration, not a code constant.
func (m *OpMailer) SetSystemMailReplyTo(addr string) {
	m.systemMailReplyTo = addr
}

// SendOperatorPing notifies the operator that `data` represents a new
// pending enrollment. `to` is the operator's external mailbox
// (cfg.OperatorForwardTo). Returns the final Message-ID on success so
// callers can log correlate.
func (m *OpMailer) SendOperatorPing(ctx OpMailContext, to string, data OperatorPingData) (string, error) {
	if to == "" {
		return "", fmt.Errorf("operator_ping: recipient required")
	}
	subject := fmt.Sprintf("New member pending: %s", data.Domain)
	return m.sendMailTemplate(ctx, OpMailOperatorPing, "ops", to, subject, data, "text_operator_ping.txt", "")
}

// SendMemberWelcome tells a newly-approved member they can send. `to` is
// the member's contact_email. If `to` is empty, returns a sentinel error
// so callers can log-and-skip (welcome mail is not required — if the
// member lost track of their mailbox at enroll time, we simply don't
// have anywhere to write).
func (m *OpMailer) SendMemberWelcome(ctx OpMailContext, to string, data MemberWelcomeData) (string, error) {
	if to == "" {
		return "", ErrNoContactEmail
	}
	subject := fmt.Sprintf("Welcome to comail: %s is approved", data.Domain)
	return m.sendMailTemplate(ctx, OpMailMemberWelcome, "welcome", to, subject, data, "text_member_welcome.txt", "body_member_welcome.html")
}

// SendKeyRegenerated tells a member their API key was rotated. Like
// SendMemberWelcome, returns ErrNoContactEmail if no mailbox is on file.
func (m *OpMailer) SendKeyRegenerated(ctx OpMailContext, to string, data KeyRegeneratedData) (string, error) {
	if to == "" {
		return "", ErrNoContactEmail
	}
	subject := "Your comail API key was regenerated"
	return m.sendMailTemplate(ctx, OpMailKeyRegenerated, "welcome", to, subject, data, "text_key_regenerated.txt", "body_key_regenerated.html")
}

// SendFBLComplaint notifies the operator that a FBL/ARF complaint was
// received. Recipient is the operator's forwarding address. Unlike member
// mail, complaints always have a recipient (the operator), so no
// ErrNoContactEmail path.
func (m *OpMailer) SendFBLComplaint(ctx OpMailContext, to string, data FBLComplaintData) (string, error) {
	if to == "" {
		return "", fmt.Errorf("fbl_complaint: recipient required")
	}
	subject := fmt.Sprintf("FBL complaint for %s via %s", data.SenderDomain, data.Provider)
	return m.sendMailTemplate(ctx, OpMailFBLComplaint, "ops", to, subject, data, "text_fbl_complaint.txt", "")
}

// SendEmailVerification asks a member to verify their contact_email by
// clicking a link. Returns ErrNoContactEmail if `to` is empty. Used
// when an existing member CHANGES their contact email on a registered
// domain — the body names the domain so the member knows which one.
func (m *OpMailer) SendEmailVerification(ctx OpMailContext, to string, data EmailVerificationData) (string, error) {
	if to == "" {
		return "", ErrNoContactEmail
	}
	// Subject must match the page copy in SignupVerifyPending /
	// SignupCheckEmail which tells users to "look for the email titled
	// 'Verify your comail account.'" Drift between the two is
	// a P0 from the signup-flow UX audit.
	subject := "Verify your comail account"
	return m.sendMailTemplate(ctx, OpMailEmailVerification, "welcome", to, subject, data, "text_email_verification.txt", "body_email_verification.html")
}

// SendServiceMessage delivers caller-authored text with Relay's fixed system sender.
// "welcome" selects the system sender; an empty HTML body keeps this text-only.
func (m *OpMailer) SendServiceMessage(ctx OpMailContext, to, subject, text string) (string, error) {
	address, err := mail.ParseAddress(to)
	if err != nil || address.Address != to || strings.ContainsAny(to+subject, "\r\n\x00") || subject == "" || len(subject) > 256 || len(text) > 32768 {
		return "", fmt.Errorf("invalid service message")
	}
	return m.sendTemplated(ctx, OpMailAccountsMessage, "welcome", to, mime.QEncoding.Encode("utf-8", subject), text, "")
}

// SendSignupVerification asks a brand-new signup-time user to verify
// the email they supplied at /signup/contact. Distinct from
// SendEmailVerification because at signup time the user has no domain
// — the body says "your comail account" rather than naming a
// domain (the audit's Fix 1). The subject matches the web copy users
// are told to look for on /signup/verify-pending and /signup/check-email.
func (m *OpMailer) SendSignupVerification(ctx OpMailContext, to string, data SignupVerificationData) (string, error) {
	if to == "" {
		return "", ErrNoContactEmail
	}
	subject := "Verify your comail account"
	return m.sendMailTemplate(ctx, OpMailSignupVerification, "welcome", to, subject, data, "text_signup_verification.txt", "body_signup_verification.html")
}

// SendDeletionScheduled fires the "scheduled for deletion" mail.
// Triggered from POST /account/settings/delete/request. Returns
// ErrNoContactEmail when the member has no contact email on file —
// caller logs + continues so the deletion still goes through.
func (m *OpMailer) SendDeletionScheduled(ctx OpMailContext, to string, data DeletionScheduledData) (string, error) {
	if to == "" {
		return "", ErrNoContactEmail
	}
	subject := "Your comail account is scheduled for deletion"
	return m.sendMailTemplate(ctx, OpMailDeletionScheduled, "ops", to, subject, data, "text_deletion_scheduled.txt", "body_deletion_scheduled.html")
}

// SendDeletionReminder fires the day-7-before-cooldown reminder
// mail. Called by the hourly cleanup worker against members whose
// deletion_reminder_sent_at is empty AND cooldown_ends_at is within
// ReminderLead of now. Returns ErrNoContactEmail when `to` is empty.
func (m *OpMailer) SendDeletionReminder(ctx OpMailContext, to string, data DeletionReminderData) (string, error) {
	if to == "" {
		return "", ErrNoContactEmail
	}
	subject := "Reminder: your comail account deletes in 7 days"
	return m.sendMailTemplate(ctx, OpMailDeletionReminder, "ops", to, subject, data, "text_deletion_reminder.txt", "body_deletion_reminder.html")
}

// SendDeletionExecuted fires the "your account has been deleted" mail
// immediately after the hard-delete cron commits. `to` is the
// CAPTURED contact email from members.deletion_contact_email — the
// live column has been wiped by the anonymization pass and the
// member row is gone by the time this is called.
func (m *OpMailer) SendDeletionExecuted(ctx OpMailContext, to string, data DeletionExecutedData) (string, error) {
	if to == "" {
		return "", ErrNoContactEmail
	}
	subject := "Your comail account has been deleted"
	return m.sendMailTemplate(ctx, OpMailDeletionExecuted, "ops", to, subject, data, "text_deletion_executed.txt", "body_deletion_executed.html")
}

// sendMailTemplate renders the named text (and optional HTML) body from
// the active template set before dispatch, so a broken override fails
// the send instead of shipping incomplete mail.
// Render before dispatch so a broken override cannot send incomplete mail.
func (m *OpMailer) sendMailTemplate(ctx OpMailContext, kind OpMailKind, from, to, subject string, data any, textName, htmlName string) (string, error) {
	text, err := m.templates.renderText(textName, data)
	if err != nil {
		return "", err
	}
	html := ""
	if htmlName != "" {
		html, err = m.templates.execHTML(htmlName, data)
		if err != nil {
			return "", err
		}
	}
	return m.sendTemplated(ctx, kind, from, to, subject, text, html)
}

// ErrNoContactEmail is returned when a send was requested for a member
// who never supplied a contact mailbox. Callers should log a warning and
// continue — the user-visible operation (enrollment, approve, rotate)
// must not fail just because we can't deliver the courtesy mail.
var ErrNoContactEmail = fmt.Errorf("opmail: no contact email on file")

// sendTemplated is the shared path: format headers, DKIM sign, dispatch.
// `fromLocal` is the local-part of the From header ("ops" or "welcome");
// the domain half is always m.ctx.RelayDomain so DKIM alignment holds.
//
// chainlink #701: when a transport is wired AND the kind is user-facing
// (kindIsUserFacing), this method routes through the transport at the
// (subject, body) level instead of building MIME + DKIM-signing locally.
// The transport (typically Resend) handles its own envelope + signing.
// Operator-internal kinds (operator-ping, FBL complaint) skip the
// transport unconditionally — they live on the d=atmos.email protocol
// layer the rebrand preserved.
func (m *OpMailer) sendTemplated(ctx OpMailContext, kind OpMailKind, fromLocal, to, subject, body, htmlBody string) (string, error) {
	if m.ctx.RelayDomain == "" {
		return "", fmt.Errorf("opmail: relay domain not configured")
	}
	// Only verification mail uses the configured transport; other system mail
	// uses the relay's normal delivery path.
	if m.transport != nil && kindRoutesViaTransport(kind) {
		return m.sendViaTransport(ctx, kind, to, subject, body, htmlBody)
	}
	fromAddr := fromLocal + "@" + m.ctx.RelayDomain
	msgID := generateMessageID(m.ctx.RelayDomain)
	unsubAddr := "unsubscribe@" + m.ctx.RelayDomain

	var buf bytes.Buffer
	// Header order mirrors what existing outbound mail produces so any
	// DKIM header-key set that implicitly relies on ordering stays
	// consistent. Subject is ASCII-safe (template-controlled) so no
	// MIME encoded-word wrapping is required.
	fmt.Fprintf(&buf, "From: %s\r\n", fromAddr)
	fmt.Fprintf(&buf, "To: %s\r\n", to)
	// Reply-To directs user-facing replies to the configured monitored mailbox.
	// Operator-internal kinds skip Reply-To — those flows are
	// ESP-to-ESP or already addressed to an operator inbox.
	if kindIsUserFacing(kind) && m.systemMailReplyTo != "" {
		fmt.Fprintf(&buf, "Reply-To: %s\r\n", m.systemMailReplyTo)
	}
	fmt.Fprintf(&buf, "Subject: %s\r\n", subject)
	fmt.Fprintf(&buf, "Date: %s\r\n", time.Now().UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&buf, "Message-ID: %s\r\n", msgID)
	fmt.Fprintf(&buf, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&buf, "List-Unsubscribe: <mailto:%s>\r\n", unsubAddr)
	fmt.Fprintf(&buf, "Auto-Submitted: auto-generated\r\n")
	fmt.Fprintf(&buf, "X-Atmos-System-Mail: %s\r\n", kind)
	normalizedText := strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")
	if htmlBody != "" {
		boundary := generateMIMEBoundary()
		fmt.Fprintf(&buf, "Content-Type: multipart/alternative; boundary=\"%s\"\r\n", boundary)
		fmt.Fprintf(&buf, "\r\n")
		fmt.Fprintf(&buf, "--%s\r\n", boundary)
		fmt.Fprintf(&buf, "Content-Type: text/plain; charset=utf-8\r\n")
		fmt.Fprintf(&buf, "Content-Transfer-Encoding: 8bit\r\n\r\n")
		buf.WriteString(normalizedText)
		fmt.Fprintf(&buf, "\r\n--%s\r\n", boundary)
		fmt.Fprintf(&buf, "Content-Type: text/html; charset=utf-8\r\n")
		fmt.Fprintf(&buf, "Content-Transfer-Encoding: 8bit\r\n\r\n")
		normalizedHTML := strings.ReplaceAll(strings.ReplaceAll(htmlBody, "\r\n", "\n"), "\n", "\r\n")
		buf.WriteString(normalizedHTML)
		fmt.Fprintf(&buf, "\r\n--%s--\r\n", boundary)
	} else {
		fmt.Fprintf(&buf, "Content-Type: text/plain; charset=utf-8\r\n")
		fmt.Fprintf(&buf, "Content-Transfer-Encoding: 8bit\r\n")
		fmt.Fprintf(&buf, "\r\n")
		buf.WriteString(normalizedText)
	}

	raw := buf.Bytes()

	// DKIM sign if a signer is wired. Missing signer is tolerated so
	// unit tests can assert on pre-signature content without provisioning
	// keys.
	signed := raw
	if m.signer != nil {
		out, err := m.signer.Sign(bytes.NewReader(raw))
		if err != nil {
			return "", fmt.Errorf("opmail dkim sign: %w", err)
		}
		signed = out
	}

	envelope := OpMailEnvelope{From: fromAddr, To: to}
	if err := m.send(ctx, envelope, signed); err != nil {
		if m.metrics != nil {
			m.metrics.RecordOpMailFailed(string(kind))
		}
		return "", fmt.Errorf("opmail send: %w", err)
	}
	if m.metrics != nil {
		m.metrics.RecordOpMailSent(string(kind))
	}
	log.Printf("opmail.sent: kind=%s to=%s message_id=%s", kind, loghash.Recipient(to), msgID)
	return msgID, nil
}

// sendViaTransport dispatches a user-facing system mail through the
// configured MailTransport (typically Resend). The transport owns the
// envelope + DKIM signing entirely; this method only assembles the
// SystemMailMessage and records metrics in the same pattern as the
// direct-MX path. Operator-internal kinds NEVER reach this method —
// sendTemplated short-circuits to the direct-MX path for them.
//
// Headers preserved across both transports so receivers see the same
// metadata regardless of which path delivered:
//   - List-Unsubscribe (Gmail bulk-sender requirement)
//   - X-Atmos-System-Mail (per-kind tag for receiver debugging)
//   - Auto-Submitted (transactional marker)
func (m *OpMailer) sendViaTransport(ctx OpMailContext, kind OpMailKind, to, subject, body, htmlBody string) (string, error) {
	if m.transport == nil {
		return "", fmt.Errorf("opmail: sendViaTransport called with nil transport (programmer error)")
	}
	deliverCtx, cancel := context.WithTimeout(context.Background(), opMailDeliveryTimeout)
	defer cancel()
	// Resend (and any future user-facing transport) targets a
	// brand-domain From — comail.at via Resend today, set at transport
	// construction time. Unsubscribe address lives on the SAME brand
	// domain so a one-click client lands on a route the brand controls,
	// not the operator/protocol domain.
	unsubAddr := "unsubscribe@" + m.ctx.RelayDomain
	headers := map[string]string{
		"List-Unsubscribe":    "<mailto:" + unsubAddr + ">",
		"Auto-Submitted":      "auto-generated",
		"X-Atmos-System-Mail": string(kind),
	}
	msg := SystemMailMessage{
		To:      to,
		Subject: subject,
		Text:    body,
		HTML:    htmlBody,
		Headers: headers,
		// Reply-To routes user replies to a monitored inbox. Every
		// kind that reaches this method is user-facing (sendTemplated
		// filters via kindIsUserFacing), so this applies
		// unconditionally on the transport path. Lives in the
		// dedicated ReplyTo field, NOT inside Headers, because Resend
		// filters Reply-To out of the freeform Headers map and only
		// honors its dedicated reply_to API slot. Putting it in
		// Headers (the prior implementation) caused replies to bounce
		// to the From: domain instead of routing to support. Empty
		// string omits the header — Resend's reply_to,omitempty drops
		// the field from the JSON payload entirely.
		ReplyTo: m.systemMailReplyTo,
	}
	id, err := m.transport.Send(deliverCtx, msg)
	if err != nil {
		if m.metrics != nil {
			m.metrics.RecordOpMailFailed(string(kind))
		}
		return "", fmt.Errorf("opmail send via %s: %w", m.transport.Name(), err)
	}
	if m.metrics != nil {
		m.metrics.RecordOpMailSent(string(kind))
	}
	log.Printf("opmail.sent: kind=%s to=%s transport=%s message_id=%s",
		kind, loghash.Recipient(to), m.transport.Name(), id)
	return id, nil
}

// generateMessageID returns a Message-ID header value (including angle
// brackets) whose left-hand side is random enough to avoid collisions
// with the outbound submission path's IDs. 128 bits of entropy is more
// than enough — we're not cryptographically binding anything to this.
func generateMessageID(domain string) string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("<%s@%s>", hex.EncodeToString(b[:]), domain)
}

// generateMIMEBoundary returns a multipart/alternative boundary token.
// The "=_comail-" prefix follows RFC 2046 convention and is vanishingly
// unlikely to appear inside any rendered HTML or text body.
// (Avoids the "atmos_" substring so the welcome-body security gate
// — which checks for credential-shaped strings — doesn't false-flag.)
func generateMIMEBoundary() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return "=_comail-" + hex.EncodeToString(b[:])
}

// StagingOpMailSender returns an OpMailSendFunc that submits messages
// to a loopback SMTP catcher (e.g. mailpit) on the given address. No
// MX lookup, no TLS — staging's mailpit binds 127.0.0.1:1025 inside
// the staging microvm and renders captured messages in a web UI on
// port 8025 for the operator to inspect. Mailpit terminates the
// message; it does not forward to the public internet.
//
// Used by cmd/relay/admin.go when cfg.IsStaging() is true (chainlink
// #383 Phase 1). The signature matches OpMailSendFunc so callers
// don't have to branch — the constructor picks the sender once at
// startup and the rest of the mailer path is unchanged.
func StagingOpMailSender(addr string) OpMailSendFunc {
	return func(_ OpMailContext, env OpMailEnvelope, data []byte) error {
		// nil auth, single recipient. Mailpit accepts unauthenticated
		// submissions on the loopback listener by default. Errors here
		// surface to the caller (same contract as DefaultOpMailSender's
		// "sent"/"bounced"/"deferred" outcomes — a connection refused
		// at this layer means mailpit isn't running, which is a deploy
		// regression worth failing loudly on).
		return smtp.SendMail(addr, nil, env.From, []string{env.To}, data)
	}
}

// DefaultOpMailSender returns a production-ready OpMailSendFunc that
// dispatches via direct MX lookup + STARTTLS. Shares the delivery path
// with the outbound queue — same EHLO hostname, same retry-on-transient
// logic — so receiver-side fingerprinting sees a single consistent MTA.
//
// System mail doesn't get the retry/spool treatment of member mail: if
// the MX is down at the moment we fire the welcome, the member still
// got their credentials on the enrollment success page, and the operator
// can read the pending list directly. Failed sends are logged; callers
// log-and-continue.
func DefaultOpMailSender(holdGate ProviderHoldGate) OpMailSendFunc {
	return directOpMailSender(holdGate, net.DefaultResolver.LookupMX, dialPublicMX)
}

// directOpMailSender exposes the MX lookup and dial seams for tests while the
// production constructor above always supplies the SSRF-guarded dialer.
func directOpMailSender(
	holdGate ProviderHoldGate,
	lookupMX func(context.Context, string) ([]*net.MX, error),
	dialMX func(context.Context, string) (net.Conn, error),
) OpMailSendFunc {
	return func(ctx OpMailContext, env OpMailEnvelope, data []byte) error {
		entry := &QueueEntry{From: env.From, To: NewRecipientFromEmail(env.To), Data: data}
		// Re-use the same direct-MX path the delivery queue uses. A fresh
		// bounded context keeps a slow MX from blocking the admin handler
		// that triggered the send indefinitely.
		deliverCtx, cancel := context.WithTimeout(context.Background(), opMailDeliveryTimeout)
		defer cancel()
		result := deliverMessageWithProviderHolds(deliverCtx, entry, ctx.RelayDomain, lookupMX, dialMX, holdGate)
		switch result.Status {
		case "sent":
			return nil
		case "bounced":
			return fmt.Errorf("opmail bounced: code=%d err=%s", result.SMTPCode, result.Error)
		case DeliveryStatusProviderHeld:
			return fmt.Errorf("opmail provider held: provider=%s reason=%s", result.Provider, result.ProviderReason)
		default:
			return fmt.Errorf("opmail deferred: %s", result.Error)
		}
	}
}
