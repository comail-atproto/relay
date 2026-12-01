// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/mail"
	"net/textproto"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/internal/relay/arf"
	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relay/dmarc"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
)

// InboundConfig holds configuration for the inbound SMTP server (port 25).
type InboundConfig struct {
	ListenAddr string // default ":25"
	Domain     string // relay domain (e.g. "atmos.email")
	MaxMsgSize int64  // default 10MB (replies can include larger bodies than DSNs)

	// TLSConfig, when non-nil, enables opportunistic STARTTLS on the
	// inbound listener so port 25 can advertise STARTTLS in its EHLO
	// response. This is OPPORTUNISTIC ONLY: TLS is offered but never
	// required. Bounces, DMARC aggregate reports, and FBL/ARF complaints
	// frequently arrive from MTAs that can't (or won't) negotiate TLS, and
	// rejecting those in cleartext would lose deliverability signal we
	// depend on. The submission server (port 587) is the one that requires
	// STARTTLS before AUTH; inbound stays permissive on purpose. Mirror the
	// submission server's CertReloader-backed tls.Config so cert renewals
	// are picked up without a restart.
	TLSConfig *tls.Config

	// RateLimitMsgsPerMinute caps the per-source-IP message rate at MAIL
	// FROM. Zero or negative disables rate limiting (legacy behavior). A
	// reasonable production default is 30 (50% headroom over the highest
	// rate any legitimate single-source provider has been observed at).
	RateLimitMsgsPerMinute float64
	// RateLimitBurst is the token-bucket capacity. Zero defaults to 10.
	// Bursts above this size from a single IP get a 421 retry-later;
	// over a sustained window the IP is held to RateLimitMsgsPerMinute.
	RateLimitBurst int

	// MaxConnections caps the number of simultaneously open inbound SMTP
	// connections. Zero or negative disables the cap (unlimited). The
	// go-smtp library does not provide this natively; the cap is enforced
	// via a semaphore-wrapped net.Listener in ListenAndServe.
	// A reasonable production value is 500 (well above any legitimate
	// per-IP load while still bounding abuse).
	MaxConnections int
}

// FBLVerifier authenticates the embedded Part-3 message/rfc822. It must require
// valid operator DKIM covering Message-ID and X-Atmos-Member-Did.
type FBLVerifier func(originalMsgBytes []byte) bool

// BounceHandler is called when a valid bounce DSN is received and matched.
// status is the DSN's RFC 3464 Status field ("5.1.1"), empty for a
// non-DSN bounce; details is the Diagnostic-Code, address-scrubbed. The
// status travels separately because the suppression writer keys on it
// (#542) and the diagnostic text does not always repeat it.
type BounceHandler func(ctx context.Context, memberDID, recipient, bounceType, status, details string)

// ComplaintHandler is called when a valid ARF feedback-report (FBL) message
// is received and matched to a sending member. feedbackType is the ARF
// category ("abuse", "fraud", "not-spam", etc.). providerUA lets callers
// route by reporting provider (Gmail, Yahoo, Microsoft) without reparsing.
type ComplaintHandler func(ctx context.Context, memberDID, senderDomain, recipientDomain, feedbackType, providerUA string, arrival time.Time)

// FBLReportProcessor atomically deduplicates an authenticated report and
// persists its feedback evidence before reputation callbacks run.
type FBLReportProcessor interface {
	ProcessFBLReport(ctx context.Context, memberDID, messageID, originalRecipient, recipientHash, feedbackType string) (claimed, recipientMatched, suppressionChanged bool, err error)
}

// DMARCReportHandler is invoked once per successfully-parsed DMARC aggregate
// report. Implementations persist the parsed report and trigger alerting.
// Returning an error logs but does NOT reject the SMTP delivery — postmaster
// mail is best-effort logged, not gated. Reporters do not retry on 5xx, so
// rejecting at SMTP would silently lose the report.
type DMARCReportHandler func(ctx context.Context, inboundID int64, report *dmarc.AggregateReport) error

// MemberHashLookup resolves a VERP member hash back to a DID.
// Returns ("", false) if no member matches the hash.
type MemberHashLookup func(ctx context.Context, memberHash string) (string, bool)

// MemberDomainResolver returns the forward_to address for a registered
// member domain. Returns "" if the domain isn't registered or has no
// forward_to configured.
type MemberDomainResolver func(ctx context.Context, domain string) (forwardTo string, ok bool)

// ReplyForwarder delivers a reply message to a member's real mailbox.
// The inbound session invokes this when an accepted RCPT TO targets a
// registered member domain (and the Return-Path isn't a bounce VERP).
type ReplyForwarder interface {
	Forward(ctx context.Context, origFrom, to string, data []byte) error
}

// EnvelopeSenderForwarder is an optional extension of ReplyForwarder for
// callers that need to set the outbound envelope sender verbatim instead
// of having it SRS-derived from the inbound MAIL FROM. The alias forward
// path (chainlink #1100 part 4/5) uses it to stamp a signed alias VERP
// token as the Return-Path so a bounce of the forward attributes back to
// the alias id. Forwarders that don't implement it (or sessions without a
// VERPSigner) keep the part-2/5 SRS behaviour.
type EnvelopeSenderForwarder interface {
	ForwardWithEnvelopeSender(ctx context.Context, envelopeSender, to string, data []byte) error
}

// AliasResolver resolves a recipient (localpart, domain) — both already
// lowercased — to an alias-forwarding target (chainlink #1100 part 2/5).
// ok=false means "no live alias": implementations MUST return the same
// zero values for unknown, disabled, and revoked aliases (and for any
// internal error, failing closed) so the inbound path cannot become an
// alias-existence oracle (chainlink #1081). aliasID and ownerDID are
// carried through for the post-forward touch callback and the audit log.
//
// A catch-all alias (localpart='*') matches recipients without an exact alias.
// System routes classify before aliases, so catch-alls cannot shadow them.
// targetType is 'email' (forward to target) or 'webhook' (enqueue to
// webhookEndpointID). The resolver must reject disabled or revoked records.
type AccountAliasResolver func(ctx context.Context, localpart, domain string) (target string, aliasID int64, ownerDID string, targetType string, webhookEndpointID int64, ok bool, err error)

type AliasResolver func(ctx context.Context, localpart, domain string) (target string, aliasID int64, ownerDID string, targetType string, webhookEndpointID int64, ok bool)

// WebhookEnqueuer accepts-then-queues an inbound message for webhook
// delivery (chainlink #1528 P3). The relay calls this when an alias
// resolves to a webhook target instead of forwarding through the SMTP
// forwarder. payload is the raw RFC 5322 bytes as received by the SMTP
// DATA handler (post loop-marker/hop guard, pre any prepended trace
// headers — exactly the bytes the forwarder receives). authResults
// carries whatever SPF/DKIM/DMARC summary the inbound pipeline already
// computed (the relay's inbound path produces none today, so this is ""
// — do NOT recompute). A nil WebhookEnqueuer (SetWebhookEnqueuer never
// called) leaves webhook aliases fail-closed: aliasFallback treats them
// as misses, byte-identical to a disabled alias (no oracle, chainlink
// #1081).
type WebhookEnqueuer func(ctx context.Context, endpointID, aliasID int64, payload []byte, envelopeFrom, envelopeTo, authResults string) error

// WebhookPayloadSizeCap is the maximum payload size for an enqueued
// webhook delivery. Matches relaystore.MaxInboundWebhookPayloadBytes
// (10 MiB) — the inbound SMTP server's default max message size. The
// relay rejects oversized payloads at SMTP with 552 5.3.4 (the same code
// go-smtp uses for oversized inbound — consistency beats invention), so
// the sender learns the message is too large rather than getting a
// tempfail that would retry forever.
const WebhookPayloadSizeCap = 10 * 1024 * 1024

// InboundMetrics captures counters for observability. Optional — if nil,
// metrics are not recorded.
type InboundMetrics interface {
	RecordInbound(classification string)
	RecordForward(status string)
	// RecordRejected fires when an inbound session is rejected before
	// classification (e.g. rate-limited). reason is a short stable
	// identifier ("rate_limit", ...) suitable for a Prometheus label.
	RecordRejected(reason string)
	RecordFBLRecipientResolution(result string)
	RecordSuppression(source string)
}

// InboundLogEntry is a single structured record of an accepted inbound
// SMTP message, suitable for persistence. The relay fills this in at the
// end of message processing (one per classified recipient) and hands it
// to an InboundLogger if one is wired.
//
// Kept package-local (not relaystore.InboundMessage) so the relay package
// doesn't take a storage dependency — cmd/relay bridges the two types.
type InboundLogEntry struct {
	ReceivedAt     time.Time
	EnvelopeFrom   string
	EnvelopeTo     string
	LocalPart      string
	Domain         string
	Classification string
	MemberDID      string
	Subject        string
	SizeBytes      int64
	RawHeaders     string
	PayloadSummary string
	Disposition    string
}

// InboundLogger persists accepted inbound messages. Implementations must
// be safe for concurrent use and must NOT block inbound SMTP delivery on
// errors — callers treat logging as best-effort.
type InboundLogger interface {
	LogInbound(ctx context.Context, e InboundLogEntry)
}

// InboundLoggerWithID is an optional extension of InboundLogger that returns
// the persisted row's primary key. The DMARC pipeline uses this to pass the
// inbound_id forward to the DMARC report row so the two audit trails stay
// linked. Loggers that don't implement this interface are still supported —
// the DMARC handler is invoked with inboundID=0 in that case (which matches
// the dmarc_reports.inbound_id=0 backfill convention).
//
// Implementations must satisfy InboundLogger so existing code paths keep
// working. ok=false signals the row was not actually persisted (e.g.
// storage error already logged); callers should not invoke a DMARC handler
// with a fabricated ID.
type InboundLoggerWithID interface {
	InboundLogger
	LogInboundReturningID(ctx context.Context, e InboundLogEntry) (id int64, ok bool)
}

// InboundServer receives inbound mail on port 25 for:
//   - Bounce DSNs: VERP-addressed replies from destination MTAs
//   - Replies: human responses to messages sent through the relay,
//     forwarded to the member's registered forward_to mailbox
//   - SRS0 bounces: bounces of previously-forwarded mail, routed back
//     to the original sender via the stored SRS encoding
type InboundServer struct {
	server              *smtp.Server
	domain              string
	onBounce            BounceHandler
	onApplicationBounce func(context.Context, string, *DSNReport) error
	onComplaint         ComplaintHandler
	memberLookup        MemberHashLookup
	memberByDID         func(ctx context.Context, did string) bool
	domainLookup        func(context.Context, string) (string, bool, error)
	forwarder           ReplyForwarder
	srs                 *SRSRewriter
	metrics             InboundMetrics
	logger              InboundLogger
	dmarcHandler        DMARCReportHandler
	dmarcVerifier       *DMARCReportVerifier

	// operatorForwardTo, when non-empty, enables forwarding of
	// postmaster@ / abuse@ / fbl@ mail addressed to the relay's own
	// domain (e.g. postmaster@atmos.email) to an external mailbox.
	// Without this, provider authorization emails (Microsoft SNDS,
	// Yahoo CFL) and ops-team mail never reach a human.
	operatorForwardTo      string
	operatorMailRecipients OperatorMailRecipients

	// rateLimiter, when non-nil, enforces a per-source-IP rate limit at
	// MAIL FROM. nil means rate limiting is disabled.
	rateLimiter *inboundRateLimiter

	// maxConnections, when > 0, caps the total number of simultaneously
	// open inbound SMTP connections via a semaphore listener wrapper.
	maxConnections int

	// fblVerifier authenticates the embedded Part-3 original.
	fblVerifier FBLVerifier

	// Empty CIDRs retain DKIM-only attribution. Invalid configured policies fail closed.
	fblAllowedCIDRs        []*net.IPNet
	fblSourcePolicyInvalid bool
	fblReportProcessor     FBLReportProcessor

	// verpSigner, when non-nil, enforces HMAC authentication on inbound
	// VERP bounce addresses. Only bounces whose address was generated by
	// this signer (matching HMAC + unexpired timestamp) are allowed to
	// call onBounce / feed Sentinel. A nil verpSigner preserves legacy
	// behavior (no HMAC check). Configure via SetVERPSigner.
	verpSigner *VERPSigner

	// bounceReplayGuard, when non-nil, makes each signed VERP bounce reach
	// onBounce (BounceProcessor + Sentinel) at most once per bounce class.
	// A nil guard counts every verified copy. Configure via SetBounceReplayGuard.
	bounceReplayGuard      BounceReplayGuard
	onBounceAddressFailure func(ctx context.Context, memberDID, recipient, status, details string)

	// Alias-forwarding fallback (chainlink #1100 part 2/5, gitea #1426).
	// aliasGate is evaluated per recipient AFTER every existing route has
	// missed; only when it returns true is aliasResolver consulted. All
	// three are nil by default (feature entirely absent — classification
	// is byte-identical to a pre-alias build). onAliasForwarded fires
	// best-effort after a successful forward handoff. Configure via
	// SetAliasForwarding.
	aliasGate        func(ctx context.Context) bool
	aliasResolver    AccountAliasResolver
	onAliasForwarded func(ctx context.Context, aliasID int64)

	// onAliasBounce fires when a bounce DSN arrives at a VERIFIED alias
	// VERP token (chainlink #1100 part 4/5) while the alias gate is on.
	// Wired to relaystore.IncrementAliasBounce — record + surface only,
	// no auto-disable. nil means alias bounces are logged and dropped.
	// Configure via SetAliasBounceHandler.
	onAliasBounce func(ctx context.Context, aliasID int64)

	// webhookEnqueuer accepts-then-queues an inbound message for webhook
	// delivery when an alias resolves to a webhook target (chainlink
	// #1528 P3). nil (SetWebhookEnqueuer never called) leaves webhook
	// aliases fail-closed: aliasFallback treats them as misses
	// (byte-identical to a disabled alias — no oracle). The queue
	// accessors from P1 are the relay's only output channel; the P2
	// delivery worker is a parallel lane the relay never touches.
	// Configure via SetWebhookEnqueuer.
	webhookEnqueuer WebhookEnqueuer

	// Explicit domain routes use standard SMTP. The downstream server owns
	// recipient existence and storage; no identity or provisioning state crosses.
	downstreamRoutes      map[string]DownstreamSMTPRoute
	downstreamRouteLookup func(string) (DownstreamSMTPRoute, bool, error)
	inboxRecipientLookup  func(context.Context, string) (InboxRecipientState, error)
	inboxRecipientRoute   DownstreamSMTPRoute
	inboxRecipientDomains map[string]bool
	downstreamDelivery    func(context.Context, DownstreamSMTPRoute, string, string, []byte) error
}

// NewInboundServer creates an inbound SMTP server. domainLookup, forwarder,
// and srs may all be nil — in that configuration only VERP bounces are
// accepted (original Phase 1 behavior). Supplying all three enables the
// reply-forwarding path.
func NewInboundServer(cfg InboundConfig, onBounce BounceHandler, memberLookup MemberHashLookup) *InboundServer {
	maxSize := cfg.MaxMsgSize
	if maxSize == 0 {
		// Replies can carry larger bodies than bounce DSNs (image signatures,
		// quoted history). 10MB is in line with what typical consumer MTAs accept.
		maxSize = 10 * 1024 * 1024
	}

	s := &InboundServer{
		domain:         cfg.Domain,
		onBounce:       onBounce,
		memberLookup:   memberLookup,
		rateLimiter:    newInboundRateLimiter(cfg.RateLimitMsgsPerMinute, cfg.RateLimitBurst, 0),
		maxConnections: cfg.MaxConnections,
	}

	smtpSrv := smtp.NewServer(s)
	smtpSrv.Addr = cfg.ListenAddr
	smtpSrv.Domain = cfg.Domain
	smtpSrv.MaxMessageBytes = maxSize
	smtpSrv.MaxRecipients = 10
	smtpSrv.AllowInsecureAuth = true // no auth needed for inbound
	smtpSrv.ReadTimeout = 60 * time.Second
	smtpSrv.WriteTimeout = 60 * time.Second

	// Opportunistic STARTTLS on port 25. Setting TLSConfig makes go-smtp
	// advertise STARTTLS in EHLO and accept the STARTTLS verb, but it does
	// NOT require it — a sender that never issues STARTTLS still delivers in
	// cleartext, which is exactly what we want for bounces/DMARC/FBL traffic.
	// Without this, MTA-STS / TLS-RPT advertised in DNS has no STARTTLS to
	// enforce against. The matching public policy is served by the dedicated
	// mta-sts host role at mta-sts.atmos.email/.well-known/mta-sts.txt.
	// This listener change only gives port 25 STARTTLS capability.
	if cfg.TLSConfig != nil {
		smtpSrv.TLSConfig = cfg.TLSConfig
	}

	s.server = smtpSrv
	return s
}

// SetReplyForwarding enables the reply-forwarding path. domainLookup
// resolves member domains to their forward_to; forwarder delivers the
// rewritten message; srs handles envelope sender rewriting + bounce
// reverse lookups.
func (s *InboundServer) SetReplyForwarding(domainLookup MemberDomainResolver, forwarder ReplyForwarder, srs *SRSRewriter) {
	if domainLookup != nil {
		s.domainLookup = func(ctx context.Context, domain string) (string, bool, error) {
			target, ok := domainLookup(ctx, domain)
			return target, ok, nil
		}
	} else {
		s.domainLookup = nil
	}
	s.forwarder = forwarder
	s.srs = srs
}

// SetAliasForwarding installs an owner-checked alias resolver. The optional
// enabled callback can further restrict forwarding; nil adds no restriction.
// onForwarded records a successful handoff on a best-effort basis.
//
// The fallback only ever runs where the server would otherwise reject
// with 550 "User unknown" (relay domain) or 550 "domain not served"
// (foreign domain): system localparts, VERP/SRS bounces, and registered
// member-domain routes always win, so an alias can never shadow them.
// Alias targets are delivered through the SAME forwarder pipeline as
// member-reply forwarding (smuggling guard, SRS rewrite, HMAC loop
// marker, hop cap) — SetReplyForwarding must also be wired or the
// fallback stays inert.
func (s *InboundServer) SetAliasForwarding(enabled func(ctx context.Context) bool, resolver AliasResolver, onForwarded func(ctx context.Context, aliasID int64)) {
	s.aliasGate = enabled
	if resolver != nil {
		s.aliasResolver = func(ctx context.Context, local, domain string) (string, int64, string, string, int64, bool, error) {
			target, id, did, kind, endpoint, ok := resolver(ctx, local, domain)
			return target, id, did, kind, endpoint, ok, nil
		}
	} else {
		s.aliasResolver = nil
	}
	s.onAliasForwarded = onForwarded
}

// SetAccountRouting preserves temporary lookup failures on the split account pool.
func (s *InboundServer) SetAccountRouting(domain func(context.Context, string) (string, bool, error), alias AccountAliasResolver) {
	s.domainLookup, s.aliasResolver = domain, alias
}

// InboxRecipientState describes only routing eligibility, never account identity.
type InboxRecipientState string

const (
	InboxRecipientUnenrolled InboxRecipientState = "unenrolled"
	InboxRecipientEligible   InboxRecipientState = "eligible"
	InboxRecipientIneligible InboxRecipientState = "ineligible"
)

// SetInboxRecipientLookup enables the classifier only for the listed domains.
func (s *InboundServer) SetInboxRecipientLookup(route DownstreamSMTPRoute, domains []string, lookup func(context.Context, string) (InboxRecipientState, error)) error {
	if lookup == nil {
		return errors.New("missing Inbox recipient lookup")
	}
	if err := ValidateDownstreamSMTPRoutes([]DownstreamSMTPRoute{route}, s.domain); err != nil {
		return err
	}
	if len(domains) == 0 {
		return errors.New("inbox recipient lookup requires at least one custom domain")
	}
	allowed := make(map[string]bool, len(domains))
	for _, domain := range domains {
		if !validDownstreamName(domain) || domain == strings.ToLower(s.domain) || domain == route.Domain || allowed[domain] {
			return fmt.Errorf("invalid or duplicate inbox recipient domain %q", domain)
		}
		allowed[domain] = true
	}
	s.inboxRecipientRoute = route
	s.inboxRecipientDomains = allowed
	s.inboxRecipientLookup = lookup
	return nil
}

// SetDownstreamSMTPRoutes installs complete, exact domain ownership before
// serving. A routed recipient never falls back to a Relay member/alias path.
func (s *InboundServer) SetDownstreamSMTPRoutes(routes []DownstreamSMTPRoute) error {
	if err := ValidateDownstreamSMTPRoutes(routes, s.domain); err != nil {
		return err
	}
	s.downstreamRoutes = make(map[string]DownstreamSMTPRoute, len(routes))
	for _, route := range routes {
		s.downstreamRoutes[route.Domain] = route
	}
	s.downstreamDelivery = func(ctx context.Context, route DownstreamSMTPRoute, from, to string, raw []byte) error {
		return sendDownstreamSMTP(ctx, route, from, to, raw, nil)
	}
	return nil
}

// SetAliasBounceHandler wires the alias forward-bounce recorder
// (chainlink #1100 part 4/5). h fires with the alias row id after a
// bounce DSN arrives at a signed alias VERP token that passed the SAME
// VERPSigner.ParseAndVerify gate member bounces pass, and only while the
// aliasGate installed via SetAliasForwarding reports the flag on. The
// handler must be best-effort and fast (single UPDATE); it must never
// panic. Record + surface only — auto-disable policy is explicitly out
// of scope.
func (s *InboundServer) SetAliasBounceHandler(h func(ctx context.Context, aliasID int64)) {
	s.onAliasBounce = h
}

// SetApplicationBounceHandler receives failure reports only after verifying the
// signed return address identifies the member and failed recipient. DATA calls
// this handler before counting bounces, forwarding mail or queueing webhooks.
// If saving a report fails, SMTP requests a retry before any of that work starts.
func (s *InboundServer) SetApplicationBounceHandler(h func(context.Context, string, *DSNReport) error) {
	s.onApplicationBounce = h
}

// SetWebhookEnqueuer wires the accept-then-queue path for webhook-targeted
// aliases (chainlink #1528 P3). When an alias resolves to a webhook target
// (target_type='webhook'), the relay calls enqueuer instead of forwarding
// through the SMTP pipeline. The SMTP transaction 250s once the delivery
// row is written (accept-then-queue — mirror where forwarding accepts).
//
// The enqueuer is the P1 queue accessor (relaystore.EnqueueInboundWebhookDelivery)
// wrapped by cmd/relay; the relay package never imports relaystore. A nil
// enqueuer (never calling this method) leaves webhook aliases fail-closed:
// aliasFallback treats them as misses (byte-identical to a disabled alias —
// no oracle, chainlink #1081). The P2 delivery worker that drains the queue
// is a parallel lane the relay never touches.
//
// Loop/hop guards and the smuggling guard run BEFORE the enqueue call (same
// guards as the forward path), so a looping or smuggled message is rejected
// at SMTP rather than enqueued. On enqueue failure (db error), the SMTP
// transaction tempfails (451) — never 250-then-drop (failure honesty).
func (s *InboundServer) SetWebhookEnqueuer(enqueuer WebhookEnqueuer) {
	s.webhookEnqueuer = enqueuer
}

// SetOperatorForwarding enables forwarding of operator/reporting/FBL mail
// addressed to the relay's own domain. Empty forwardTo disables categories
// without a recipient override (accept + log + drop). The forwarder is shared
// with SetReplyForwarding — a single
// outbound pipeline is enough; pass the same instance here when
// wiring.
func (s *InboundServer) SetOperatorForwarding(forwarder ReplyForwarder, forwardTo string) {
	s.operatorForwardTo = forwardTo
	if s.forwarder == nil {
		s.forwarder = forwarder
	}
}

// SetOperatorMailRecipients configures mailbox overrides before serving SMTP.
func (s *InboundServer) SetOperatorMailRecipients(recipients OperatorMailRecipients) {
	s.operatorMailRecipients = recipients
}

// SetMetrics wires an optional metrics recorder.
func (s *InboundServer) SetMetrics(m InboundMetrics) { s.metrics = m }

// SetInboundLogger wires an optional persistent logger. When nil, inbound
// messages are still counted via metrics/log.Printf but not stored.
func (s *InboundServer) SetInboundLogger(l InboundLogger) { s.logger = l }

// SetDMARCHandler wires an optional handler for DMARC aggregate (rua)
// reports detected in operator mail addressed to postmaster@ or the legacy
// dmarc@ reporting mailbox. The handler runs synchronously on the inbound
// SMTP path — implementations must be fast (DB insert + event emit) and
// never panic. A nil handler is a no-op; the report is still classified,
// logged, and forwarded.
func (s *InboundServer) SetDMARCHandler(h DMARCReportHandler) { s.dmarcHandler = h }

// SetDMARCReportVerifier configures which authenticated reporters may feed health.
// Nil leaves ingestion disabled; ordinary operator forwarding still applies.
func (s *InboundServer) SetDMARCReportVerifier(v *DMARCReportVerifier) { s.dmarcVerifier = v }

// SetFBL enables the Feedback Loop (ARF) path. onComplaint fires when a
// well-formed complaint resolves to a member DID. memberExists is used
// during classification to ignore FBL reports whose X-Atmos-Member-Did
// refers to a DID we don't know about (old members, typos, spoofing).
// If memberExists is nil, all FBL reports are accepted.
func (s *InboundServer) SetFBL(onComplaint ComplaintHandler, memberExists func(ctx context.Context, did string) bool) {
	s.onComplaint = onComplaint
	s.memberByDID = memberExists
}

// SetFBLReportProcessor wires atomic replay and suppression persistence.
func (s *InboundServer) SetFBLReportProcessor(processor FBLReportProcessor) {
	s.fblReportProcessor = processor
}

// SetFBLVerifier wires the required DKIM authenticity check for FBL ingestion.
// A nil verifier disables reputation attribution.
func (s *InboundServer) SetFBLVerifier(v FBLVerifier) {
	s.fblVerifier = v
}

// SetFBLAllowedCIDRs optionally restricts authenticated complaints by source IP.
// Empty configuration retains DKIM-only attribution; invalid configuration denies it.
func (s *InboundServer) SetFBLAllowedCIDRs(cidrs []string) bool {
	s.fblAllowedCIDRs = nil
	s.fblSourcePolicyInvalid = false
	if len(cidrs) == 0 {
		return true
	}
	var parsed []*net.IPNet
	for _, c := range cidrs {
		_, network, err := net.ParseCIDR(c)
		if err != nil {
			log.Printf("inbound.fbl.allowlist.invalid_cidr: cidr=%q err=%v", c, err)
			s.fblSourcePolicyInvalid = true
			return false
		}
		parsed = append(parsed, network)
	}
	s.fblAllowedCIDRs = parsed
	return true
}

// SetVERPSigner wires HMAC authentication for inbound VERP bounce addresses
// (chainlink #1370 C2). When set, processBounce will only call onBounce for
// addresses whose HMAC tag verifies. A nil signer restores legacy behaviour
// (no HMAC check — any address matching a member hash is accepted).
func (s *InboundServer) SetVERPSigner(vs *VERPSigner) {
	s.verpSigner = vs
}

// BounceReplayGuard records that a signed VERP bounce has been counted.
// ClaimVERPBounce returns true only for the first
// claim of a (member, recipient hash, issue day, bounce class) tuple and must
// be atomic, so concurrent replays cannot both be counted.
// *relaystore.Store implements it.
type BounceReplayGuard interface {
	ClaimVERPBounce(ctx context.Context, claim relaystore.VERPBounceClaim, now time.Time) (first bool, err error)
}

// SetBounceReplayGuard makes each signed VERP bounce reach onBounce at most
// once per bounce class. It only applies to addresses verified by the
// signer from SetVERPSigner. A nil guard counts every verified copy of a bounce.
func (s *InboundServer) SetBounceReplayGuard(g BounceReplayGuard) {
	s.bounceReplayGuard = g
}

// SetBounceAddressFailureHandler handles address-failure evidence in replayed
// signed bounces without counting another bounce. The handler must be idempotent;
// first presentations still reach onBounce. Replays must name the signed recipient.
func (s *InboundServer) SetBounceAddressFailureHandler(h func(ctx context.Context, memberDID, recipient, status, details string)) {
	s.onBounceAddressFailure = h
}

// ListenAndServe starts the inbound SMTP server.
// If MaxConnections > 0 was set in InboundConfig, the underlying listener
// is wrapped with a semaphore that caps concurrent accepted connections.
func (s *InboundServer) ListenAndServe() error {
	if s.maxConnections <= 0 {
		return s.server.ListenAndServe()
	}
	network := "tcp"
	addr := s.server.Addr
	if addr == "" {
		addr = ":smtp"
	}
	l, err := net.Listen(network, addr)
	if err != nil {
		return err
	}
	return s.server.Serve(newLimitedListener(l, s.maxConnections))
}

// ServeListener starts the inbound SMTP server on an already-bound listener
// (e.g. a socket-activated fd inherited from systemd) instead of binding its
// own. The MaxConnections semaphore wrap is applied to the passed listener,
// mirroring ListenAndServe (#1232).
func (s *InboundServer) ServeListener(l net.Listener) error {
	if s.maxConnections > 0 {
		l = newLimitedListener(l, s.maxConnections)
	}
	return s.server.Serve(l)
}

// Close shuts down the inbound SMTP server immediately and closes the rate
// limiter. On a FRESH server it also severs every active conn; called AFTER
// Shutdown(ctx) the conn-close is a no-op (go-smtp Close/Shutdown share one
// guard channel), but the rate-limiter close still runs — which is why the
// stop path calls Close() after Shutdown() here. Prefer Shutdown(ctx) for a
// graceful drain.
func (s *InboundServer) Close() error {
	if s.rateLimiter != nil {
		s.rateLimiter.Close()
	}
	return s.server.Close()
}

// Shutdown gracefully drains the inbound SMTP server: it stops accepting new
// connections and waits for in-flight sessions (a sender mid-DATA) to finish,
// up to ctx, so inbound mail isn't severed mid-transfer on a restart. On ctx
// expiry go-smtp leaves stragglers open and a subsequent Close() will NOT force
// them shut (see Close above) — they're reaped by process exit. The follow-up
// Close() remains useful here to release the rate limiter (#1230).
func (s *InboundServer) Shutdown(ctx context.Context) error {
	return s.server.Shutdown(ctx)
}

// NewSession implements smtp.Backend for the inbound server.
func (s *InboundServer) NewSession(c *smtp.Conn) (smtp.Session, error) {
	var ip string
	if conn := c.Conn(); conn != nil {
		ip = remoteIP(conn.RemoteAddr().String())
	}
	return &inboundSession{server: s, remoteIP: ip}, nil
}

// inboundSession handles a single inbound SMTP connection.
type inboundSession struct {
	server   *InboundServer
	remoteIP string // captured at NewSession; "" if unavailable
	from     string
	// rcpts holds per-recipient classification so Data() can route each
	// recipient to the right handler.
	rcpts []inboundRcpt
}

// inboundRcpt describes how a single recipient should be handled.
type inboundRcpt struct {
	addr  string
	class rcptClass
	// forwardTo is populated when class == rcptReply.
	forwardTo string
	// aliasTargets contains the validated individual destinations when class
	// is rcptAliasForward. The stored alias target remains a canonical comma-
	// separated string for API compatibility; delivery never passes that list
	// to an SMTP forwarder as one mailbox.
	aliasTargets []string
	// aliasID / aliasDID are populated when class == rcptAliasForward:
	// the email_aliases row ID (for the post-forward touch) and the
	// owning member's DID (for audit-log attribution).
	aliasID  int64
	aliasDID string
	// downstream identifies the exact domain-owned SMTP peer.
	downstream DownstreamSMTPRoute
	// webhookEndpointID is populated when class == rcptWebhookEnqueue
	// (chainlink #1528 P3): the inbound_webhook_endpoints.id the alias
	// resolved to. The Data handler enqueues the raw message to this
	// endpoint via the WebhookEnqueuer seam instead of forwarding.
	webhookEndpointID int64
}

type rcptClass int

const (
	rcptVERPBounce     rcptClass = iota // bounces+HASH@atmos.email
	rcptSRSBounce                       // SRS0=...@atmos.email
	rcptReply                           // <local>@<member_domain>
	rcptPostmaster                      // operator mail, including DMARC/TLS reporting destinations
	rcptFBL                             // fbl@atmos.email — ARF feedback-report inbox
	rcptBlackhole                       // smoke-sink@atmos.email — accept + drop (post-deploy smoke probe)
	rcptAliasForward                    // flag-gated alias fallback (chainlink #1100 part 2/5)
	rcptDownstreamSMTP                  // exact-domain downstream SMTP delivery
	rcptWebhookEnqueue                  // flag-gated webhook enqueue (chainlink #1528 P3): accept-then-queue instead of forwarding
)

// blackholeLocalPart is the local-part at the relay domain that accepts
// and silently discards mail. The post-deploy smoke gate (cmd/smoke-test)
// targets smoke-sink@atmos.email: the probe goes out via /v1/send and is
// delivered to our own MX, where without this the inbound server would
// reject it 550 "User unknown" and the message would bounce on every
// deploy. Accept-and-drop keeps the probe path clean (no bounces, no
// operator forwarding) while still exercising the full send pipeline.
// See chainlink #859.
const blackholeLocalPart = "smoke-sink"

func (s *inboundSession) AuthMechanisms() []string { return nil }
func (s *inboundSession) Auth(mech string) (sasl.Server, error) {
	return nil, smtp.ErrAuthUnsupported
}

func (s *inboundSession) Mail(from string, opts *smtp.MailOptions) error {
	if !s.server.rateLimiter.Allow(s.remoteIP) {
		log.Printf("inbound.rate_limited: ip=%s from=%s", loghash.Member(s.remoteIP), loghash.Recipient(from))
		if s.server.metrics != nil {
			s.server.metrics.RecordRejected("rate_limit")
		}
		return &smtp.SMTPError{
			Code:         421,
			EnhancedCode: smtp.EnhancedCode{4, 7, 0},
			Message:      "rate limit exceeded; please retry later",
		}
	}
	s.from = from
	return nil
}

func (s *inboundSession) Rcpt(to string, opts *smtp.RcptOptions) error {
	rcpt, err := s.classifyRcpt(to)
	if err != nil {
		log.Printf("inbound.reject: to=%s reason=%v", loghash.Member(to), err)
		return err
	}
	// A downstream 250 followed by failure for another recipient cannot be
	// rolled back. Keep routed transactions to one recipient.
	if len(s.rcpts) != 0 && (rcpt.class == rcptDownstreamSMTP || s.rcpts[0].class == rcptDownstreamSMTP) {
		return &smtp.SMTPError{Code: 452, Message: "one recipient for downstream SMTP"}
	}
	s.rcpts = append(s.rcpts, rcpt)
	return nil
}

// classifyRcpt decides how to handle an inbound recipient. Returns the
// populated inboundRcpt (classification + forward_to for rcptReply /
// rcptAliasForward, alias attribution for rcptAliasForward) or a
// permanent SMTPError to reject with 550.
func (s *inboundSession) classifyRcpt(to string) (inboundRcpt, error) {
	local, domain, ok := splitAddress(to)
	if !ok {
		return inboundRcpt{}, &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 3}, Message: "invalid address"}
	}
	lowerLocal := strings.ToLower(local)
	lowerDomain := strings.ToLower(domain)

	// Our relay domain handles VERP/SRS bounces and every operator mailbox
	// published as an external reporting destination. Application integration
	// tests verify that advertised reporting destinations use this operator path.
	if strings.EqualFold(domain, s.server.domain) {
		if strings.HasPrefix(lowerLocal, "bounces+") {
			return inboundRcpt{addr: to, class: rcptVERPBounce}, nil
		}
		if s.server.srs != nil && s.server.srs.IsSRS(to) {
			return inboundRcpt{addr: to, class: rcptSRSBounce}, nil
		}
		if isOperatorMailboxLocalPart(lowerLocal) {
			return inboundRcpt{addr: to, class: rcptPostmaster}, nil
		}
		// FBL inbox — the address we register with Gmail/Yahoo/Microsoft
		// postmaster portals. ARF reports land here and get parsed into
		// complaint events. Accept even if SetFBL hasn't been called; the
		// Data handler logs-and-drops when no handler is wired, avoiding a
		// reject that would look like our FBL registration is broken.
		if lowerLocal == "fbl" {
			return inboundRcpt{addr: to, class: rcptFBL}, nil
		}
		// Blackhole address for the post-deploy smoke probe — accept and
		// drop so the probe doesn't bounce on every deploy (chainlink #859).
		if lowerLocal == blackholeLocalPart {
			return inboundRcpt{addr: to, class: rcptBlackhole}, nil
		}
		// Flag-gated alias fallback — LAST, after every system localpart,
		// so an alias can never shadow operator mailboxes/fbl/smoke-sink or
		// the bounce token spaces. On miss, fall through to the EXACT same
		// 550 as before (no existence oracle; flag off is byte-identical).
		if rcpt, ok, err := s.aliasFallback(lowerLocal, lowerDomain, to); ok || err != nil {
			return rcpt, err
		}
		return inboundRcpt{}, &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "User unknown"}
	}

	// Preserve the fixed Inbox domain and existing downstream ownership. If an
	// Inbox enrollment overlaps another registered owner, defer rather than choose.
	fixedRoute, fixed := s.server.downstreamRoutes[lowerDomain]
	checkInbox := s.server.inboxRecipientDomains[lowerDomain]
	if fixed && !checkInbox {
		return inboundRcpt{addr: to, class: rcptDownstreamSMTP, downstream: fixedRoute}, nil
	}
	var dynamicRoute DownstreamSMTPRoute
	var dynamic bool
	if !fixed && s.server.downstreamRouteLookup != nil {
		var err error
		dynamicRoute, dynamic, err = s.server.downstreamRouteLookup(lowerDomain)
		if err != nil {
			return inboundRcpt{}, &smtp.SMTPError{Code: 451, Message: "recipient routing temporarily unavailable"}
		}
	}
	if checkInbox {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		state, err := s.server.inboxRecipientLookup(ctx, lowerLocal+"@"+lowerDomain)
		cancel()
		if err != nil {
			return inboundRcpt{}, &smtp.SMTPError{Code: 451, Message: "recipient routing temporarily unavailable"}
		}
		switch state {
		case InboxRecipientEligible, InboxRecipientIneligible:
			if fixed || dynamic {
				return inboundRcpt{}, &smtp.SMTPError{Code: 451, Message: "recipient routing temporarily unavailable"}
			}
			if s.server.domainLookup != nil {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_, claimed, err := s.server.domainLookup(ctx, lowerDomain)
				cancel()
				if err != nil || claimed {
					return inboundRcpt{}, &smtp.SMTPError{Code: 451, Message: "recipient routing temporarily unavailable"}
				}
			}
			if state == InboxRecipientIneligible {
				return inboundRcpt{}, &smtp.SMTPError{Code: 550, Message: "unknown recipient"}
			}
			return inboundRcpt{addr: to, class: rcptDownstreamSMTP, downstream: s.server.inboxRecipientRoute}, nil
		case InboxRecipientUnenrolled:
		default:
			return inboundRcpt{}, &smtp.SMTPError{Code: 451, Message: "recipient routing temporarily unavailable"}
		}
	}
	if fixed {
		return inboundRcpt{addr: to, class: rcptDownstreamSMTP, downstream: fixedRoute}, nil
	}
	if dynamic {
		return inboundRcpt{addr: to, class: rcptDownstreamSMTP, downstream: dynamicRoute}, nil
	}

	// Member-domain reply forwarding. Requires SetReplyForwarding to have
	// been called and a forward_to to be configured for the domain.
	if s.server.domainLookup == nil || s.server.forwarder == nil {
		return inboundRcpt{}, &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "relay not accepting mail for this domain"}
	}
	forwardTo, ok, err := s.server.domainLookup(context.Background(), lowerDomain)
	if err != nil {
		return inboundRcpt{}, &smtp.SMTPError{Code: 451, Message: "recipient routing temporarily unavailable"}
	}
	if !ok {
		// Flag-gated alias fallback for domains with no member route.
		// Same contract as the relay-domain fallback above: a miss yields
		// the identical 550 "domain not served" a pre-alias build returns.
		if rcpt, ok, err := s.aliasFallback(lowerLocal, lowerDomain, to); ok || err != nil {
			return rcpt, err
		}
		return inboundRcpt{}, &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 1}, Message: "domain not served"}
	}
	if forwardTo == "" {
		// Domain IS registered but no forward_to reply mailbox configured.
		// Try the alias resolver FIRST (chainlink #1546): a member's own
		// catch-all / webhook alias on their own domain (inbound-for-apps,
		// #1528) is a legitimate route, and aliases can ONLY be created on
		// domains the DID owns — i.e. member domains — so without this
		// fall-through every inbound alias is structurally unreachable.
		// This does NOT override a member-owned route: forward_to is empty,
		// so there is no reply mailbox to shadow. A resolver miss returns
		// the SAME descriptive 550 as before (no existence oracle, #1081).
		if rcpt, ok, err := s.aliasFallback(lowerLocal, lowerDomain, to); ok || err != nil {
			return rcpt, err
		}
		// No alias either. Reject with a descriptive 550 so senders know
		// the address exists but doesn't accept mail (better for
		// reputation than silent drop).
		return inboundRcpt{}, &smtp.SMTPError{Code: 550, EnhancedCode: smtp.EnhancedCode{5, 1, 2}, Message: "recipient inbox not configured"}
	}
	return inboundRcpt{addr: to, class: rcptReply, forwardTo: forwardTo}, nil
}

// isOperatorMailboxLocalPart identifies mailboxes that enter the existing
// bounded operator-mail path. dmarc and tls-reports are public DNS reporting
// destinations; postmaster and abuse are the standard operational aliases.
// Unknown relay-domain localparts still fall through to 550.
func isOperatorMailboxLocalPart(local string) bool {
	switch local {
	case "postmaster", "abuse", "dmarc", "tls-reports":
		return true
	default:
		return false
	}
}

// aliasFallback consults the flag-gated alias resolver for a recipient
// that matched no existing route (chainlink #1100 part 2/5). ok=false
// means "behave exactly as if alias forwarding did not exist": gate off,
// nothing wired, forwarder missing, or resolver miss — the caller then
// returns the same SMTPError it always returned, so the flag-off path is
// byte-identical and a miss is indistinguishable from an unknown
// recipient (no existence oracle, chainlink #1081).
//
// Webhook targets (chainlink #1528 P3): when the resolver returns
// targetType='webhook', the recipient is classified as rcptWebhookEnqueue
// instead of rcptAliasForward. A nil webhookEnqueuer (SetWebhookEnqueuer
// never called) treats the webhook alias as a miss — fail closed, no
// oracle. The InboundApps gate for webhook aliases is checked inside the
// resolver (newAliasResolver, same posture as catch-all resolution), so
// by the time aliasFallback sees a webhook result the flag is already on.
func (s *inboundSession) aliasFallback(lowerLocal, lowerDomain, to string) (inboundRcpt, bool, error) {
	srv := s.server
	// The forwarder requirement reuses the reply-forwarding pipeline
	// (smuggling guard + SRS + loop marker); without it the fallback is
	// inert rather than half-working.
	if srv.aliasResolver == nil || srv.forwarder == nil {
		return inboundRcpt{}, false, nil
	}
	ctx := context.Background()
	if srv.aliasGate != nil && !srv.aliasGate(ctx) {
		return inboundRcpt{}, false, nil
	}
	target, aliasID, ownerDID, targetType, webhookEndpointID, ok, err := srv.aliasResolver(ctx, lowerLocal, lowerDomain)
	if err != nil {
		return inboundRcpt{}, false, &smtp.SMTPError{Code: 451, Message: "recipient routing temporarily unavailable"}
	}
	if !ok {
		return inboundRcpt{}, false, nil
	}
	// Webhook-targeted alias: enqueue instead of forward. A nil enqueuer
	// fails closed (byte-identical to a miss — no oracle).
	if targetType == "webhook" {
		if srv.webhookEnqueuer == nil {
			return inboundRcpt{}, false, nil
		}
		return inboundRcpt{
			addr:              to,
			class:             rcptWebhookEnqueue,
			aliasID:           aliasID,
			aliasDID:          ownerDID,
			webhookEndpointID: webhookEndpointID,
		}, true, nil
	}
	// Email-target alias (the default).
	if target == "" {
		return inboundRcpt{}, false, nil
	}
	_, targets, err := relaystore.NormalizeAliasTargets(target)
	if err != nil {
		return inboundRcpt{}, false, nil
	}
	return inboundRcpt{
		addr:         to,
		class:        rcptAliasForward,
		aliasTargets: targets,
		aliasID:      aliasID,
		aliasDID:     ownerDID,
	}, true, nil
}

func (s *inboundSession) Data(r io.Reader) error {
	data, err := io.ReadAll(io.LimitReader(r, s.server.server.MaxMessageBytes+1))
	if err != nil {
		if errors.Is(err, smtp.ErrDataTooLarge) {
			return smtp.ErrDataTooLarge
		}
		return &smtp.SMTPError{
			Code:         451,
			EnhancedCode: smtp.EnhancedCode{4, 3, 0},
			Message:      "error reading message data",
		}
	}

	// Save all application reports first. A failure makes SMTP retry the whole
	// message, so forwarding, webhook queueing and bounce counting must wait.
	if err := s.preflightApplicationBounces(data); err != nil {
		return &smtp.SMTPError{Code: 451, EnhancedCode: smtp.EnhancedCode{4, 3, 0}, Message: "bounce feedback temporarily unavailable"}
	}

	for _, rcpt := range s.rcpts {
		var entry inboundLogDraft
		switch rcpt.class {
		case rcptVERPBounce:
			entry = s.processBounce(rcpt.addr, data)
			if entry.classification == "verp-canary" {
				s.recordInbound("verp_canary")
			} else {
				s.recordInbound("verp_bounce")
			}
		case rcptSRSBounce:
			s.recordInbound("srs_bounce")
			entry = s.processSRSBounce(rcpt.addr, data)
		case rcptReply:
			s.recordInbound("reply")
			if err := s.forwardReply(rcpt.addr, rcpt.forwardTo, data); err != nil {
				return err
			}
			entry = inboundLogDraft{
				classification: "reply",
				disposition:    "forwarded",
			}
		case rcptAliasForward:
			// Alias fallback (chainlink #1100 part 2/5): same pipeline as
			// rcptReply — the smuggling guard runs first and the Forwarder
			// applies the HMAC loop marker + hop cap for the alias target.
			// With a VERPSigner configured, the envelope sender is a signed
			// alias VERP token for bounce attribution (part 4/5); otherwise
			// the part-2/5 SRS rewrite applies. After a successful handoff,
			// stamp last_forwarded_at best-effort via the wired callback.
			s.recordInbound("alias_forward")
			if err := s.forwardAliasMessage(rcpt, data); err != nil {
				return err
			}
			if s.server.onAliasForwarded != nil {
				s.server.onAliasForwarded(context.Background(), rcpt.aliasID)
			}
			entry = inboundLogDraft{
				classification: "alias-forward",
				memberDID:      rcpt.aliasDID,
				disposition:    "forwarded",
			}
		case rcptWebhookEnqueue:
			// Webhook-targeted alias (chainlink #1528 P3): accept-then-queue
			// instead of forwarding. The SMTP transaction 250s once the
			// delivery row is written (mirror where forwarding accepts).
			// Payload = raw RFC 5322 as received (post loop-marker/hop
			// guard, same guards the forwarder runs — the payload is the
			// same bytes the forwarder would receive, before any prepended
			// trace headers). Envelope from/to, alias id, and auth results
			// (empty today — the relay's inbound path produces no
			// Authentication-Results header; reuse, do NOT recompute) are
			// stored via the P1 enqueue accessor.
			//
			// Size over the cap → 552 5.3.4 (same code oversized inbound
			// uses — go-smtp's MaxMessageBytes rejection). Enqueue INSERT
			// failure → 451 tempfail (never 250-then-drop — failure honesty).
			s.recordInbound("webhook_enqueue")
			if err := s.enqueueWebhookDelivery(rcpt, data); err != nil {
				return err
			}
			entry = inboundLogDraft{
				classification: "webhook-enqueue",
				memberDID:      rcpt.aliasDID,
				disposition:    "enqueued",
			}
		case rcptDownstreamSMTP:
			s.recordInbound("downstream_smtp")
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			err := s.server.downstreamDelivery(ctx, rcpt.downstream, s.from, rcpt.addr, data)
			cancel()
			if err != nil {
				log.Printf("inbound.downstream_smtp.error: to=%s", loghash.Member(rcpt.addr))
				var reply *textproto.Error
				if errors.As(err, &reply) && reply.Code >= 500 && reply.Code < 600 {
					return &smtp.SMTPError{Code: reply.Code, Message: "downstream recipient rejected"}
				}
				return &smtp.SMTPError{Code: 451, Message: "downstream SMTP temporarily unavailable"}
			}
			entry = inboundLogDraft{classification: "downstream-smtp", disposition: "delivered"}
		case rcptPostmaster:
			s.recordInbound("postmaster")
			log.Printf("inbound.postmaster: from=%s to=%s size_bytes=%d", loghash.Recipient(s.from), loghash.Member(rcpt.addr), len(data))
			entry = s.processOperator(rcpt.addr, data)
		case rcptFBL:
			s.recordInbound("fbl")
			entry = s.processFBL(rcpt.addr, data)
		case rcptBlackhole:
			// Post-deploy smoke probe: accept, audit-log, and drop. No
			// forwarding, no further processing (chainlink #859).
			s.recordInbound("blackhole")
			log.Printf("inbound.blackhole: from=%s to=%s size_bytes=%d", loghash.Recipient(s.from), loghash.Member(rcpt.addr), len(data))
			entry = inboundLogDraft{classification: "blackhole", disposition: "dropped"}
		}
		s.writeInboundLog(rcpt.addr, data, entry)
	}
	return nil
}

// inboundLogDraft is what each recipient handler returns to the Data()
// loop so the persistent log row can be written once per recipient with
// the classification + attribution already resolved. Fields left empty
// are filled in from the SMTP envelope by writeInboundLog.
type inboundLogDraft struct {
	classification string
	memberDID      string
	payloadSummary string
	disposition    string
	// alreadyLogged signals that the handler wrote its own inbound_messages
	// row (currently only the DMARC path does this, because it needs the
	// row ID before invoking the report handler). When true, writeInboundLog
	// is a no-op so the row isn't double-inserted.
	alreadyLogged bool
}

// writeInboundLog emits one row to the configured logger. Never blocks or
// errors — a failed log write is silently dropped so SMTP delivery is
// never affected.
func (s *inboundSession) writeInboundLog(rcpt string, data []byte, d inboundLogDraft) {
	if s.server.logger == nil {
		return
	}
	if d.alreadyLogged {
		// Handler already persisted the row (DMARC path needs the row ID
		// before firing its callback). Skipping here is what prevents a
		// duplicate audit entry.
		return
	}
	local, domain, _ := splitAddress(rcpt)
	var subject, headers string
	switch d.classification {
	case "reply", "alias-forward", "downstream-smtp", "webhook-enqueue":
		// Member mail belongs in the destination mailbox, not the Relay audit log.
		d.payloadSummary = ""
	default:
		subject, headers = extractHeaders(data)
	}
	entry := InboundLogEntry{
		ReceivedAt:     time.Now().UTC(),
		EnvelopeFrom:   s.from,
		EnvelopeTo:     rcpt,
		LocalPart:      strings.ToLower(local),
		Domain:         strings.ToLower(domain),
		Classification: d.classification,
		MemberDID:      d.memberDID,
		Subject:        subject,
		SizeBytes:      int64(len(data)),
		RawHeaders:     headers,
		PayloadSummary: d.payloadSummary,
		Disposition:    d.disposition,
	}
	// Brief timeout — the logger lives in-process so this is generous.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Recover from any panics in user-supplied loggers so a bad
	// implementation never tears down the SMTP session.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("inbound.log_panic: %v", r)
		}
	}()
	s.server.logger.LogInbound(ctx, entry)
}

// extractHeaders reads the message headers block and returns (subject,
// full_headers_as_string). Best-effort — on parse failure we return
// whatever prefix of data looked header-shaped. Caller handles truncation.
func extractHeaders(data []byte) (subject, headers string) {
	// Header block ends at the first CRLF CRLF (or LF LF).
	// Use bytes.Index to avoid copying the entire (up to 10MB) body to a string.
	end := -1
	for _, sep := range [][]byte{[]byte("\r\n\r\n"), []byte("\n\n")} {
		if i := bytes.Index(data, sep); i >= 0 {
			end = i
			break
		}
	}
	if end < 0 {
		end = len(data)
	}
	headers = string(data[:end])
	// Subject: header (case-insensitive, first match wins).
	for _, line := range strings.Split(headers, "\n") {
		line = strings.TrimRight(line, "\r")
		if len(line) > 8 && strings.EqualFold(line[:8], "Subject:") {
			subject = strings.TrimSpace(line[8:])
			break
		}
	}
	// Cap headers at 16KB so a pathological message can't bloat the row.
	const maxHeaders = 16 * 1024
	if len(headers) > maxHeaders {
		headers = headers[:maxHeaders]
	}
	return subject, headers
}

func (s *inboundSession) preflightApplicationBounces(data []byte) error {
	if s.server.onApplicationBounce == nil || s.server.verpSigner == nil {
		return nil
	}
	var report *DSNReport
	for _, rcpt := range s.rcpts {
		if rcpt.class != rcptVERPBounce {
			continue
		}
		memberHash, recipientHash, err := s.server.verpSigner.ParseAndVerify(rcpt.addr)
		if err != nil || memberHash == aliasVERPMarker || memberHash == verpCanaryMarker {
			continue
		}
		memberDID, found := s.server.memberLookup(context.Background(), memberHash)
		if !found {
			continue
		}
		if report == nil {
			report = ParseDSN(data)
			if report == nil || report.RecipientCount != 1 || report.Action != "failed" ||
				(report.BounceType != "hard" && report.BounceType != "soft") {
				return nil
			}
		}
		if RecipientHashFromAddr(report.OriginalRecipient) != recipientHash {
			continue
		}
		if err := s.server.onApplicationBounce(context.Background(), memberDID, report); err != nil {
			return err
		}
	}
	return nil
}

// processBounce is the original VERP bounce-DSN handling path. Returns a
// log-draft the Data() loop flushes to the inbound audit log.
func (s *inboundSession) processBounce(rcpt string, data []byte) inboundLogDraft {
	var memberHash, recipientHash, issuedDay string

	if s.server.verpSigner != nil {
		// Authenticated VERP path (chainlink #1370 C2): the address must
		// carry a valid HMAC tag generated by our VERPSigner. Addresses in
		// the old (unauthenticated) format are rejected here so forged
		// bounces cannot attribute to any member.
		//
		// Accept-and-log on HMAC failure: the bounce is auditable but
		// does NOT call onBounce / feed Sentinel. This prevents an
		// unauthenticated remote from driving any member's bounce rate.
		mh, rh, ts, err := s.server.verpSigner.parseAndVerifyIssued(rcpt)
		if err != nil {
			log.Printf("inbound.bounce.auth_failed: to=%s from=%s reason=%v", loghash.Member(rcpt), loghash.Recipient(s.from), err)
			return inboundLogDraft{
				classification: "bounce-dsn",
				disposition:    "dropped",
				payloadSummary: "verp auth failed: " + err.Error(),
			}
		}
		// Alias forward-bounce token (chainlink #1100 part 4/5): the
		// marker field can never collide with a 16-hex member hash, so a
		// verified token routes to the alias path BEFORE member lookup —
		// alias bounces must never move member reputation.
		if mh == aliasVERPMarker {
			return s.processAliasBounce(rcpt, rh, data)
		}
		// Signed synthetic health canary: authenticate and freshness-check
		// before member lookup, then drop. This reserved marker can never
		// enter member reputation, feedback, forwarding, or bounce handling.
		if mh == verpCanaryMarker {
			if err := s.server.verpSigner.verifyCanaryFields(mh, rh); err != nil {
				log.Printf("inbound.verp_canary.auth_failed: reason=%v", err)
				return inboundLogDraft{
					classification: "bounce-dsn",
					disposition:    "dropped",
					payloadSummary: err.Error(),
				}
			}
			return inboundLogDraft{
				classification: "verp-canary",
				disposition:    "dropped",
				payloadSummary: "signed VERP pipeline canary",
			}
		}
		memberHash = mh
		recipientHash = rh
		issuedDay = ts
	} else {
		// Legacy unauthenticated path: preserved until verpSigner is
		// configured. No behaviour change for existing deployments.
		mh, rh, ok := ParseVERPBounce(rcpt)
		if !ok {
			log.Printf("inbound.skip: to=%s reason=not_verp_address", loghash.Member(rcpt))
			return inboundLogDraft{classification: "bounce-dsn", disposition: "dropped", payloadSummary: "not a VERP address"}
		}
		memberHash = mh
		recipientHash = rh
	}

	memberDID, found := s.server.memberLookup(context.Background(), memberHash)
	if !found {
		log.Printf("inbound.skip: to=%s member_hash=%s reason=unknown_member", loghash.Member(rcpt), memberHash)
		return inboundLogDraft{classification: "bounce-dsn", disposition: "dropped", payloadSummary: "unknown member hash"}
	}

	report := ParseDSN(data)
	var bounceType, status, details, recipient string
	if report != nil {
		bounceType = report.BounceType
		status = report.Status
		details = report.DiagCode
		recipient = report.OriginalRecipient
		log.Printf("inbound.dsn: member_did=%s bounce_type=%s status=%s action=%s recipient=%s recipient_hash=%s",
			loghash.ForLog(memberDID), bounceType, report.Status, report.Action, loghash.Recipient(recipient), recipientHash)
	} else {
		bounceType = "hard"
		details = "non-DSN bounce message from " + s.from
		log.Printf("inbound.non_dsn: member_did=%s from=%s recipient_hash=%s (treating as hard bounce)",
			loghash.ForLog(memberDID), loghash.Recipient(s.from), recipientHash)
	}

	// Scrub any email-address-shaped tokens out of the details string at
	// ingest (chainlink #1472). A DSN diagnostic or non-DSN "from" line
	// can echo a raw recipient address; without scrubbing it is stored
	// verbatim in feedback_events.details via the bounce handler.
	details = loghash.ScrubAddresses(details)

	// Replay guard. A signed address is fixed per
	// (member, recipient, day) and verifies for verpMaxAge, so a receiving
	// MX can resend one genuine bounce many times. Count each signed bounce
	// once per bounce class; a replay is logged and dropped before it
	// reaches the BounceProcessor or Sentinel. issuedDay is empty on the
	// legacy unsigned path, whose addresses anyone can mint, so the guard
	// adds nothing there. A guard error fails open to the pre-guard
	// behavior rather than losing a genuine bounce.
	if s.server.bounceReplayGuard != nil && issuedDay != "" {
		first, err := s.server.bounceReplayGuard.ClaimVERPBounce(context.Background(), relaystore.VERPBounceClaim{
			MemberDID:     memberDID,
			RecipientHash: recipientHash,
			IssuedDay:     issuedDay,
			BounceClass:   bounceType,
		}, time.Now())
		switch {
		case err != nil:
			log.Printf("inbound.bounce.replay_guard_error: member_did=%s recipient_hash=%s error=%v",
				loghash.ForLog(memberDID), recipientHash, err)
		case !first:
			if s.server.onBounceAddressFailure != nil && bounceType == "hard" &&
				recipient != "" && RecipientHashFromAddr(recipient) == recipientHash &&
				RecipientAddressFailure(status, details) {
				s.server.onBounceAddressFailure(context.Background(), memberDID, recipient, status, details)
			}
			log.Printf("inbound.bounce.replay_dropped: member_did=%s recipient_hash=%s bounce_type=%s from=%s",
				loghash.ForLog(memberDID), recipientHash, bounceType, loghash.Recipient(s.from))
			return inboundLogDraft{
				classification: "bounce-dsn",
				memberDID:      memberDID,
				disposition:    "dropped",
				payloadSummary: fmt.Sprintf("bounce_type=%s replay of an already counted signed bounce", bounceType),
			}
		}
	}

	if s.server.onBounce != nil {
		s.server.onBounce(context.Background(), memberDID, recipient, bounceType, status, details)
	}
	summary := fmt.Sprintf("bounce_type=%s", bounceType)
	if report != nil && report.Status != "" {
		summary += " status=" + report.Status
	}
	return inboundLogDraft{
		classification: "bounce-dsn",
		memberDID:      memberDID,
		payloadSummary: summary,
		disposition:    "processed",
	}
}

// processAliasBounce handles a bounce DSN addressed to a VERIFIED alias
// VERP token (chainlink #1100 part 4/5). The HMAC gate already ran in
// processBounce — idToken here is fields[1] of an address ParseAndVerify
// accepted, so the alias id is authentic and unexpired. Two policies
// apply on top:
//
//   - flag gating: with the alias_forwarding gate off (or never wired)
//     the bounce is logged and dropped without incrementing — the ingest
//     side stays behind the flag just like the outbound side;
//   - record + surface only: the handler increments bounce_count; there
//     is deliberately NO auto-disable here.
func (s *inboundSession) processAliasBounce(rcpt, idToken string, data []byte) inboundLogDraft {
	aliasID, ok := AliasIDFromVERP(aliasVERPMarker, idToken)
	if !ok {
		// Unreachable for tokens we signed (AliasReturnPath always emits a
		// well-formed id field), but decode defensively anyway.
		log.Printf("inbound.alias_bounce.skip: to=%s from=%s reason=malformed_alias_id", loghash.Member(rcpt), loghash.Recipient(s.from))
		return inboundLogDraft{
			classification: "alias-bounce",
			disposition:    "dropped",
			payloadSummary: "malformed alias id token",
		}
	}

	ctx := context.Background()
	if s.server.aliasGate != nil && !s.server.aliasGate(ctx) {
		log.Printf("inbound.alias_bounce.skip: alias_id=%d reason=flag_off", aliasID)
		return inboundLogDraft{
			classification: "alias-bounce",
			disposition:    "dropped",
			payloadSummary: fmt.Sprintf("alias_id=%d alias_forwarding flag off", aliasID),
		}
	}

	report := ParseDSN(data)
	bounceType := "hard"
	if report != nil {
		bounceType = report.BounceType
	}
	log.Printf("inbound.alias_bounce: alias_id=%d bounce_type=%s from=%s", aliasID, bounceType, loghash.Recipient(s.from))

	if s.server.onAliasBounce != nil {
		s.server.onAliasBounce(ctx, aliasID)
	}

	summary := fmt.Sprintf("alias_id=%d bounce_type=%s", aliasID, bounceType)
	if report != nil && report.Status != "" {
		summary += " status=" + report.Status
	}
	return inboundLogDraft{
		classification: "alias-bounce",
		payloadSummary: summary,
		disposition:    "processed",
	}
}

// processSRSBounce handles DSNs coming back to an SRS0 address. The SRS
// reverse lookup gives us the original external sender; we log the event
// so operators can investigate but do NOT try to deliver the DSN back
// (we don't have a clean inbound path for the original sender and many
// receiving MTAs don't retry DSN-to-sender).
func (s *inboundSession) processSRSBounce(rcpt string, data []byte) inboundLogDraft {
	origSender, err := s.server.srs.Reverse(rcpt)
	if err != nil {
		log.Printf("inbound.srs_bounce.skip: to=%s reason=%v", loghash.Member(rcpt), err)
		return inboundLogDraft{classification: "srs-bounce", disposition: "dropped", payloadSummary: err.Error()}
	}
	log.Printf("inbound.srs_bounce: orig_sender=%s from=%s size_bytes=%d",
		loghash.Recipient(origSender), loghash.Recipient(s.from), len(data))
	return inboundLogDraft{
		classification: "srs-bounce",
		payloadSummary: "orig_sender=" + origSender,
		disposition:    "dropped",
	}
}

// processOperator handles inbound postmaster/abuse mail for the relay's
// own domain. When operatorForwardTo is configured we deliver the
// original message verbatim to that mailbox so a human (or provider
// verification click) can act on it. When it's empty we preserve the
// original accept-and-drop behavior — the message is audited but not
// forwarded.
//
// Envelope-from is preserved end-to-end so DMARC aligns at the
// receiving mailbox the same way it did at atmos.email. The forwarder
// is the same pipeline used for member-reply forwarding; we don't
// rewrite the envelope sender for operator mail (no bounce loop
// concern — the forwarded address belongs to the operator, and any
// bounces legitimately route back to the original sender).
func (s *inboundSession) processOperator(rcpt string, data []byte) inboundLogDraft {
	// DMARC aggregate report detection runs first. Reports arrive at
	// postmaster@ (or the published rua mailbox), which is otherwise
	// indistinguishable from human operator mail at RCPT time. If the body
	// parses as a DMARC report, we classify and persist the report, then
	// FALL THROUGH to operator forwarding so a human still gets the mail.
	// Detection is best-effort: a parse failure is "not DMARC, treat as
	// operator mail" — never a hard error.
	if draft, ok := s.processDMARCReport(rcpt, data); ok {
		s.continueOperatorForward(rcpt, data, "dmarc")
		return draft
	}

	local, _, _ := splitAddress(rcpt)
	dest := s.server.operatorMailRecipients.Recipient(strings.ToLower(local), s.server.operatorForwardTo)
	if dest == "" || s.server.forwarder == nil {
		return inboundLogDraft{classification: "operator", disposition: "dropped"}
	}
	if err := validateNoSmuggling(data); err != nil {
		log.Printf("inbound.operator.reject: from=%s to=%s reason=smuggling_guard error=%v",
			loghash.Recipient(s.from), loghash.Member(rcpt), err)
		return inboundLogDraft{
			classification: "operator",
			disposition:    "dropped",
			payloadSummary: fmt.Sprintf("smuggling guard: %v", err),
		}
	}
	log.Printf("inbound.operator.forward: from=%s to=%s forward_to=%s size_bytes=%d",
		loghash.Recipient(s.from), loghash.Member(rcpt), loghash.Member(dest), len(data))
	if err := s.server.forwarder.Forward(context.Background(), s.from, dest, data); err != nil {
		s.recordForward("failed")
		log.Printf("inbound.operator.forward_error: to=%s forward_to=%s error=%v", loghash.Member(rcpt), loghash.Member(dest), err)
		// Soft-fail: provider verification mail is one-shot; making the
		// sender retry a 4xx against their own schedule is fine and
		// avoids a silent drop on a transient upstream hiccup.
		return inboundLogDraft{
			classification: "operator",
			disposition:    "dropped",
			payloadSummary: fmt.Sprintf("forward failed: %v", err),
		}
	}
	s.recordForward("sent")
	return inboundLogDraft{classification: "operator", disposition: "forwarded"}
}

// processDMARCReport attempts to parse data as a DMARC aggregate report.
// On a successful parse it writes the inbound_messages row immediately so
// the DMARC handler can be invoked with the persisted row's ID (the row
// links dmarc_reports.inbound_id back to the audit log entry). On parse
// failure it returns ok=false and the caller falls through to the normal
// operator path.
//
// A 5-second timeout caps the parse step so a pathological input (deeply
// nested archive, slow gzip stream) can't pin the inbound SMTP goroutine.
// The parser itself is bounded by MaxDMARCReportSize and recursion depth
// — the timeout is defense-in-depth, not the primary guard.
//
// Handler errors are logged but never bubbled out: the SMTP session has
// already accepted the data, and rejecting now would force a retry that
// reporters don't perform.
func (s *inboundSession) processDMARCReport(rcpt string, data []byte) (inboundLogDraft, bool) {
	parseCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	type parseResult struct {
		report *dmarc.AggregateReport
		err    error
	}
	resCh := make(chan parseResult, 1)
	go func() {
		// Recover so a parser panic on hostile input cannot tear down the
		// SMTP session. The parser is stdlib-only and shouldn't panic, but
		// the input is attacker-controlled — belt-and-braces.
		defer func() {
			if r := recover(); r != nil {
				resCh <- parseResult{nil, fmt.Errorf("dmarc parse panic: %v", r)}
			}
		}()
		rpt, err := dmarc.Parse(data)
		resCh <- parseResult{rpt, err}
	}()

	var res parseResult
	select {
	case res = <-resCh:
	case <-parseCtx.Done():
		log.Printf("inbound.dmarc.parse_timeout: to=%s from=%s size_bytes=%d", loghash.Member(rcpt), loghash.Recipient(s.from), len(data))
		return inboundLogDraft{}, false
	}
	if res.err != nil || res.report == nil {
		// "Not a DMARC report" is the common case for postmaster mail and
		// not worth a log line. The caller continues with the normal
		// operator path.
		return inboundLogDraft{}, false
	}

	report := res.report
	if s.server.dmarcVerifier == nil {
		log.Printf("inbound.dmarc.untrusted: reason=reporter_verifier_unconfigured")
		return inboundLogDraft{}, false
	}
	reporter, err := s.server.dmarcVerifier.Verify(parseCtx, data)
	if err != nil {
		log.Printf("inbound.dmarc.untrusted: from=%s reason=%v", loghash.Recipient(s.from), err)
		return inboundLogDraft{}, false
	}
	report.AuthenticatedReporter = reporter
	summary := fmt.Sprintf("reporter=%s org=%s domain=%s records=%d", reporter,
		report.ReportMetadata.OrgName, report.PolicyPublished.Domain, len(report.Records))
	log.Printf("inbound.dmarc.parsed: to=%s from=%s %s", loghash.Member(rcpt), loghash.Recipient(s.from), summary)

	// Persist the inbound row eagerly so the DMARC handler can link
	// dmarc_reports.inbound_id back to this audit entry. If the logger
	// doesn't support the ID-returning extension we pass 0 to the handler,
	// matching the dmarc_reports.inbound_id=0 backfill convention.
	draft := inboundLogDraft{
		classification: "dmarc-aggregate",
		payloadSummary: summary,
		disposition:    "processed",
	}

	var inboundID int64
	if logger, ok := s.server.logger.(InboundLoggerWithID); ok {
		entry := s.buildLogEntry(rcpt, data, draft)
		writeCtx, writeCancel := context.WithTimeout(context.Background(), 5*time.Second)
		id, written := s.callLogReturningID(writeCtx, logger, entry)
		writeCancel()
		if written {
			inboundID = id
			draft.alreadyLogged = true
		}
	}

	if s.server.dmarcHandler != nil {
		handlerCtx, handlerCancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := s.callDMARCHandler(handlerCtx, inboundID, report)
		handlerCancel()
		if err != nil {
			log.Printf("inbound.dmarc.handler_error: org=%s domain=%s error=%v",
				report.ReportMetadata.OrgName, report.PolicyPublished.Domain, err)
		}
	}

	return draft, true
}

// continueOperatorForward runs the same external-forward step as the
// non-DMARC operator path. Extracted so processOperator can call it after
// DMARC detection without duplicating the forwarder error handling.
func (s *inboundSession) continueOperatorForward(rcpt string, data []byte, category string) {
	dest := s.server.operatorMailRecipients.Recipient(category, s.server.operatorForwardTo)
	if dest == "" || s.server.forwarder == nil {
		return
	}
	if err := validateNoSmuggling(data); err != nil {
		log.Printf("inbound.operator.reject: from=%s to=%s reason=smuggling_guard error=%v",
			loghash.Recipient(s.from), loghash.Member(rcpt), err)
		return
	}
	log.Printf("inbound.operator.forward: from=%s to=%s forward_to=%s size_bytes=%d",
		loghash.Recipient(s.from), loghash.Member(rcpt), loghash.Member(dest), len(data))
	if err := s.server.forwarder.Forward(context.Background(), s.from, dest, data); err != nil {
		s.recordForward("failed")
		log.Printf("inbound.operator.forward_error: to=%s forward_to=%s error=%v", loghash.Member(rcpt), loghash.Member(dest), err)
		return
	}
	s.recordForward("sent")
}

// callDMARCHandler wraps the handler in a panic recover so a buggy
// implementation can't crash the SMTP goroutine. Errors propagate to the
// caller (which logs them) — panics are converted to a returned error.
func (s *inboundSession) callDMARCHandler(ctx context.Context, inboundID int64, report *dmarc.AggregateReport) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("dmarc handler panic: %v", r)
		}
	}()
	return s.server.dmarcHandler(ctx, inboundID, report)
}

// callLogReturningID wraps the optional logger extension with a recover so
// a panic in the storage layer cannot tear down the SMTP session.
func (s *inboundSession) callLogReturningID(ctx context.Context, logger InboundLoggerWithID, entry InboundLogEntry) (id int64, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("inbound.dmarc.log_panic: %v", r)
			id, ok = 0, false
		}
	}()
	return logger.LogInboundReturningID(ctx, entry)
}

// buildLogEntry constructs the InboundLogEntry for a draft without writing
// it. Used by the DMARC path which needs to persist eagerly to capture the
// row ID, then suppress the standard writeInboundLog double-write.
func (s *inboundSession) buildLogEntry(rcpt string, data []byte, d inboundLogDraft) InboundLogEntry {
	local, domain, _ := splitAddress(rcpt)
	subject, headers := extractHeaders(data)
	return InboundLogEntry{
		ReceivedAt:     time.Now().UTC(),
		EnvelopeFrom:   s.from,
		EnvelopeTo:     rcpt,
		LocalPart:      strings.ToLower(local),
		Domain:         strings.ToLower(domain),
		Classification: d.classification,
		MemberDID:      d.memberDID,
		Subject:        subject,
		SizeBytes:      int64(len(data)),
		RawHeaders:     headers,
		PayloadSummary: d.payloadSummary,
		Disposition:    d.disposition,
	}
}

func (s *inboundSession) forwardReply(rcpt, forwardTo string, data []byte) error {
	return s.forwardVia(rcpt, forwardTo, data, func(ctx context.Context) error {
		return s.server.forwarder.Forward(ctx, s.from, forwardTo, data)
	})
}

// forwardAliasMessage delivers one independent copy to every alias target.
// With a VERPSigner configured AND a forwarder that supports verbatim
// envelope senders, each outbound envelope is a signed alias VERP token bound
// to the alias id, so any target's bounce attributes back to the alias. A
// partial failure is returned only after every target has been attempted.
func (s *inboundSession) forwardAliasMessage(rcpt inboundRcpt, data []byte) error {
	var firstErr error
	for _, target := range rcpt.aliasTargets {
		if err := s.forwardAliasTarget(rcpt, target, data); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *inboundSession) forwardAliasTarget(rcpt inboundRcpt, target string, data []byte) error {
	esf, ok := s.server.forwarder.(EnvelopeSenderForwarder)
	if s.server.verpSigner == nil || !ok {
		return s.forwardReply(rcpt.addr, target, data)
	}
	envSender := s.server.verpSigner.AliasReturnPath(rcpt.aliasID, s.server.domain)
	return s.forwardVia(rcpt.addr, target, data, func(ctx context.Context) error {
		return esf.ForwardWithEnvelopeSender(ctx, envSender, target, data)
	})
}

// forwardVia runs the shared inbound-forward wrapper (redacted logging,
// smuggling guard, SMTP error translation, forward metrics) around the
// supplied delivery step. forwardReply and forwardAliasMessage differ
// only in how the envelope sender is derived.
func (s *inboundSession) forwardVia(rcpt, forwardTo string, data []byte, do func(ctx context.Context) error) error {
	// chainlink #804 roadmap item 1: from is an outside-world sender,
	// rcpt + forwardTo are both member-class addresses (member's inbox
	// + their configured forwarding destination). Redact accordingly.
	fromRedacted := loghash.Recipient(s.from)
	rcptRedacted := loghash.Member(rcpt)
	forwardRedacted := loghash.Member(forwardTo)
	log.Printf("inbound.reply: from=%s to=%s forward_to=%s size_bytes=%d",
		fromRedacted, rcptRedacted, forwardRedacted, len(data))
	if err := validateNoSmuggling(data); err != nil {
		log.Printf("inbound.reply.reject: from=%s to=%s reason=smuggling_guard error=%v",
			fromRedacted, rcptRedacted, err)
		return &smtp.SMTPError{
			Code:         554,
			EnhancedCode: smtp.EnhancedCode{5, 6, 0},
			Message:      "message body contains non-canonical line endings (RFC 5321 §2.3.7 requires CRLF)",
		}
	}
	if err := do(context.Background()); err != nil {
		s.recordForward("failed")
		log.Printf("inbound.forward_error: to=%s forward_to=%s error=%v", rcptRedacted, forwardRedacted, err)
		// Any forwarding failure → 4xx so the sending MTA retries. Even
		// permanent-upstream 5xx is translated to 4xx here because the
		// message hasn't been durably accepted yet and a client-side retry
		// is preferable to a silent drop.
		return &smtp.SMTPError{
			Code:         451,
			EnhancedCode: smtp.EnhancedCode{4, 4, 1},
			Message:      fmt.Sprintf("temporary forwarding failure: %v", err),
		}
	}
	s.recordForward("sent")
	return nil
}

// enqueueWebhookDelivery accepts-then-queues an inbound message for
// webhook delivery (chainlink #1528 P3). It runs the SAME guards the
// forward path runs (smuggling guard, loop-marker detection, hop-count
// cap) so a looping or smuggled message is rejected at SMTP rather than
// enqueued. The payload is the raw RFC 5322 bytes as received by the
// DATA handler — exactly the bytes the forwarder would receive, before
// any prepended Received/loop-marker trace headers (the webhook payload
// IS the message body, not a forwarded copy).
//
// Size over the cap → 552 5.3.4 (same code go-smtp uses for oversized
// inbound — consistency beats invention). Enqueue INSERT failure → 451
// tempfail (never 250-then-drop — failure honesty: the sending MTA owns
// the retry/bounce so no backscatter from the warmed pool).
//
// authResults is "" today: the relay's inbound path does NOT produce an
// Authentication-Results header (no SPF/DKIM/DMARC computation at ingest).
// The field is
// stored via the P1 accessor for the P2 worker to include in the webhook
// POST when a future change computes it; P3 reuses what exists (nothing)
// and does NOT recompute.
func (s *inboundSession) enqueueWebhookDelivery(rcpt inboundRcpt, data []byte) error {
	// Size cap (same code as oversized inbound: 552 5.3.4).
	if int64(len(data)) > WebhookPayloadSizeCap {
		log.Printf("inbound.webhook.oversized: to=%s from=%s size_bytes=%d cap=%d",
			loghash.Member(rcpt.addr), loghash.Recipient(s.from), len(data), WebhookPayloadSizeCap)
		return &smtp.SMTPError{
			Code:         552,
			EnhancedCode: smtp.EnhancedCode{5, 3, 4},
			Message:      "message size exceeds webhook payload cap",
		}
	}

	// Smuggling guard (same as forwardVia — non-canonical line endings
	// must not be enqueued to a webhook endpoint).
	if err := validateNoSmuggling(data); err != nil {
		log.Printf("inbound.webhook.reject: from=%s to=%s reason=smuggling_guard error=%v",
			loghash.Recipient(s.from), loghash.Member(rcpt.addr), err)
		return &smtp.SMTPError{
			Code:         554,
			EnhancedCode: smtp.EnhancedCode{5, 6, 0},
			Message:      "message body contains non-canonical line endings (RFC 5321 §2.3.7 requires CRLF)",
		}
	}

	// Loop-marker / hop-count guard (same as Forwarder.checkLoops). The
	// marker is bound to the alias address (rcpt.addr) so a message that
	// was previously forwarded by THIS relay for the same recipient is
	// refused — the webhook endpoint could trigger a re-send that loops.
	// The SRS rewriter is the same instance the forwarder uses.
	if s.server.srs != nil {
		marker := s.server.srs.hashField(forwardMarkerPayload + "\x00" + rcpt.addr)
		if marker != "" {
			if v, ok := getHeaderValue(data, atmosForwardedHeader); ok &&
				hmac.Equal([]byte(strings.TrimSpace(v)), []byte(marker)) {
				log.Printf("inbound.webhook.reject: from=%s to=%s reason=loop_marker",
					loghash.Recipient(s.from), loghash.Member(rcpt.addr))
				return &smtp.SMTPError{
					Code:         451,
					EnhancedCode: smtp.EnhancedCode{4, 4, 1},
					Message:      "temporary forwarding failure: loop detected",
				}
			}
		}
	}
	if hops := countReceivedHeaders(data); hops > forwardMaxHops {
		log.Printf("inbound.webhook.reject: from=%s to=%s reason=hop_count hops=%d",
			loghash.Recipient(s.from), loghash.Member(rcpt.addr), hops)
		return &smtp.SMTPError{
			Code:         451,
			EnhancedCode: smtp.EnhancedCode{4, 4, 1},
			Message:      "temporary forwarding failure: hop limit exceeded",
		}
	}

	log.Printf("inbound.webhook.enqueue: from=%s to=%s endpoint_id=%d alias_id=%d size_bytes=%d",
		loghash.Recipient(s.from), loghash.Member(rcpt.addr), rcpt.webhookEndpointID, rcpt.aliasID, len(data))

	// authResults is "" — the relay's inbound path does not compute
	// SPF/DKIM/DMARC at ingest. Reuse, do NOT recompute.
	if err := s.server.webhookEnqueuer(context.Background(),
		rcpt.webhookEndpointID, rcpt.aliasID, data, s.from, rcpt.addr, "",
	); err != nil {
		log.Printf("inbound.webhook.enqueue_error: to=%s error=%v", loghash.Member(rcpt.addr), err)
		return &smtp.SMTPError{
			Code:         451,
			EnhancedCode: smtp.EnhancedCode{4, 4, 1},
			Message:      "temporary webhook enqueue failure",
		}
	}
	return nil
}

// processFBL handles an inbound ARF feedback-report. Parses the report,
// resolves the sending member via the X-Atmos-Member-Did header we stamp
// on every outbound message, and fires onComplaint so upstream code can
// emit an Osprey event and/or apply local policy.
//
// The whole pipeline is best-effort: malformed reports, unknown members,
// and missing headers are logged but never reject the inbound SMTP
// session (providers don't retry on 5xx, so we accept everything and
// drop what we can't use). The worst case is a complaint we ignore —
// not a complaint we never see.
func (s *inboundSession) processFBL(rcpt string, data []byte) inboundLogDraft {
	// Preserve a copy for human review when operator forwarding is configured.
	// This uses the existing smuggling-checked forward path; without it, only
	// the sanitized inbound summary is retained.
	s.continueOperatorForward(rcpt, data, "fbl")
	report, err := arf.Parse(data)
	if err != nil {
		// Distinguish "this isn't even ARF" from "ARF but broken" so the
		// log tells operators whether providers are mis-sending or we have
		// a parser gap.
		if errors.Is(err, arf.ErrNotFeedbackReport) {
			log.Printf("inbound.fbl.skip: to=%s reason=not_feedback_report from=%s", loghash.Member(rcpt), loghash.Recipient(s.from))
			return inboundLogDraft{classification: "fbl-arf", disposition: "dropped", payloadSummary: "not a feedback-report"}
		}
		log.Printf("inbound.fbl.parse_error: to=%s from=%s error=%v", loghash.Member(rcpt), loghash.Recipient(s.from), err)
		return inboundLogDraft{classification: "fbl-arf", disposition: "dropped", payloadSummary: "parse error: " + err.Error()}
	}

	memberDID := report.MemberDID()
	if memberDID == "" {
		// No X-Atmos-Member-Did header in the original message. Either the
		// provider redacted Part 3 (Gmail does this for ~5% of reports) or
		// the reported message predates our stamping the header. Either
		// way, we can't attribute it — log and drop.
		log.Printf("inbound.fbl.unattributed: from=%s feedback_type=%s reported_domain=%s",
			loghash.Recipient(s.from), report.FeedbackType, report.ReportedDomain)
		return inboundLogDraft{
			classification: "fbl-arf",
			disposition:    "dropped",
			payloadSummary: fmt.Sprintf("Feedback-Type: %s, unattributed (no X-Atmos-Member-Did)", report.FeedbackType),
		}
	}

	// Optional: only accept complaints for members we actually know about.
	// Guards against spoofed reports naming arbitrary DIDs in an attempt
	// to poison our reputation tracking.
	if s.server.memberByDID != nil && !s.server.memberByDID(context.Background(), memberDID) {
		log.Printf("inbound.fbl.unknown_member: did=%s from=%s", loghash.ForLog(memberDID), loghash.Recipient(s.from))
		return inboundLogDraft{
			classification: "fbl-arf",
			memberDID:      memberDID,
			disposition:    "dropped",
			payloadSummary: "unknown member DID",
		}
	}

	// Both the reviewed source policy and operator DKIM must pass before
	// attribution. Failed checks still accept and summarize the report, and
	// operator forwarding retains the original when configured.
	if !s.fblPassesAuth(memberDID, report) {
		log.Printf("inbound.fbl.auth_failed: did=%s from=%s remote_ip=%s reason=authenticity_gate",
			loghash.ForLog(memberDID), loghash.Recipient(s.from), loghash.Member(s.remoteIP))
		return inboundLogDraft{
			classification: "fbl-arf",
			memberDID:      memberDID,
			disposition:    "unattributed",
			payloadSummary: fmt.Sprintf("Feedback-Type: %s, accepted without reputation attribution (authentication failed)", report.FeedbackType),
		}
	}
	if !isReputationFBLType(report.FeedbackType) {
		return inboundLogDraft{
			classification: "fbl-arf", memberDID: memberDID, disposition: "ignored",
			payloadSummary: fmt.Sprintf("Feedback-Type: %s, no complaint attribution", report.FeedbackType),
		}
	}
	if s.server.fblReportProcessor == nil || strings.TrimSpace(report.OriginalMessageID) == "" {
		log.Printf("inbound.fbl.replay_guard_unavailable: did=%s message_id_present=%t",
			loghash.ForLog(memberDID), strings.TrimSpace(report.OriginalMessageID) != "")
		return inboundLogDraft{
			classification: "fbl-arf", memberDID: memberDID, disposition: "unattributed",
			payloadSummary: fmt.Sprintf("Feedback-Type: %s, replay guard or original Message-ID unavailable", report.FeedbackType),
		}
	}
	recipientHash := ""
	if hash := RecipientHashFromVERPAddress(report.OriginalMailFrom); hash != "" {
		// The trusted provider's original envelope sender carries the VERP
		// hash needed to disambiguate fan-out without storing an address.
		recipientHash = hash
	}
	claimed, recipientMatched, suppressionChanged, claimErr := s.server.fblReportProcessor.ProcessFBLReport(
		context.Background(), memberDID, report.OriginalMessageID,
		report.OriginalRcptTo, recipientHash, report.FeedbackType)
	if claimErr != nil {
		log.Printf("inbound.fbl.replay_claim_error: did=%s error=%v", loghash.ForLog(memberDID), claimErr)
		return inboundLogDraft{classification: "fbl-arf", memberDID: memberDID, disposition: "unattributed", payloadSummary: "authenticated feedback; replay claim failed"}
	}
	if !claimed {
		log.Printf("inbound.fbl.replay: did=%s message_id=%s", loghash.ForLog(memberDID), loghash.ForLog(report.OriginalMessageID))
		return inboundLogDraft{classification: "fbl-arf", memberDID: memberDID, disposition: "duplicate", payloadSummary: "authenticated feedback already processed"}
	}
	result := "missing"
	if recipientMatched {
		result = "matched"
	}
	if s.server.metrics != nil {
		s.server.metrics.RecordFBLRecipientResolution(result)
	}
	if suppressionChanged && s.server.metrics != nil {
		source := relaystore.SuppressionSourceFBL
		if strings.EqualFold(report.FeedbackType, "abuse") {
			source = relaystore.SuppressionSourceComplaint
		}
		s.server.metrics.RecordSuppression(source)
	}

	senderDomain := report.SenderDomain()
	recipientDomain := strings.ToLower(report.ReportedDomain)
	// Prefer the reporting provider's domain derived from the recipient
	// address (complainer@gmail.com → gmail.com) when we have it —
	// ReportedDomain is usually OUR sending domain, not the provider's.
	if idx := strings.LastIndex(report.OriginalRcptTo, "@"); idx != -1 {
		if d := strings.ToLower(report.OriginalRcptTo[idx+1:]); d != "" {
			recipientDomain = d
		}
	}

	log.Printf("inbound.fbl: member_did=%s feedback_type=%s sender_domain=%s recipient_domain=%s provider=%q message_id=%s",
		loghash.ForLog(memberDID), report.FeedbackType, senderDomain, recipientDomain, report.UserAgent, loghash.ForLog(report.OriginalMessageID))

	if s.server.onComplaint != nil {
		s.server.onComplaint(context.Background(), memberDID, senderDomain, recipientDomain, report.FeedbackType, report.UserAgent, report.ArrivalDate)
	}
	summary := fmt.Sprintf("Feedback-Type: %s", report.FeedbackType)
	if report.SourceIP != "" {
		summary += ", Source-IP: " + report.SourceIP
	}
	if report.UserAgent != "" {
		summary += ", UA: " + report.UserAgent
	}
	return inboundLogDraft{
		classification: "fbl-arf",
		memberDID:      memberDID,
		payloadSummary: summary,
		disposition:    "processed",
	}
}

func isReputationFBLType(feedbackType string) bool {
	switch strings.ToLower(strings.TrimSpace(feedbackType)) {
	case "abuse", "fraud", "virus":
		return true
	default:
		return false
	}
}

// fblPassesAuth requires a uniquely parseable identity covered by operator DKIM.
// A configured source-IP policy further restricts authenticated complaints.
func (s *inboundSession) fblPassesAuth(memberDID string, report *arf.Report) bool {
	if s.server.fblSourcePolicyInvalid {
		log.Printf("inbound.fbl.auth.source_policy_invalid: did=%s reputation_attribution=disabled", loghash.ForLog(memberDID))
		return false
	}
	if s.server.fblVerifier == nil {
		log.Printf("inbound.fbl.auth.dkim_verifier_missing: did=%s reputation_attribution=disabled", loghash.ForLog(memberDID))
		return false
	}
	if len(s.server.fblAllowedCIDRs) > 0 {
		ip := net.ParseIP(s.remoteIP)
		if ip == nil {
			log.Printf("inbound.fbl.auth.ip_parse_failed: did=%s remote_ip=%q", loghash.ForLog(memberDID), loghash.Member(s.remoteIP))
			return false
		}
		inList := false
		for _, cidr := range s.server.fblAllowedCIDRs {
			if cidr.Contains(ip) {
				inList = true
				break
			}
		}
		if !inList {
			log.Printf("inbound.fbl.auth.ip_not_allowed: did=%s remote_ip=%s", loghash.ForLog(memberDID), loghash.Member(s.remoteIP))
			return false
		}
	}
	if len(report.OriginalRaw) == 0 {
		log.Printf("inbound.fbl.auth.no_original_raw: did=%s (provider redacted Part 3; cannot verify DKIM)", loghash.ForLog(memberDID))
		return false
	}
	if !fblOriginalAttributionSafe(report.OriginalRaw, report.OriginalMessageID, memberDID) {
		log.Printf("inbound.fbl.auth.ambiguous_original_headers: did=%s", loghash.ForLog(memberDID))
		return false
	}
	if !s.server.fblVerifier(report.OriginalRaw) {
		log.Printf("inbound.fbl.auth.dkim_fail: did=%s from=%s", loghash.ForLog(memberDID), loghash.Recipient(s.from))
		return false
	}

	return true
}

func fblOriginalAttributionSafe(raw []byte, expectedMessageID, expectedDID string) bool {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return false
	}
	ids := msg.Header[textproto.CanonicalMIMEHeaderKey("Message-ID")]
	dids := msg.Header[textproto.CanonicalMIMEHeaderKey("X-Atmos-Member-Did")]
	if len(ids) != 1 || len(dids) != 1 ||
		strings.TrimSpace(ids[0]) != strings.TrimSpace(expectedMessageID) ||
		strings.TrimSpace(dids[0]) != strings.TrimSpace(expectedDID) {
		return false
	}
	return true
}

func (s *inboundSession) recordInbound(class string) {
	if s.server.metrics != nil {
		s.server.metrics.RecordInbound(class)
	}
}

func (s *inboundSession) recordForward(status string) {
	if s.server.metrics != nil {
		s.server.metrics.RecordForward(status)
	}
}

func (s *inboundSession) Reset() {
	s.from = ""
	s.rcpts = nil
}

func (s *inboundSession) Logout() error { return nil }

// MemberHashFromDID computes the VERP hash for a member DID.
// This is the same hash used in VERPReturnPath.
func MemberHashFromDID(did string) string {
	h := sha256.Sum256([]byte(did))
	return hex.EncodeToString(h[:8])
}

// RecipientHashFromAddr computes the VERP hash for a recipient address.
func RecipientHashFromAddr(addr string) string {
	h := sha256.Sum256([]byte(addr))
	return hex.EncodeToString(h[:8])
}

// RecipientHashFromVERPAddress extracts the recipient hash from an envelope
// Return-Path without accepting arbitrary local-part shapes.
func RecipientHashFromVERPAddress(addr string) string {
	addr = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(addr), ">"), "<")
	parts := strings.SplitN(addr, "@", 2)
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "bounces+") {
		return ""
	}
	fields := strings.Split(strings.TrimPrefix(parts[0], "bounces+"), "+")
	if len(fields) != 2 && len(fields) != 4 {
		return ""
	}
	if len(fields[0]) != 16 || len(fields[1]) != 16 {
		return ""
	}
	if _, err := hex.DecodeString(fields[0]); err != nil {
		return ""
	}
	if _, err := hex.DecodeString(fields[1]); err != nil {
		return ""
	}
	return strings.ToLower(fields[1])
}
