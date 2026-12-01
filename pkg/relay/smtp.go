// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/mail"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
)

const memberStatusPath = "/member/status"

// MemberStatusEndpoint returns the deployment-local, API-key-authenticated
// status surface used in SMTP remediation. An empty or unsafe base stays
// relative so staging and self-hosted credentials are never directed to the
// production relay (or to an unrelated authority from malformed config).
func MemberStatusEndpoint(publicBaseURL string) string {
	base := strings.TrimSpace(publicBaseURL)
	u, err := url.Parse(base)
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil || u.Scheme != "https" {
		return memberStatusPath
	}
	u.Path = strings.TrimRight(u.Path, "/") + memberStatusPath
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// SMTPConfig holds configuration for the SMTP submission server.
type SMTPConfig struct {
	ListenAddr          string
	Domain              string // relay domain (e.g. "atmos.email")
	MemberStatusBaseURL string // deployment-local public infra origin
	TLSConfig           *tls.Config
	MaxMsgSize          int64         // max message size in bytes (default 10MB)
	ReadTimeout         time.Duration // default 60s
}

// MemberLookupFunc returns a member and all their domains for SMTP AUTH.
// The auth handler iterates domains to match the API key, resolving to a
// specific domain for the session. Returns nil if the DID is not found.
type MemberLookupFunc func(ctx context.Context, did string) (*MemberWithDomains, error)

// AccountClassLookupFunc returns the current operator-controlled sender
// profile for an already-authenticated DID. Production wires a narrow store
// lookup here: MAIL FROM must not repeat AUTH's DKIM parsing, API-key loading,
// and domain reconstruction on every RSET/message cycle.
type AccountClassLookupFunc func(ctx context.Context, did string) (string, error)

// MemberWithDomains is the DID-level member info plus all registered domains.
// Returned by MemberLookupFunc so AUTH can match the API key to a domain.
type MemberWithDomains struct {
	DID         string
	Status      string
	SendCount   int64
	HourlyLimit int
	DailyLimit  int
	// Plan is the member's commercial tier — propagated into AuthMember
	// on AUTH and consumed by the per-tier rate limiter. Empty falls
	// back to self-host at the call site. chainlink #533.
	Plan string
	// AccountClass is the operator-approved sender policy profile. It is
	// intentionally independent from Plan; only the enterprise profile has
	// narrow recipient-domain-spray and static hourly velocity exceptions.
	AccountClass string
	CreatedAt    time.Time
	// FoundingMember marks a member carrying the permanent founding-seat
	// entitlement (chainlink #882). Propagated into AuthMember on AUTH so the
	// send path can resolve the founder account-limit floor via the entitlements
	// resolver — the seat grant is orthogonal to Plan (#989).
	FoundingMember bool
	// WarmingOverride is the operator-pinned warming tier (chainlink
	// #665): "warming", "ramping", "warmed", or "" when the tier follows
	// the age-based curve. Propagated into AuthMember on AUTH so the
	// send path resolves warming limits via the *WithOverride variants.
	WarmingOverride string
	Domains         []DomainInfo
	// APIKeys are the member's account-owned, non-revoked API keys
	// (chainlink #350). Auth verifies a presented Bearer/SMTP key against
	// these FIRST (MatchAPIKey), falling back to the legacy per-domain
	// Domains[i].APIKeyHash during cutover. Empty on a member that has no
	// api_keys rows yet (e.g. the backfill migration hasn't run) — the
	// fallback keeps them authenticating.
	APIKeys []APIKeyAuth
}

// DomainInfo holds domain-level credentials for SMTP AUTH matching.
type DomainInfo struct {
	Domain       string
	APIKeyHash   []byte
	DKIMKeys     *DKIMKeys
	DKIMSelector string
	CreatedAt    time.Time
	// WarmStartAt is the operator-advanceable warming clock for this domain
	// (chainlink #551/#552). Zero value means "use CreatedAt" — the fall-back
	// preserves pre-migration behavior for rows that haven't been backfilled.
	WarmStartAt time.Time
	// WarmingOverride is the per-domain operator warming-tier override
	// (chainlink #1223). "" = none; takes precedence over the account-level
	// override when resolving this domain's warming gate.
	WarmingOverride string
	// Optional per-domain ceilings. Zero means inherit the account limits;
	// the submission path always takes min(account, domain).
	HourlyLimitOverride int
	DailyLimitOverride  int
}

// APIKeyAuth is the lean, auth-path view of a relaystore.APIKey: just the
// bcrypt hash, the opaque key id (for last-used stamping), and the scope.
// The relay package deliberately does not import relaystore, so the Lookup
// adapter projects relaystore.APIKey into this shape.
type APIKeyAuth struct {
	// ID is the opaque api_keys.id — used to stamp last_used_at on a
	// successful match. Never a secret.
	ID string
	// Hash is the bcrypt hash of the key (relaystore api_keys.key_hash).
	Hash []byte
	// ScopeDomain pins the single domain the key may send From:. Empty
	// string is the all-account-domains sentinel.
	ScopeDomain string
}

// APIKeyMatch is the result of matching a presented key against a member's
// credentials. Returned by MatchAPIKey so every auth site enforces scope the
// same way.
type APIKeyMatch struct {
	// KeyID is the matched api_keys.id, or "" when the match came from the
	// legacy member_domains.api_key_hash cutover fallback (which has no
	// api_keys row to stamp).
	KeyID string
	// ScopeDomain is the single domain the key may send From: when
	// AllDomains is false. Empty + AllDomains=true means any owned domain.
	ScopeDomain string
	// AllDomains is true for an account-scoped key (scope_domain == '').
	AllDomains bool
}

// PermitsDomain reports whether a key with this match may send From: the
// given domain. Account-scoped keys permit any domain (the caller separately
// verifies the domain is owned by the member); domain-scoped keys permit only
// their exact scope_domain. Case-insensitive.
func (m APIKeyMatch) PermitsDomain(domain string) bool {
	if m.AllDomains {
		return true
	}
	return strings.EqualFold(m.ScopeDomain, domain)
}

// AuthMember is the resolved member for a specific domain in this SMTP session.
// Constructed during AUTH by matching the API key to a domain.
type AuthMember struct {
	DID          string
	Domain       string
	Status       string
	SendCount    int64
	DKIMKeys     *DKIMKeys
	DKIMSelector string
	HourlyLimit  int
	DailyLimit   int
	// Plan is the member's commercial tier ("self-host", "personal",
	// "business", "agency"). Empty string resolves to self-host at the
	// rate-limit call site so a missing column never silently unlocks a
	// higher tier. Drives the per-tier monthly quota + self-host hourly
	// hard ceiling (chainlink #533).
	Plan string
	// AccountClass carries the sender policy profile into all submission paths.
	// Empty is treated as standard by the policy gate.
	AccountClass string
	// FoundingMember marks a member carrying the permanent founding-seat
	// entitlement (chainlink #882). The send path floors a founder's account
	// ceiling at the founder grant (100/1000) via the entitlements resolver,
	// regardless of the stored hourly/daily columns, so a runtime-stamped
	// founder isn't throttled to the free default (#989). Orthogonal to Plan.
	FoundingMember bool
	// CreatedAt is the ACCOUNT's creation time — drives the account-wide
	// warming curve + per-DID rate ceiling.
	CreatedAt time.Time
	// DomainCreatedAt is the SENDING domain's creation time (chainlink
	// #929). Drives the per-domain warming gate so a brand-new domain on an
	// old/warmed account ramps on its own curve and cannot ride the
	// account's warmth. Zero value falls back to CreatedAt at the call site.
	DomainCreatedAt time.Time
	// DomainWarmStartAt is the operator-advanceable warming clock for the
	// sending domain (chainlink #992 / #551 / #552). When non-zero this
	// overrides DomainCreatedAt as the origin of the domain's warming curve,
	// allowing an operator to advance (or reset) the ramp without touching
	// created_at. Zero falls back to DomainCreatedAt at the call site.
	DomainWarmStartAt time.Time
	// DomainWarmingOverride is the per-domain operator warming-tier override
	// for the SENDING domain (chainlink #1223). When set it takes precedence
	// over the account-level WarmingOverride when resolving the per-domain
	// gate, so a single domain can be pinned without affecting the account or
	// other domains. Empty falls back to WarmingOverride then age.
	DomainWarmingOverride string
	// DomainHourlyLimitOverride / DomainDailyLimitOverride are optional
	// ceilings for the resolved sending domain. They constrain only the
	// per-domain counter; HourlyLimit/DailyLimit remain the aggregate account
	// ceiling shared across every domain.
	DomainHourlyLimitOverride int
	DomainDailyLimitOverride  int
	// WarmingOverride is the operator-pinned warming tier (chainlink
	// #665). Carried from MemberWithDomains so Check() resolves the
	// warming curve through the override-aware tier functions. Empty
	// when no override is set.
	WarmingOverride string
}

// SendCheckFunc is called to validate a message before accepting it.
// It should check rate limits, label status, etc.
type SendCheckFunc func(ctx context.Context, member *AuthMember, from, to string) error

// OnAcceptFunc is called when a message is accepted for delivery.
// ctx is the session-scoped context (cancels when the SMTP session
// ends) — propagated into the submission pipeline so downstream
// DB/service calls cancel if the client disconnects mid-DATA.
type OnAcceptFunc func(ctx context.Context, member *AuthMember, from string, to []string, data []byte) error

// OnAuthSuccessFunc is invoked after a successful SMTP AUTH PLAIN
// match. The wiring stamps the last-used timestamp so the
// /account/api-keys surface can show members when their credential last
// authenticated. keyID is the matched api_keys.id (chainlink #350) and is
// the row the wiring stamps; when keyID is "" the match came from the
// legacy per-domain member_domains.api_key_hash fallback and the wiring
// stamps that domain's api_key_last_used_at instead. domain is the resolved
// sending domain (may be "" for an all-domains key that hasn't issued MAIL
// FROM yet — the keyID path doesn't need it). Nil-safe: the SMTP path works
// fine without it (production wires this; tests usually don't). Must not
// block the auth path — implementations fire-and-forget in a goroutine with
// a short context.
type OnAuthSuccessFunc func(did, domain, keyID string)

// SMTPServer wraps go-smtp to provide an SMTP submission server.
type SMTPServer struct {
	server               *smtp.Server
	memberLookup         MemberLookupFunc
	accountLookupMu      sync.RWMutex
	accountClassLookup   AccountClassLookupFunc
	sendCheck            SendCheckFunc
	recipientCheck       func(context.Context, *AuthMember, string) error
	onAccept             OnAcceptFunc
	onAuthSuccess        OnAuthSuccessFunc // optional — nil-safe
	domain               string
	memberStatusEndpoint string
	metrics              *Metrics // optional — nil-safe
	dnsGate              *DNSGate // optional — nil-safe
	// authThrottle blunts online credential-guessing: after too many failed
	// AUTH attempts from one source IP within a short window, further attempts
	// from that IP are temp-failed (454) before any bcrypt work runs. nil-safe
	// — a nil throttle allows everything (the default until configured).
	authThrottle *AuthFailureThrottle
}

// AuthFailureLimit is the number of failed AUTH attempts permitted per source
// IP within AuthFailureWindow before further attempts are temp-failed. Shared
// by the SMTP AUTH path and the HTTP api-key-authenticated endpoints so both
// surfaces blunder guessing at the same rate. Deliberately conservative:
// legitimate clients authenticate in one attempt (they store a key), so a
// handful of failures from a single IP per minute is already well outside
// normal use. Set high enough that a client retrying a genuinely-revoked key a
// few times isn't immediately wall-clocked.
const (
	AuthFailureLimit  = 8
	AuthFailureWindow = time.Minute
)

// SetMetrics attaches Prometheus metrics to the SMTP server. Nil-safe.
func (s *SMTPServer) SetMetrics(m *Metrics) {
	s.metrics = m
}

// SetRecipientCheck installs a check for every RCPT, including recipients after
// the first. Checks run again at DATA before the submission spends rate budget.
func (s *SMTPServer) SetRecipientCheck(check func(context.Context, *AuthMember, string) error) {
	s.recipientCheck = check
}

// SetDNSGate attaches a DNS verification gate to the SMTP server. Nil-safe.
func (s *SMTPServer) SetDNSGate(g *DNSGate) {
	s.dnsGate = g
}

// disableAuthThrottle turns off the per-IP AUTH-failure throttle. Intended
// only for tests that deliberately drive many failed AUTH attempts from a
// single loopback IP (e.g. the timing-equalization test measures the bcrypt
// burn, which the throttle would short-circuit). Production never calls this.
func (s *SMTPServer) disableAuthThrottle() {
	s.authThrottle = nil
}

// SetOnAuthSuccess wires the post-auth-success hook. Called after the
// API key matches and the AuthMember is constructed. Nil-safe: passing
// nil clears the hook. Production wires this to the relaystore's
// UpdateDomainAPIKeyLastUsed so the /account/api-keys surface knows
// when each credential last authenticated.
func (s *SMTPServer) SetOnAuthSuccess(fn OnAuthSuccessFunc) {
	s.onAuthSuccess = fn
}

// SetAccountClassLookup wires the narrow post-credential and per-message
// account-state refresh. A nil function restores the compatibility fallback
// to memberLookup at MAIL FROM; production always supplies the narrow form.
func (s *SMTPServer) SetAccountClassLookup(fn AccountClassLookupFunc) {
	s.accountLookupMu.Lock()
	defer s.accountLookupMu.Unlock()
	s.accountClassLookup = fn
}

// NewSMTPServer creates a new SMTP submission server.
func NewSMTPServer(cfg SMTPConfig, lookup MemberLookupFunc, check SendCheckFunc, accept OnAcceptFunc) *SMTPServer {
	s := &SMTPServer{
		memberLookup:         lookup,
		sendCheck:            check,
		onAccept:             accept,
		domain:               cfg.Domain,
		memberStatusEndpoint: MemberStatusEndpoint(cfg.MemberStatusBaseURL),
		authThrottle:         NewAuthFailureThrottle(AuthFailureLimit, AuthFailureWindow, nil),
	}

	maxSize := cfg.MaxMsgSize
	if maxSize == 0 {
		maxSize = 10 * 1024 * 1024 // 10MB default
	}

	readTimeout := cfg.ReadTimeout
	if readTimeout == 0 {
		readTimeout = 60 * time.Second
	}

	smtpSrv := smtp.NewServer(s)
	smtpSrv.Addr = cfg.ListenAddr
	smtpSrv.Domain = cfg.Domain
	smtpSrv.ReadTimeout = readTimeout
	smtpSrv.WriteTimeout = 60 * time.Second
	smtpSrv.MaxMessageBytes = maxSize
	smtpSrv.MaxRecipients = 50
	smtpSrv.AllowInsecureAuth = false // require STARTTLS before AUTH

	if cfg.TLSConfig != nil {
		smtpSrv.TLSConfig = cfg.TLSConfig
	}

	s.server = smtpSrv
	return s
}

// ListenAndServe starts the SMTP server, binding its own listener.
func (s *SMTPServer) ListenAndServe() error {
	return s.server.ListenAndServe()
}

// ServeListener starts the SMTP server on an already-bound listener (e.g. a
// socket-activated fd inherited from systemd) instead of binding its own.
// STARTTLS is unaffected — go-smtp applies TLS per-connection after Accept, so
// a plain inherited TCP listener negotiates STARTTLS exactly as ListenAndServe
// does (#1232).
func (s *SMTPServer) ServeListener(l net.Listener) error {
	return s.server.Serve(l)
}

// Close shuts down the SMTP server immediately, severing any in-flight
// sessions. On a FRESH server it closes the listener and every active conn;
// called AFTER Shutdown(ctx) it is a no-op against connections — go-smtp's
// Close and Shutdown share one guard channel, so once Shutdown has run, Close
// returns ErrServerClosed without closing conns. Prefer Shutdown(ctx) for a
// graceful drain.
func (s *SMTPServer) Close() error {
	return s.server.Close()
}

// Shutdown gracefully drains the SMTP server: it stops accepting new
// connections and waits for in-flight sessions (a member mid-submission) to
// finish, up to ctx, returning ctx.Err() on timeout. NOTE: on timeout go-smtp
// leaves straggler connections OPEN, and a subsequent Close() will NOT force
// them shut (see Close above) — stragglers are reaped only by process exit.
// There is no go-smtp v0.24.0 API to force-close only-the-stragglers after a
// timed drain (#1230).
func (s *SMTPServer) Shutdown(ctx context.Context) error {
	return s.server.Shutdown(ctx)
}

// NewSession implements smtp.Backend.
func (s *SMTPServer) NewSession(c *smtp.Conn) (smtp.Session, error) {
	ctx, cancel := context.WithCancel(context.Background())
	return &smtpSession{
		server:        s,
		conn:          c,
		sessionCtx:    ctx,
		cancelSession: cancel,
	}, nil
}

// smtpSession handles a single SMTP connection.
//
// sessionCtx is the lifecycle context for this connection. It is
// passed into the submission pipeline (sendCheck, onAccept) so
// downstream DB/service calls cancel when the client disconnects.
// cancelSession is invoked from Logout() to terminate in-flight work.
type smtpSession struct {
	server        *SMTPServer
	conn          *smtp.Conn
	sessionCtx    context.Context
	cancelSession context.CancelFunc
	member        *AuthMember
	from          string
	to            []string
	// allDomainsKey is set when AUTH matched an account-scoped API key
	// (scope_domain == '', chainlink #350). Such a key does NOT pin a
	// single domain at AUTH time — the sending domain is whatever MAIL
	// FROM names — so domain resolution + the DNS gate are deferred to
	// Mail(), which re-resolves on every MAIL FROM (so an RSET to a
	// different owned domain within one session works). When false the
	// session is a classic domain-scoped (or legacy-fallback) session and
	// member is pinned at AUTH exactly as before.
	allDomainsKey bool
	authMember    *MemberWithDomains // member metadata for deferred resolution; nil unless allDomainsKey
	authDomains   []DomainInfo       // owned domains the all-domains key may send from
	authKeyID     string             // matched api_keys.id for last-used stamping on deferred sends
	mu            sync.Mutex
}

// remoteIP returns the real remote IP of the underlying connection, or ""
// if it can't be determined. Unlike conn.Hostname() (the client-supplied
// EHLO name) this is the actual peer address, suitable as a throttle key.
func (s *smtpSession) remoteIP() string {
	if s.conn == nil {
		return ""
	}
	nc := s.conn.Conn()
	if nc == nil {
		return ""
	}
	return remoteIP(nc.RemoteAddr().String())
}

// AuthMechanisms returns the supported SASL mechanisms.
func (s *smtpSession) AuthMechanisms() []string {
	return []string{sasl.Plain}
}

// Auth handles SMTP AUTH PLAIN. Username = DID, Password = API key.
func (s *smtpSession) Auth(mech string) (sasl.Server, error) {
	// srcIP is the real remote IP of this connection (not the EHLO
	// hostname, which is client-supplied and unreliable as a throttle key).
	// Used to key the per-IP AUTH-failure throttle below.
	srcIP := s.remoteIP()

	return sasl.NewPlainServer(func(identity, username, password string) error {
		authFail := func() {
			if s.server.metrics != nil {
				s.server.metrics.AuthAttempts.WithLabelValues("failure").Inc()
			}
			// Record the failure against the source IP so repeated bad AUTH
			// from one IP eventually trips the throttle below.
			s.server.authThrottle.RecordFailure(srcIP)
		}

		// Refuse early — before any DB lookup or bcrypt work — once an IP has
		// burned through its failure budget. A 454 (transient) is correct: the
		// credential might be fine and the client should retry after backing
		// off, and well-behaved clients honor it; a guessing loop just gets
		// wall-clocked. We intentionally do NOT RecordFailure here (a refusal
		// isn't fresh evidence of guessing), so the window drains on schedule.
		if !s.server.authThrottle.Allowed(srcIP) {
			log.Printf("smtp.auth: ip=%q success=false failure_reason=throttled", loghash.Member(srcIP))
			if s.server.metrics != nil {
				s.server.metrics.AuthAttempts.WithLabelValues("throttled").Inc()
			}
			return &smtp.SMTPError{
				Code:         454,
				EnhancedCode: smtp.EnhancedCode{4, 7, 0},
				Message:      "Too many failed authentication attempts; please retry later",
			}
		}

		// URL-decode username in case the SMTP client passed a percent-encoded
		// DID (e.g. nodemailer sends "did%3Aweb%3A..." from URL userinfo).
		if decoded, err := url.QueryUnescape(username); err == nil {
			username = decoded
		}

		if username == "" || password == "" {
			log.Printf("smtp.auth: did=%q ip=%q success=false failure_reason=empty_credentials", loghash.ForLog(username), loghash.Member(s.conn.Hostname()))
			authFail()
			return &smtp.SMTPError{
				Code:         535,
				EnhancedCode: smtp.EnhancedCode{5, 7, 8},
				Message:      "Authentication credentials invalid",
			}
		}

		mwd, err := s.server.memberLookup(s.sessionCtx, username)
		if err != nil {
			// Pass through SMTPError values from the lookup unchanged so
			// callers (Osprey cold-cache 451, deletion-pending 535, etc.)
			// can surface honest, code-appropriate messages. Without this,
			// every Lookup error collapses into a generic 454, which both
			// loses information and tells the client "transient" when the
			// cause is permanent (chainlink #810).
			var smtpErr *smtp.SMTPError
			if errors.As(err, &smtpErr) {
				log.Printf("smtp.auth: did=%q ip=%q success=false failure_reason=lookup_smtperror code=%d msg=%q", loghash.ForLog(username), loghash.Member(s.conn.Hostname()), smtpErr.Code, smtpErr.Message)
				authFail()
				return smtpErr
			}
			log.Printf("smtp.auth: did=%q ip=%q success=false failure_reason=lookup_error error=%v", loghash.ForLog(username), loghash.Member(s.conn.Hostname()), err)
			authFail()
			return &smtp.SMTPError{
				Code:         454,
				EnhancedCode: smtp.EnhancedCode{4, 7, 0},
				Message:      "Temporary authentication failure",
			}
		}
		if mwd == nil {
			// Burn bcrypt-shaped CPU so the unknown-DID response time
			// matches the "known DID, wrong key" branch below. Without
			// this, unknown DIDs return in <1ms while bad-key returns
			// ~100ms — a reliable DID-enumeration oracle accessible by
			// anyone who can speak SMTP at the submission listener.
			// Mirrors the HTTP /v1/send mitigation in cmd/relay/send_api.go
			// and the admin self-service pattern in internal/admin/api_member_self.go.
			// See chainlink #592 / CR-6.
			EqualizeAPIKeyBcryptTiming(password)
			log.Printf("smtp.auth: did=%q ip=%q success=false failure_reason=unknown_did", loghash.ForLog(username), loghash.Member(s.conn.Hostname()))
			authFail()
			return &smtp.SMTPError{
				Code:         535,
				EnhancedCode: smtp.EnhancedCode{5, 7, 8},
				Message:      "Authentication credentials invalid",
			}
		}

		// Match the presented key against the member's credentials:
		// account-owned api_keys first (carrying per-key scope +
		// revocation), then the legacy per-domain hash as the cutover
		// fallback (chainlink #350). A key that matched recently is
		// confirmed from memory; any other key gets a bcrypt comparison per
		// candidate, so a wrong key keeps the pre-#350 timing shape.
		match, ok := mwd.MatchAPIKey(password)
		if !ok {
			log.Printf("smtp.auth: did=%q ip=%q success=false failure_reason=bad_api_key", loghash.ForLog(username), loghash.Member(s.conn.Hostname()))
			authFail()
			return &smtp.SMTPError{
				Code:         535,
				EnhancedCode: smtp.EnhancedCode{5, 7, 8},
				Message:      "Authentication credentials invalid",
			}
		}

		// Run mutable account/safety gates only after the presented API key
		// has matched. The full member lookup intentionally has no alerting
		// side effects: invoking a member-facing webhook or rejection counter
		// before this point would let an unauthenticated caller manufacture
		// incidents for any known DID. Production wires the same narrow lookup
		// used at MAIL FROM so long-lived sessions are rechecked per message.
		s.server.accountLookupMu.RLock()
		authenticatedLookup := s.server.accountClassLookup
		s.server.accountLookupMu.RUnlock()
		if authenticatedLookup != nil {
			if _, err := authenticatedLookup(s.sessionCtx, mwd.DID); err != nil {
				var smtpErr *smtp.SMTPError
				if errors.As(err, &smtpErr) {
					log.Printf("smtp.auth: did=%q ip=%q success=false failure_reason=authenticated_gate code=%d msg=%q", loghash.ForLog(username), loghash.Member(s.conn.Hostname()), smtpErr.Code, smtpErr.Message)
					authFail()
					return smtpErr
				}
				log.Printf("smtp.auth: did=%q ip=%q success=false failure_reason=authenticated_gate_error error=%v", loghash.ForLog(username), loghash.Member(s.conn.Hostname()), err)
				authFail()
				return &smtp.SMTPError{
					Code:         454,
					EnhancedCode: smtp.EnhancedCode{4, 7, 0},
					Message:      "Temporary authentication failure",
				}
			}
		}

		// Member-level status gates apply to every key regardless of
		// scope, so they run before any domain resolution.
		if mwd.Status == relaystore.StatusSuspended {
			log.Printf("smtp.auth: did=%q ip=%q success=false failure_reason=suspended", loghash.ForLog(username), loghash.Member(s.conn.Hostname()))
			authFail()
			return &smtp.SMTPError{
				Code:         535,
				EnhancedCode: smtp.EnhancedCode{5, 7, 1},
				Message:      "Account suspended — check status: GET " + s.server.memberStatusEndpoint + "?did=" + username + " with Authorization: Bearer header",
			}
		}

		if mwd.Status == relaystore.StatusPending {
			// Self-service enrollments wait for operator review before
			// sending. This is the manual-approval gate that protects
			// shared-IP reputation during the early cooperative phase.
			log.Printf("smtp.auth: did=%q ip=%q success=false failure_reason=pending_approval", loghash.ForLog(username), loghash.Member(s.conn.Hostname()))
			authFail()
			return &smtp.SMTPError{
				Code:         535,
				EnhancedCode: smtp.EnhancedCode{5, 7, 1},
				Message:      "Account pending operator approval — contact postmaster@atmos.email if you haven't heard back within 24h",
			}
		}

		if match.AllDomains {
			// Account-scoped key: the sending domain is whatever MAIL FROM
			// names, so we cannot pin a domain (or run the per-domain DNS
			// gate) here. Stash the candidates and defer resolution to
			// Mail(). The credential itself is valid, so AUTH succeeds.
			s.mu.Lock()
			s.allDomainsKey = true
			s.authMember = mwd
			s.authDomains = mwd.Domains
			s.authKeyID = match.KeyID
			s.member = nil
			s.mu.Unlock()
			log.Printf("smtp.auth: did=%q domain=* scope=all-domains ip=%q success=true", loghash.ForLog(username), loghash.Member(s.conn.Hostname()))
			// Successful AUTH clears this IP's failure history so a client
			// that fat-fingered its key a few times isn't throttled now that
			// it's proven it has a valid credential.
			s.server.authThrottle.Reset(srcIP)
			if s.server.metrics != nil {
				s.server.metrics.AuthAttempts.WithLabelValues("success").Inc()
			}
			// Stamp last-used on the matched api_keys row by id (no domain
			// yet). Fire-and-forget; the hook owns its own context.
			if s.server.onAuthSuccess != nil {
				s.server.onAuthSuccess(mwd.DID, "", match.KeyID)
			}
			return nil
		}

		// Domain-scoped (default) or legacy-fallback key: resolve the
		// single domain the key is pinned to. The domain MUST still be
		// registered to the member — a key scoped to a since-removed
		// domain authenticates against nothing and is rejected.
		var matched *DomainInfo
		for i := range mwd.Domains {
			if strings.EqualFold(mwd.Domains[i].Domain, match.ScopeDomain) {
				matched = &mwd.Domains[i]
				break
			}
		}
		if matched == nil {
			log.Printf("smtp.auth: did=%q scope_domain=%s ip=%q success=false failure_reason=scope_domain_unregistered", loghash.ForLog(username), match.ScopeDomain, loghash.Member(s.conn.Hostname()))
			authFail()
			return &smtp.SMTPError{
				Code:         535,
				EnhancedCode: smtp.EnhancedCode{5, 7, 8},
				Message:      "Authentication credentials invalid",
			}
		}

		if s.server.dnsGate != nil {
			var selectors []string
			if matched.DKIMSelector != "" {
				selectors = append(selectors, matched.DKIMSelector+"r", matched.DKIMSelector+"e")
			}
			if err := s.server.dnsGate.Check(s.sessionCtx, matched.Domain, selectors); err != nil {
				log.Printf("smtp.auth: did=%q domain=%s ip=%q success=false failure_reason=dns_verification error=%v", loghash.ForLog(username), matched.Domain, loghash.Member(s.conn.Hostname()), err)
				authFail()
				return &smtp.SMTPError{
					Code:         451,
					EnhancedCode: smtp.EnhancedCode{4, 7, 0},
					Message:      "DNS verification failed — configure SPF and DKIM records for " + matched.Domain + " and retry",
				}
			}
		}

		log.Printf("smtp.auth: did=%q domain=%s ip=%q success=true", loghash.ForLog(username), matched.Domain, loghash.Member(s.conn.Hostname()))
		// Successful AUTH clears this IP's failure history (see all-domains
		// branch above for rationale).
		s.server.authThrottle.Reset(srcIP)
		if s.server.metrics != nil {
			s.server.metrics.AuthAttempts.WithLabelValues("success").Inc()
		}
		// Stamp last-used. Fire-and-forget so a slow store write can't
		// stall the SMTP session; the hook implementation owns its own
		// context + error logging. keyID routes the stamp to api_keys
		// (chainlink #350) or, when "" (legacy fallback), to the domain.
		if s.server.onAuthSuccess != nil {
			s.server.onAuthSuccess(mwd.DID, matched.Domain, match.KeyID)
		}
		s.mu.Lock()
		s.member = &AuthMember{
			DID:            mwd.DID,
			Domain:         matched.Domain,
			Status:         mwd.Status,
			SendCount:      mwd.SendCount,
			DKIMKeys:       matched.DKIMKeys,
			DKIMSelector:   matched.DKIMSelector,
			HourlyLimit:    mwd.HourlyLimit,
			DailyLimit:     mwd.DailyLimit,
			Plan:           mwd.Plan,
			AccountClass:   mwd.AccountClass,
			FoundingMember: mwd.FoundingMember,
			CreatedAt:      mwd.CreatedAt,
			// Per-domain warming gate (#929): the matched (authenticated)
			// domain's own creation time, independent of account age.
			DomainCreatedAt: matched.CreatedAt,
			// Operator-advanceable warming clock (#992 / #551 / #552).
			DomainWarmStartAt: matched.WarmStartAt,
			// Operator-pinned warming tier override (#665) + per-domain
			// override (#1223, precedes the account override for this domain).
			WarmingOverride:           mwd.WarmingOverride,
			DomainWarmingOverride:     matched.WarmingOverride,
			DomainHourlyLimitOverride: matched.HourlyLimitOverride,
			DomainDailyLimitOverride:  matched.DailyLimitOverride,
		}
		s.mu.Unlock()
		return nil
	}), nil
}

// Mail handles MAIL FROM command.
func (s *smtpSession) Mail(from string, opts *smtp.MailOptions) error {
	s.mu.Lock()
	member := s.member
	allDomainsKey := s.allDomainsKey
	authMember := s.authMember
	authDomains := s.authDomains
	s.mu.Unlock()

	// Authenticated either as a pinned domain-scoped session (member set)
	// or as a deferred all-domains session (allDomainsKey set, member to be
	// resolved from this MAIL FROM).
	if member == nil && !allDomainsKey {
		return &smtp.SMTPError{
			Code:         530,
			EnhancedCode: smtp.EnhancedCode{5, 7, 0},
			Message:      "Authentication required",
		}
	}

	// AccountClass is an operator-controlled safety exemption and may change
	// while a client keeps one authenticated SMTP connection open. Refresh it
	// for every message so an enterprise -> standard downgrade takes effect at
	// the next MAIL FROM rather than only after the client reconnects. A lookup
	// failure rejects temporarily; retaining a cached enterprise value would
	// fail open and extend an exemption the operator already revoked.
	did := ""
	if allDomainsKey && authMember != nil {
		did = authMember.DID
	} else if member != nil {
		did = member.DID
	}
	accountClass := ""
	var err error
	s.server.accountLookupMu.RLock()
	accountClassLookup := s.server.accountClassLookup
	s.server.accountLookupMu.RUnlock()
	if accountClassLookup != nil {
		accountClass, err = accountClassLookup(s.sessionCtx, did)
	} else {
		// Compatibility for embedders/tests that have not supplied the narrow
		// lookup. Production sets accountClassLookup during server wiring.
		var latest *MemberWithDomains
		latest, err = s.server.memberLookup(s.sessionCtx, did)
		if latest != nil {
			accountClass = latest.AccountClass
			if accountClass == "" {
				accountClass = relaystore.AccountClassStandard
			}
		}
	}
	if err != nil {
		log.Printf("smtp.reject: did=%s from=%s reason=account_class_refresh error=%v", loghash.ForLog(did), loghash.Recipient(from), err)
		// Preserve deliberate lookup denials exactly as AUTH does. In
		// particular, permanent 535 account-safety gates (for example a
		// pending deletion) must not become retryable 454 responses merely
		// because the lookup is refreshing account class for a later message.
		var smtpErr *smtp.SMTPError
		if errors.As(err, &smtpErr) {
			return smtpErr
		}
		return &smtp.SMTPError{
			Code:         454,
			EnhancedCode: smtp.EnhancedCode{4, 7, 0},
			Message:      "Temporary authentication failure",
		}
	}
	if accountClass == "" {
		log.Printf("smtp.reject: did=%s from=%s reason=account_class_refresh error=nil_member", loghash.ForLog(did), loghash.Recipient(from))
		return &smtp.SMTPError{
			Code:         454,
			EnhancedCode: smtp.EnhancedCode{4, 7, 0},
			Message:      "Temporary authentication failure",
		}
	}
	s.mu.Lock()
	if s.authMember != nil {
		s.authMember.AccountClass = accountClass
	}
	if s.member != nil {
		s.member.AccountClass = accountClass
	}
	member = s.member
	authMember = s.authMember
	s.mu.Unlock()

	parts := strings.SplitN(from, "@", 2)
	if len(parts) != 2 {
		did := ""
		if member != nil {
			did = member.DID
		} else if authMember != nil {
			did = authMember.DID
		}
		log.Printf("smtp.reject: did=%s from=%s reason=invalid_address", loghash.ForLog(did), loghash.Recipient(from))
		return &smtp.SMTPError{
			Code:         550,
			EnhancedCode: smtp.EnhancedCode{5, 1, 7},
			Message:      "Invalid sender address",
		}
	}
	senderDomain := strings.ToLower(parts[1])

	if allDomainsKey {
		// Account-scoped key (chainlink #350): the sending domain is
		// whatever MAIL FROM names, but it MUST be a domain the account
		// owns. Resolve it here (re-resolving on every MAIL FROM so an
		// RSET to a different owned domain within the session works) and
		// run the per-domain DNS gate that was deferred from AUTH.
		var matched *DomainInfo
		for i := range authDomains {
			if strings.EqualFold(authDomains[i].Domain, senderDomain) {
				matched = &authDomains[i]
				break
			}
		}
		if matched == nil {
			log.Printf("smtp.reject: did=%s from=%s reason=domain_not_owned", loghash.ForLog(authMember.DID), loghash.Recipient(from))
			if s.server.metrics != nil {
				s.server.metrics.MessagesRejected.WithLabelValues("domain_mismatch").Inc()
			}
			return &smtp.SMTPError{
				Code:         550,
				EnhancedCode: smtp.EnhancedCode{5, 7, 1},
				Message:      fmt.Sprintf("Sender domain %s is not registered to this account", senderDomain),
			}
		}
		if s.server.dnsGate != nil {
			var selectors []string
			if matched.DKIMSelector != "" {
				selectors = append(selectors, matched.DKIMSelector+"r", matched.DKIMSelector+"e")
			}
			if err := s.server.dnsGate.Check(s.sessionCtx, matched.Domain, selectors); err != nil {
				log.Printf("smtp.reject: did=%s domain=%s from=%s reason=dns_verification error=%v", loghash.ForLog(authMember.DID), matched.Domain, loghash.Recipient(from), err)
				return &smtp.SMTPError{
					Code:         451,
					EnhancedCode: smtp.EnhancedCode{4, 7, 0},
					Message:      "DNS verification failed — configure SPF and DKIM records for " + matched.Domain + " and retry",
				}
			}
		}
		// Materialize the per-domain AuthMember for this send.
		s.mu.Lock()
		s.member = &AuthMember{
			DID:                       authMember.DID,
			Domain:                    matched.Domain,
			Status:                    authMember.Status,
			SendCount:                 authMember.SendCount,
			DKIMKeys:                  matched.DKIMKeys,
			DKIMSelector:              matched.DKIMSelector,
			HourlyLimit:               authMember.HourlyLimit,
			DailyLimit:                authMember.DailyLimit,
			Plan:                      authMember.Plan,
			AccountClass:              authMember.AccountClass,
			FoundingMember:            authMember.FoundingMember,
			CreatedAt:                 authMember.CreatedAt,
			DomainCreatedAt:           matched.CreatedAt,
			DomainWarmStartAt:         matched.WarmStartAt,
			WarmingOverride:           authMember.WarmingOverride,
			DomainWarmingOverride:     matched.WarmingOverride,
			DomainHourlyLimitOverride: matched.HourlyLimitOverride,
			DomainDailyLimitOverride:  matched.DailyLimitOverride,
		}
		s.from = from
		s.to = nil
		s.mu.Unlock()
		return nil
	}

	// Pinned domain-scoped session: sender domain must equal the single
	// domain the key authenticated for.
	memberDomain := strings.ToLower(member.Domain)
	if senderDomain != memberDomain {
		log.Printf("smtp.reject: did=%s from=%s reason=domain_mismatch registered=%s", loghash.ForLog(member.DID), loghash.Recipient(from), member.Domain)
		if s.server.metrics != nil {
			s.server.metrics.MessagesRejected.WithLabelValues("domain_mismatch").Inc()
		}
		return &smtp.SMTPError{
			Code:         550,
			EnhancedCode: smtp.EnhancedCode{5, 7, 1},
			Message:      fmt.Sprintf("Sender domain must be %s", member.Domain),
		}
	}

	s.mu.Lock()
	s.from = from
	s.to = nil
	s.mu.Unlock()
	return nil
}

// Rcpt handles RCPT TO command.
func (s *smtpSession) Rcpt(to string, opts *smtp.RcptOptions) error {
	s.mu.Lock()
	member := s.member
	s.mu.Unlock()

	if member == nil {
		return &smtp.SMTPError{
			Code:         530,
			EnhancedCode: smtp.EnhancedCode{5, 7, 0},
			Message:      "Authentication required",
		}
	}

	// RFC 2606 example domains are permanently non-mail destinations. Check
	// every RCPT (not only the first recipient used by the advisory send check)
	// so a mixed-recipient transaction cannot queue one by placing it later.
	if err := ValidateRecipientDomain(to); err != nil {
		log.Printf("smtp.reject: did=%s to=%s reason=recipient_domain_nonmail", loghash.ForLog(member.DID), loghash.Recipient(to))
		if s.server.metrics != nil {
			s.server.metrics.MessagesRejected.WithLabelValues("recipient_domain_nonmail").Inc()
		}
		return err
	}

	if s.server.recipientCheck != nil {
		if err := s.server.recipientCheck(s.sessionCtx, member, to); err != nil {
			return err
		}
	}

	// Run send checks on first recipient only. The per-RCPT check is advisory;
	// the real enforcement is CheckBatchAndRecordSend in onAccept at DATA time.
	// This avoids redundant label checker calls for multi-recipient messages.
	s.mu.Lock()
	alreadyChecked := len(s.to) > 0
	s.mu.Unlock()
	if !alreadyChecked && s.server.sendCheck != nil {
		if err := s.server.sendCheck(s.sessionCtx, member, s.from, to); err != nil {
			log.Printf("smtp.reject: did=%s from=%s to=%s reason=%v", loghash.ForLog(member.DID), loghash.Recipient(s.from), loghash.Recipient(to), err)
			return err
		}
	}

	s.mu.Lock()
	s.to = append(s.to, to)
	s.mu.Unlock()
	return nil
}

// Data handles the message data.
func (s *smtpSession) Data(r io.Reader) error {
	s.mu.Lock()
	member := s.member
	from := s.from
	to := s.to
	s.mu.Unlock()

	if member == nil {
		return &smtp.SMTPError{
			Code:         530,
			EnhancedCode: smtp.EnhancedCode{5, 7, 0},
			Message:      "Authentication required",
		}
	}

	// Defense in depth: limit message size even though go-smtp enforces MaxMessageBytes
	const maxDataSize = 10 * 1024 * 1024 // 10MB
	data, err := io.ReadAll(io.LimitReader(r, maxDataSize+1))
	if err != nil {
		if errors.Is(err, smtp.ErrDataTooLarge) {
			return smtp.ErrDataTooLarge
		}
		return &smtp.SMTPError{
			Code:         451,
			EnhancedCode: smtp.EnhancedCode{4, 3, 0},
			Message:      "Error reading message data",
		}
	}
	if int64(len(data)) > maxDataSize {
		return &smtp.SMTPError{
			Code:         552,
			EnhancedCode: smtp.EnhancedCode{5, 3, 4},
			Message:      "Message too large",
		}
	}

	// SMTP smuggling guard (RFC 5321 §2.3.7): reject any DATA body that
	// contains bare LF or bare CR. go-smtp's dataReader already correctly
	// refuses to treat bare-LF<dot>CRLF as end-of-data on OUR receive side,
	// but we forward the body byte-for-byte to downstream MTAs via net/smtp,
	// and a permissive downstream parser (older Exim, misconfigured relays)
	// could interpret the same sequence as end-of-data and smuggle the
	// rest of the body as a new authenticated message. Normalizing would
	// break DKIM; we reject instead. This is the same mitigation Postfix
	// adopted in 2023 (smtpd_forbid_bare_newline).
	if err := validateNoSmuggling(data); err != nil {
		log.Printf("smtp.reject: did=%s from=%s reason=smuggling_guard error=%v", loghash.ForLog(member.DID), loghash.Recipient(from), err)
		if s.server.metrics != nil {
			s.server.metrics.MessagesRejected.WithLabelValues("smuggling_guard").Inc()
		}
		return &smtp.SMTPError{
			Code:         554,
			EnhancedCode: smtp.EnhancedCode{5, 6, 0},
			Message:      "message body contains non-canonical line endings (RFC 5321 §2.3.7 requires CRLF)",
		}
	}

	// Validate From header domain matches member's registered domain.
	// Prevents phishing via forged From headers that would be DKIM-signed.
	if err := validateFromHeader(data, member.Domain); err != nil {
		log.Printf("smtp.reject: did=%s from=%s reason=from_header_mismatch error=%v", loghash.ForLog(member.DID), loghash.Recipient(from), err)
		if s.server.metrics != nil {
			s.server.metrics.MessagesRejected.WithLabelValues("domain_mismatch").Inc()
		}
		return &smtp.SMTPError{
			Code:         550,
			EnhancedCode: smtp.EnhancedCode{5, 7, 1},
			Message:      err.Error(),
		}
	}

	if s.server.onAccept != nil {
		if err := s.server.onAccept(s.sessionCtx, member, from, to, data); err != nil {
			log.Printf("smtp.reject: did=%s from=%s reason=accept_error error=%v", loghash.ForLog(member.DID), loghash.Recipient(from), err)
			// Preserve deliberate protocol responses from final acceptance.
			// Osprey and other safety gates use permanent 5xx errors to tell
			// clients not to retry; collapsing those into a temporary 451 can
			// create retry storms and repeat the rejected traffic indefinitely.
			var smtpErr *smtp.SMTPError
			if errors.As(err, &smtpErr) {
				return smtpErr
			}
			return &smtp.SMTPError{
				Code:         451,
				EnhancedCode: smtp.EnhancedCode{4, 3, 0},
				Message:      err.Error(),
			}
		}
	}

	toRedacted := make([]string, len(to))
	for i, t := range to {
		toRedacted[i] = loghash.Recipient(t)
	}
	log.Printf("smtp.accept: did=%s from=%s to=%v size_bytes=%d", loghash.ForLog(member.DID), loghash.Recipient(from), toRedacted, len(data))
	if s.server.metrics != nil {
		s.server.metrics.MessagesAccepted.Inc()
	}
	return nil
}

// Reset is called when the client sends RSET.
func (s *smtpSession) Reset() {
	s.mu.Lock()
	s.from = ""
	s.to = nil
	s.mu.Unlock()
}

// Logout is called when the client disconnects. Cancels the
// session-scoped context so any in-flight downstream calls
// (DB queries, Osprey requests) abort instead of running to
// completion against a vanished client.
func (s *smtpSession) Logout() error {
	if s.cancelSession != nil {
		s.cancelSession()
	}
	return nil
}

// validateFromHeader parses the From header (and the related Sender,
// Resent-From, Resent-Sender headers) from message data and verifies all
// of them carry the member's registered domain.
//
// Why all four: per RFC 5322,
//   - From identifies the author. DMARC alignment is on the From domain,
//     so spoofing it enables phishing under the member's DKIM signature.
//   - Sender identifies the agent that actually injected the message
//     (used when From contains multiple authors). Receivers — Gmail in
//     particular — fall back to the Sender domain for DMARC alignment in
//     that case, so a member registered for example.com sending with
//     "Sender: agent@bigbank.com" would still spoof bigbank.com from
//     Gmail's perspective even though our From check passed.
//   - Resent-From / Resent-Sender carry the same risks for forwarded
//     messages. The relay isn't a re-mailer; messages should originate
//     from the member's domain regardless of which header conveys that.
//
// All four single-address headers are validated identically. Resent-*
// headers may appear multiple times (RFC 5322 §3.6.6 forwarding trace);
// every occurrence must pass.
func validateFromHeader(data []byte, memberDomain string) error {
	return validateSenderHeaders(data, memberDomain, "")
}

// ValidateMailboxSender checks that the sender headers belong to the assigned mailbox.
func ValidateMailboxSender(data []byte, memberDomain, mailbox string) error {
	if mailbox == "" {
		return fmt.Errorf("missing sender mailbox")
	}
	return validateSenderHeaders(data, memberDomain, mailbox)
}

func validateSenderHeaders(data []byte, memberDomain, mailbox string) error {
	r := textproto.NewReader(bufio.NewReader(strings.NewReader(string(data))))
	header, err := r.ReadMIMEHeader()
	if err != nil {
		// Lowercase per Go convention (ST1005); also wrap the real
		// parse error so failures are debuggable instead of getting
		// reported as a domain-alignment problem.
		return fmt.Errorf("read MIME header: %w", err)
	}

	if header.Get("From") == "" {
		return fmt.Errorf("missing From header")
	}

	// Header-count gate (must run BEFORE the per-address check below).
	//
	// header.Get(name) returns only the FIRST occurrence of a header. RFC 5322
	// §3.6 mandates exactly one From and at most one Sender, but a malicious
	// member can submit TWO From: lines — the first aligned with their domain
	// (so the Get()-based alignment check passes) and the second forged. Many
	// MUAs (and some receivers) render or align on a later occurrence, so the
	// relay would DKIM-sign a message that phishes a third party under our
	// signature. Reject any violation of the single-occurrence rule here.
	if n := len(header.Values("From")); n != 1 {
		return fmt.Errorf("message must have exactly one From header, found %d", n)
	}
	if n := len(header.Values("Sender")); n > 1 {
		return fmt.Errorf("message must have at most one Sender header, found %d", n)
	}

	// Single-occurrence headers: From and Sender. Each must, when present,
	// carry exactly one address aligned with the member's domain.
	for _, name := range []string{"From", "Sender"} {
		v := header.Get(name)
		if v == "" {
			continue
		}
		if err := requireAlignedSingleAddress(name, v, memberDomain, mailbox); err != nil {
			return err
		}
	}

	// Multi-occurrence Resent-* headers. RFC 5322 allows each forward hop
	// to add its own Resent-From/Resent-Sender block; net/textproto returns
	// every value via header.Values(). We require *every* hop to align.
	for _, name := range []string{"Resent-From", "Resent-Sender"} {
		for _, v := range header.Values(name) {
			if v == "" {
				continue
			}
			if err := requireAlignedSingleAddress(name, v, memberDomain, mailbox); err != nil {
				return err
			}
		}
	}

	return nil
}

// ValidateMessageSender applies the same sender-header checks as SMTP submission.
func ValidateMessageSender(data []byte, memberDomain string) error {
	return validateFromHeader(data, memberDomain)
}

// requireAlignedSingleAddress parses a single-address header value and
// returns an error unless it contains exactly one address whose domain
// matches memberDomain (case-insensitive, exact match — no subdomain
// alignment, mirroring the rest of the relay's policy).
func requireAlignedSingleAddress(headerName, headerValue, memberDomain, mailbox string) error {
	addr, err := mail.ParseAddress(headerValue)
	if err != nil {
		return fmt.Errorf("could not parse %s header: %w", headerName, err)
	}
	parts := strings.SplitN(addr.Address, "@", 2)
	if len(parts) != 2 {
		return fmt.Errorf("could not parse domain from %s header", headerName)
	}
	if !strings.EqualFold(parts[1], memberDomain) {
		return fmt.Errorf("%s header domain %q does not match registered domain %q", headerName, parts[1], memberDomain)
	}
	if mailbox != "" {
		local, domain, ok := strings.Cut(mailbox, "@")
		if !ok || parts[0] != local || !strings.EqualFold(parts[1], domain) {
			return fmt.Errorf("%s header does not match sender mailbox", headerName)
		}
	}
	return nil
}
