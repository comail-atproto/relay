// SPDX-License-Identifier: AGPL-3.0-or-later

package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/crypto/bcrypt"

	"github.com/comail-atproto/comail-relay/internal/trustsignal"
	"github.com/comail-atproto/comail-relay/pkg/notify"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/sessions"
)

// dummyBcryptHash uses the same bcrypt cost as real API keys. Missing-member
// and missing-domain paths compare against it to reduce timing differences
// from a wrong key on an existing member. Its startup secret is discarded.
var dummyBcryptHash = func() []byte {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		// crypto/rand failing on process start is unrecoverable — the
		// whole relay depends on a working RNG for API key minting,
		// challenge nonces, DKIM, etc.
		panic(fmt.Sprintf("admin: crypto/rand.Read for dummy bcrypt hash: %v", err))
	}
	h, err := bcrypt.GenerateFromPassword(buf[:], bcrypt.DefaultCost)
	if err != nil {
		panic(fmt.Sprintf("admin: bcrypt.GenerateFromPassword for dummy hash: %v", err))
	}
	return h
}()

// equalizeBcryptTiming burns an approximately-bcrypt-shaped amount of
// CPU so a caller on the not-found / bad-input branch can't distinguish
// that path from the real "found, wrong key" one. The result is
// intentionally discarded — the cycles are the point.
func equalizeBcryptTiming(providedKey string) {
	_ = bcrypt.CompareHashAndPassword(dummyBcryptHash, []byte(providedKey))
}

// matchMemberAPIKey tries non-revoked account keys before legacy domain hashes,
// matching relay send-path precedence. Callers must first confirm the member
// exists and equalize missing-member timing. Domain mutations must enforce the
// returned match's PermitsDomain scope; account-level reads ignore that scope.
func (a *API) matchMemberAPIKey(ctx context.Context, did string, domains []relaystore.MemberDomain, apiKey string) (relay.APIKeyMatch, bool, error) {
	activeKeys, err := a.store.ListActiveAPIKeys(ctx, did)
	if err != nil {
		return relay.APIKeyMatch{}, false, err
	}
	mwd := &relay.MemberWithDomains{
		Domains: make([]relay.DomainInfo, len(domains)),
		APIKeys: make([]relay.APIKeyAuth, len(activeKeys)),
	}
	for i, d := range domains {
		mwd.Domains[i] = relay.DomainInfo{Domain: d.Domain, APIKeyHash: d.APIKeyHash}
	}
	for i, k := range activeKeys {
		mwd.APIKeys[i] = relay.APIKeyAuth{ID: k.ID, Hash: k.KeyHash, ScopeDomain: k.ScopeDomain}
	}
	match, ok := mwd.MatchAPIKey(apiKey)
	return match, ok, nil
}

// isValidDomain checks if a domain is syntactically valid.
func isValidDomain(domain string) bool {
	if domain == "" || len(domain) > 253 {
		return false
	}
	// Must contain at least one dot
	if !strings.Contains(domain, ".") {
		return false
	}
	// Must not start or end with a dot/hyphen
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") ||
		strings.HasPrefix(domain, "-") || strings.HasSuffix(domain, "-") {
		return false
	}
	// Each label must be valid
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for _, c := range label {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	// Must not be an IP address
	if net.ParseIP(domain) != nil {
		return false
	}
	return true
}

// clientIPFromRemoteAddr strips the port suffix from net/http's RemoteAddr so
// the rate limiter buckets by IP rather than by (IP, ephemeral-port) pair. It
// falls back to the raw string if the address is already host-only or
// unparseable, treating a malformed peer as one IP rather than bypassing the
// limiter.
func clientIPFromRemoteAddr(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

// API handles admin endpoints for the relay.
type API struct {
	supportMu                sync.RWMutex
	supportPolicies          map[string]relaystore.SupportPolicy
	deliveryReview           *relay.Queue
	consoleDomain            ConsoleDomainDependencies
	buildersMembershipSecret []byte
	buildersToken            string
	buildersPrevToken        string
	buildersVerifier         *sessions.Verifier

	trustSignals   trustsignal.Provider
	store          *relaystore.Store
	accounts       relay.AccountReader
	adminToken     string
	prevAdminToken string // optional second-active token for zero-downtime rotation; see SetPrevAdminToken
	domain         string // relay domain (e.g. "atmos.email")
	labelChecker   *relay.LabelChecker
	spfChecker     *relay.SPFChecker
	mux            *http.ServeMux

	inboxDomainProvisionToken      string
	inboxDomainProvisionAuthorizer func(context.Context, string, string, string) error
	inboxDomainSigningMetric       *prometheus.CounterVec

	bounceReporting BounceReportingService

	// enableMigrations gates the one-time encryption-migration endpoints
	// (/admin/migrate-dkim-encryption).
	// When false (the default), those endpoints return 404 so a probing
	// scan can't even confirm they exist. Operators flip this to true
	// only for the duration of a migration window. Wired via
	// SetMigrationEndpointsEnabled.
	enableMigrations bool

	// Pool-level operator DKIM (optional; set via SetOperatorDKIM).
	// Drives the GET /admin/operator/dkim copy-paste view.
	operatorDKIMKeys   *relay.DKIMKeys
	operatorDKIMDomain string

	// warmup is the optional warmup sender for operator-initiated sends.
	// Wired via SetWarmupSender; nil disables the /admin/warmup endpoint.
	warmup *relay.WarmupSender

	// System mail uses the Relay notification queue and Accounts handoffs.
	opMailer               *relay.OpMailer
	operatorForwardTo      string
	operatorMailRecipients relay.OperatorMailRecipients
	opMailRelayDomain      string
	opMailReviewBaseURL    string
	opMailPublicSite       string

	// SetAlertNtfy configures high-severity test notifications; an empty URL disables them.
	alertNtfyTopicURL string
	alertNtfyToken    string

	// notifier sends structured operator events to a pluggable
	// webhook. Nil = disabled. Wired via SetNotifier.
	notifier *notify.Sender

	// safetyPolicyProvider resolves the Osprey policy enforced by the SMTP
	// path so /member/status reports the same effective gate. Nil preserves
	// compatibility for tests and deployments without Osprey.
	safetyPolicyProvider SafetyPolicyProvider

	testSendLimiter *rateLimiter
	accountsOrigin  string

	// The member-self API uses the SMTP AUTH throttle type and limits, keyed by
	// RemoteAddr IP. NewComplete constructs it once; nil disables throttling.
	authThrottle *relay.AuthFailureThrottle

	// memberStatusGate bounds successful /member/status requests before they
	// stamp SQLite or issue an uncached authoritative Osprey query. The rate
	// budget is per DID; concurrency is capped per DID and process-wide so one
	// valid member credential cannot exhaust the shared safety dependency.
	memberStatusGate *memberStatusGate
}

// DomainCapByPlan maps plans to sending-domain ceilings. Keep it aligned with
// relaystore.ValidMemberPlans and treat it as read-only. Use CapForPlan so
// unknown plans receive the conservative fallback.
var DomainCapByPlan = map[string]int{
	relaystore.PlanSelfHost: 1,
	relaystore.PlanPersonal: 1,
	relaystore.PlanBusiness: 5,
	relaystore.PlanAgency:   25,
}

// CapForPlan returns the plan ceiling; unknown or empty plans use the self-host cap.
func CapForPlan(plan string) int {
	if n, ok := DomainCapByPlan[plan]; ok {
		return n
	}
	return DomainCapByPlan[relaystore.PlanSelfHost]
}

// PreTierDomainCap is the common plan ceiling when paid tiers are disabled.
const PreTierDomainCap = relaystore.DefaultMemberDomainCap

// DomainCapExceededMessage explains the plan limit and directs members to the operator.
func DomainCapExceededMessage(plan string) string {
	cap := CapForPlan(plan)
	noun := "domains"
	if cap == 1 {
		noun = "domain"
	}
	return fmt.Sprintf(
		"Your %s tier allows up to %d %s. Contact the operator if you need more.",
		plan, cap, noun,
	)
}

// EffectiveDomainCapExceededMessage uses the free limit while paid tiers are off.
func EffectiveDomainCapExceededMessage(plan string, paidTiersEnabled bool) string {
	if paidTiersEnabled {
		return DomainCapExceededMessage(plan)
	}
	noun := "domains"
	if PreTierDomainCap == 1 {
		noun = "domain"
	}
	return fmt.Sprintf(
		"The free tier is limited to %d %s. Contact the operator if you need more.",
		PreTierDomainCap, noun,
	)
}

// EffectiveDomainCapForMember resolves the cap and matching error message.
// Unknown plans normalize to self-host. Founder grants derive directly from
// stored founding status. Stored hourly and daily limits do not affect the cap.
func EffectiveDomainCapForMember(founding bool, plan string, memberHourly, memberDaily int) (cap int, exceededMsg string) {
	if _, ok := DomainCapByPlan[plan]; !ok {
		plan = relaystore.PlanSelfHost
	}
	ent := ResolveEntitlements(founding, plan, memberHourly, memberDaily)
	if founding {
		return ent.DomainCap, fmt.Sprintf("Founding members can enroll up to %d sending domains.", ent.DomainCap)
	}
	return ent.DomainCap, EffectiveDomainCapExceededMessage(plan, false)
}

// EffectiveDomainCapForAccount resolves explicit operator overrides and defaults.
func EffectiveDomainCapForAccount(member *relaystore.Member) (int, string) {
	if member == nil {
		return EffectiveDomainCapForMember(false, "", 0, 0)
	}
	if member.DomainCapOverride != nil {
		cap := member.DomainCap()
		noun := "domains"
		if cap == 1 {
			noun = "domain"
		}
		return cap, fmt.Sprintf("Your account allows up to %d sending %s. Contact the operator if you need more.", cap, noun)
	}
	return EffectiveDomainCapForMember(member.FoundingMember, member.Plan, member.HourlyLimit, member.DailyLimit)
}

const (
	memberStatusRateLimit            = 12
	memberStatusRateWindow           = time.Minute
	memberStatusPerMemberConcurrency = 1
	memberStatusGlobalConcurrency    = 8
)

// New creates an admin API handler.
func New(store *relaystore.Store, adminToken, domain string) *API {
	return NewWithLabelChecker(store, adminToken, domain, nil)
}

// NewWithLabelChecker creates an admin API handler with label verification
// and re-verification support.
func NewWithLabelChecker(store *relaystore.Store, adminToken, domain string, lc *relay.LabelChecker) *API {
	return NewFull(store, adminToken, domain, lc, nil)
}

// NewFull creates an admin API handler with all optional components.
func NewFull(store *relaystore.Store, adminToken, domain string, lc *relay.LabelChecker, spf *relay.SPFChecker) *API {
	return NewComplete(store, adminToken, domain, lc, spf)
}

// NewComplete creates an admin API handler with the optional mail checks.
func NewComplete(store *relaystore.Store, adminToken, domain string, lc *relay.LabelChecker, spf *relay.SPFChecker) *API {
	a := &API{
		store:            store,
		accounts:         store,
		adminToken:       adminToken,
		domain:           domain,
		labelChecker:     lc,
		spfChecker:       spf,
		mux:              http.NewServeMux(),
		testSendLimiter:  newRateLimiter(5, time.Hour, nil),
		accountsOrigin:   "https://" + domain,
		opMailPublicSite: "https://" + domain,
		authThrottle:     relay.NewAuthFailureThrottle(relay.AuthFailureLimit, relay.AuthFailureWindow, nil),
		memberStatusGate: newMemberStatusGate(
			memberStatusRateLimit,
			memberStatusRateWindow,
			memberStatusPerMemberConcurrency,
			memberStatusGlobalConcurrency,
			nil,
		),
	}
	a.mux.HandleFunc("/admin/members", a.handleListMembers)
	a.mux.HandleFunc("GET /admin/delivery-review", a.handleDeliveryReviewList)
	a.mux.HandleFunc("POST /admin/delivery-review/{id}", a.handleDeliveryReviewResolve)
	// Warming overrides require a reason and authenticated audit identity; DELETE clears them.
	a.mux.HandleFunc("POST /admin/members/{did}/warming-override", a.handleWarmingOverrideSet)
	a.mux.HandleFunc("DELETE /admin/members/{did}/warming-override", a.handleWarmingOverrideClear)
	a.mux.HandleFunc("/admin/member/", a.handleMember)
	a.mux.HandleFunc("/admin/bounce-reporting/", a.handleBounceReporting)
	a.mux.HandleFunc("/admin/stats", a.handleStats)
	// Durable notification queue: /admin/notifications/dead-letter
	// lists rows that hit MaxNotificationAttempts so an operator can
	// triage them. Admin-authenticated; read-only.
	a.mux.HandleFunc("/admin/notifications/dead-letter", a.handleNotificationsDeadLetter)
	a.mux.HandleFunc("/admin/domain/", a.handleDomain)
	a.mux.HandleFunc("/admin/warmup", a.handleWarmup)
	// Per-DID send/bounce/complaint rollup over a rolling window.
	// Read by the labeler's clean-sender computation and useful
	// to operators investigating a specific member's deliverability.
	a.mux.HandleFunc("/admin/sender-reputation", a.handleSenderReputation)
	// Append-only OAuth signin audit. Powers the Grafana "who signed in
	// and when" panel. Admin-authenticated; read-only.
	a.mux.HandleFunc("/admin/oauth-signins", a.handleOAuthSignins)

	// Retain idempotent encryption migrations for installations with legacy plaintext rows.
	a.mux.HandleFunc("/admin/migrate-dkim-encryption", a.handleMigrateDKIMEncryption)

	a.mux.HandleFunc("/admin/dkim-check/", a.handleDKIMCheck)
	a.mux.HandleFunc("/admin/domain-dkim-rotation/", a.handleOperatorDKIMRotation)

	// Typed account operations used by Accounts over the private API.
	// Accounts receives no direct database access. See account_api.go
	// for the per-endpoint contract.
	a.mux.HandleFunc("/admin/account/member/", a.handleAccountMember)
	a.mux.HandleFunc("/admin/account/builders-membership", a.handleBuildersMembership)
	a.mux.HandleFunc("/admin/account/domain/", a.handleAccountDomain)
	a.mux.HandleFunc("/admin/account/domains/", a.handleAccountDomainInbound)
	a.mux.HandleFunc("/admin/account/pending-enrollment/", a.handleAccountPendingEnrollment)

	// Public (API-key-authenticated) endpoint for members to check their own status.
	// No admin token required — authenticated by the member's SMTP API key.
	a.mux.HandleFunc("/member/status", a.handleMemberSelfStatus)
	// Self-service deliverability metrics — API-key-authenticated like /member/status.
	a.mux.HandleFunc("/member/deliverability", a.handleMemberSelfDeliverability)
	return a
}

func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/internal/inbox/v1/domains/provision" || r.URL.Path == "/internal/inbox/v1/domains/usage" {
		a.serveInboxDomainProvision(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/internal/accounts/v1/") {
		a.serveAccountsService(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/builders/v") && !strings.HasPrefix(r.URL.Path, "/builders/v1/") {
		http.NotFound(w, r)
		return
	}
	if path, ok := strings.CutPrefix(r.URL.Path, "/builders/v1/"); ok {
		request := r.Clone(r.Context())
		request.URL.Path, request.URL.RawPath = "/"+path, ""
		if request.URL.Path == "/admin/account/builders-membership" || strings.HasPrefix(request.URL.Path, "/admin/account/builders-membership/") {
			w.Header().Set("Cache-Control", "private, no-store")
		}
		// The versioned surface accepts only the scoped service credential.
		// Authorize before dispatch, including routes with no admin middleware.
		if !a.isBuildersRequest(request) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !a.authorizeBuilders(w, request) {
			return
		}
		w.Header().Set("X-Comail-Builders-API-Version", "1")
		a.mux.ServeHTTP(w, request)
		return
	}
	if r.URL.Path == "/admin/account/builders-membership" || strings.HasPrefix(r.URL.Path, "/admin/account/builders-membership/") {
		w.Header().Set("Cache-Control", "private, no-store")
	}
	// Keep the scoped authorization boundary on the fixed private routes too.
	// The versioned public-to-Accounts client uses /builders/v1; retained Relay
	// callers may use the same narrow handlers on their original paths.
	if a.isBuildersRequest(r) && !a.authorizeBuilders(w, r) {
		return
	}
	a.mux.ServeHTTP(w, r)
}

// --- Auth middleware ---

func (a *API) requireAuth(w http.ResponseWriter, r *http.Request) bool {
	provided := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if a.adminToken == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	if a.isBuildersRequest(r) {
		return a.authorizeBuilders(w, r)
	}
	// Constant-time compare against both the primary and the optional
	// previous token. The previous-token slot exists to support zero-
	// downtime rotation: an operator deploys with ADMIN_TOKEN_PREV set to
	// the OLD value while ADMIN_TOKEN holds the NEW value, updates every
	// downstream consumer, then redeploys with ADMIN_TOKEN_PREV cleared.
	// Both comparisons run unconditionally so timing cannot leak which
	// slot accepted the request.
	primaryOK := subtle.ConstantTimeCompare([]byte(provided), []byte(a.adminToken)) == 1
	prevOK := a.prevAdminToken != "" && subtle.ConstantTimeCompare([]byte(provided), []byte(a.prevAdminToken)) == 1
	if !primaryOK && !prevOK {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

// SetPrevAdminToken accepts a previous token alongside the primary during
// rotation; empty disables the previous slot. Configured tokens use constant-time
// comparisons.
//
// Rotate tokens in this order:
//  1. Deploy with ADMIN_TOKEN=<new>, ADMIN_TOKEN_PREV=<old>.
//  2. Update consumers to the new token.
//  3. Redeploy with ADMIN_TOKEN_PREV cleared.
func (a *API) SetPrevAdminToken(token string) {
	a.prevAdminToken = token
	if token == "" || a.buildersToken == "" {
		a.buildersPrevToken = ""
		return
	}
	a.buildersPrevToken = BuildersAPIToken(token)
}

// SetMigrationEndpointsEnabled toggles the one-time encryption-migration
// endpoints. When false (the default), the handlers return 404 so a probing
// scan cannot distinguish disabled endpoints from missing ones. Enable this
// only during a migration window.
func (a *API) SetMigrationEndpointsEnabled(enabled bool) {
	a.enableMigrations = enabled
}

// --- OAuth signins audit ---

// OAuthSigninResponse is one row of the /admin/oauth-signins JSON
// payload. Field names are part of the dashboard contract; renaming
// requires a coordinated dashboard update.
type OAuthSigninResponse struct {
	ID        int64  `json:"id"`
	DID       string `json:"did"`
	Handle    string `json:"handle"`
	PDS       string `json:"pds"`
	Domain    string `json:"domain"`
	Flow      string `json:"flow"`
	CreatedAt string `json:"createdAt"` // RFC3339 UTC
}

// handleOAuthSignins returns recent OAuth callback completions in
// newest-first order. Query parameters:
//
//	since  — RFC3339 timestamp; only rows >= this time are returned
//	limit  — integer; default 500, capped at 5000
//
// Response: {"signins":[{...}, ...]}
func (a *API) handleOAuthSignins(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !a.requireAuth(w, r) {
		return
	}

	var since time.Time
	if raw := strings.TrimSpace(r.URL.Query().Get("since")); raw != "" {
		t, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			http.Error(w, "invalid 'since' (must be RFC3339)", http.StatusBadRequest)
			return
		}
		since = t.UTC()
	}

	limit := 0
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			http.Error(w, "invalid 'limit'", http.StatusBadRequest)
			return
		}
		limit = n
	}

	signins, err := a.store.ListOAuthSignins(r.Context(), since, limit)
	if err != nil {
		log.Printf("admin.oauth_signins: error=%v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	resp := make([]OAuthSigninResponse, len(signins))
	for i, s := range signins {
		resp[i] = OAuthSigninResponse{
			ID:        s.ID,
			DID:       s.DID,
			Handle:    s.Handle,
			PDS:       s.PDS,
			Domain:    s.Domain,
			Flow:      s.Flow,
			CreatedAt: s.CreatedAt.UTC().Format(time.RFC3339),
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string][]OAuthSigninResponse{"signins": resp})
}
