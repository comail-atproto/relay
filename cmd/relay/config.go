// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/mail"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/comail-atproto/comail-relay/pkg/featureflags"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// Environment values for RelayConfig.Environment.
const (
	EnvironmentProduction = "production"
	EnvironmentStaging    = "staging"
)

// RelayConfig holds the relay-specific configuration.
type RelayConfig struct {
	SupportPolicies           []relaystore.SupportPolicy `json:"supportPolicies,omitempty"`
	CreditBilling             *creditBillingConfig       `json:"creditBilling,omitempty"`
	InboxRecipientSocket      string                     `json:"inboxRecipientSocket,omitempty"`
	InboxRecipientTokenFile   string                     `json:"inboxRecipientTokenFile,omitempty"`
	InboxRecipientRouteDomain string                     `json:"inboxRecipientRouteDomain,omitempty"`
	InboxRecipientDomains     []string                   `json:"inboxRecipientDomains,omitempty"`
	OperatorAppURL            string                     `json:"operatorAppUrl,omitempty"`
	// Inbox alias-sender authority. Both empty keeps Relay to the exact Inbox mailbox.
	InboxAliasSenderSocket    string `json:"inboxAliasSenderSocket,omitempty"`
	InboxAliasSenderTokenFile string `json:"inboxAliasSenderTokenFile,omitempty"`
	// Inbox local delivery authority. Both empty sends all mail over SMTP.
	InboxLocalDeliverySocket    string `json:"inboxLocalDeliverySocket,omitempty"`
	InboxLocalDeliveryTokenFile string `json:"inboxLocalDeliveryTokenFile,omitempty"`

	InboxDomainSigningSocket      string `json:"inboxDomainSigningSocket,omitempty"`
	InboxDomainSigningTokenFile   string `json:"inboxDomainSigningTokenFile,omitempty"`
	InboxDomainProvisionTokenFile string `json:"inboxDomainProvisionTokenFile,omitempty"`
	// Environment is production (also the empty default) or staging. Staging
	// disables SMTP delivery and requires the host and marker checks.
	Environment string `json:"environment,omitempty"`

	// SMTP submission
	SMTPAddr string `json:"smtpAddr"` // default ":587"
	Domain   string `json:"domain"`   // relay domain, e.g. "atmos.email"

	// Inbound SMTP (bounce processing)
	InboundAddr string `json:"inboundAddr"` // default ":25" (port 25 for receiving bounces)
	// DownstreamSMTPRoutes delegates exact non-Relay recipient domains over
	// verified STARTTLS. The downstream SMTP peer owns recipient eligibility.
	DownstreamSMTPRoutes          []relay.DownstreamSMTPRoute `json:"downstreamSmtpRoutes,omitempty"`
	DownstreamSMTPRoutesDirectory string                      `json:"downstreamSmtpRoutesDirectory,omitempty"`

	// InboundRateLimitMsgsPerMinute caps per-IP MAIL FROM requests. Zero
	// loads the default 30; negative values disable the rate limit.
	InboundRateLimitMsgsPerMinute float64 `json:"inboundRateLimitMsgsPerMinute"`
	// InboundRateLimitBurst is the per-IP bucket capacity; zero loads the default 10.
	InboundRateLimitBurst int `json:"inboundRateLimitBurst"`

	// AdminAddr defaults to loopback to avoid exposing the admin API when omitted.
	// Cross-host consumers require an explicit reachable bind address.
	AdminAddr  string `json:"adminAddr"`  // default "127.0.0.1:8080"
	AdminToken string `json:"adminToken"` // Bearer token for admin API
	// Each private application API requires its own activated Unix socket and credential.
	OperatorControlTokenFile string `json:"operatorControlTokenFile,omitempty"`

	// AdminTokenPrev permits overlapping bearer tokens during rotation. Deploy
	// the new primary and old secondary, update consumers, then clear the secondary.
	// Both comparisons are constant-time. Env override: ADMIN_TOKEN_PREV.
	AdminTokenPrev string `json:"adminTokenPrev"`

	// OperatorTailscaleLogins is unused and retained for strict JSON compatibility.
	// Operator dashboard authentication uses atproto sessions.
	OperatorTailscaleLogins []string `json:"operatorTailscaleLogins,omitempty"`

	// TrustedAdminProxyCIDR is unused and retained for strict JSON compatibility.
	// The dashboard does not trust Tailscale-User-Login for authentication.
	TrustedAdminProxyCIDR string `json:"trustedAdminProxyCIDR,omitempty"`

	// AdminLoopbackAddr adds a loopback listener on the same admin mux for
	// local TLS ingress. The primary listener remains available to cross-host
	// consumers; neither listener confers identity without authentication.
	AdminLoopbackAddr string `json:"adminLoopbackAddr,omitempty"`

	// EnableMigrationEndpoints exposes encryption-rotation handlers during
	// a migration window. Otherwise they return 404. Env: ENABLE_MIGRATION_ENDPOINTS.
	EnableMigrationEndpoints bool `json:"enableMigrationEndpoints"`

	// EnrollStartRateLimit caps per-IP enrollment-start requests; zero uses the API default.
	// Env override: ENROLL_START_RATE_LIMIT.
	EnrollStartRateLimit int `json:"enrollStartRateLimit"`

	// EnrollStartRateWindowSeconds defaults to the API's one-hour window.
	// Env override: ENROLL_START_RATE_WINDOW_SECONDS.
	EnrollStartRateWindowSeconds int `json:"enrollStartRateWindowSeconds"`

	// MailTransport selects relay (default) or resend for user-facing system mail.
	// Resend needs RESEND_API_KEY and a verified sending domain; missing credentials
	// or initialization failure falls back to direct MX. Operator mail stays direct MX.
	// Env override: MAIL_TRANSPORT.
	MailTransport string `json:"mailTransport,omitempty"`

	// ResendFromAddress must use a Resend-verified domain and defaults to
	// Comail <hello@comail.at>. Env override: RESEND_FROM_ADDRESS.
	ResendFromAddress string `json:"resendFromAddress,omitempty"`

	// AdminOrigins contains the externally reachable dashboard origins for CSRF
	// checks. Empty denies state-changing admin requests.
	AdminOrigins []string `json:"adminOrigins"`

	// ServiceDID is the required JWT audience for POST /xrpc/email.atmos.sendMessage.
	// Empty leaves the endpoint registered but returning 501 NotConfigured.
	ServiceDID                  string `json:"serviceDID,omitempty"`
	PrepareInboxDeliverySenders bool   `json:"prepareInboxDeliverySenders,omitempty"`
	PDSHostedDomainOwner        string `json:"pdsHostedDomainOwner,omitempty"`
	PDSInboxIssuer              string `json:"pdsInboxIssuer,omitempty"`
	PDSSubmissionHost           string `json:"pdsSubmissionHost,omitempty"`
	PDSSubmissionRelayTokenFile string `json:"pdsSubmissionRelayTokenFile,omitempty"`

	// Labeler
	// LabelerURL selects XRPC label checks. Only trusted HTTP-only staging may omit it.
	LabelerURL string `json:"labelerURL"`
	// LabelerAdminURL selects internal /admin RPCs, falling back to LabelerURL.
	// Use an internal host because public labeler hosts reject /admin routes.
	LabelerAdminURL string `json:"labelerAdminURL"`
	// LabelerAdminToken authenticates labeler admin RPCs, including rechecks and revocation.
	// Without it, the immediate re-label action is unavailable.
	LabelerAdminToken string `json:"labelerAdminToken"`

	// AttestationDriftIntervalMinutes defaults to one hour, clamped to
	// 15 minutes through 24 hours. The sweep reports missing operator labels
	// through logs and atmos_relay_attestation_drift; it does not repair them.
	AttestationDriftIntervalMinutes int `json:"attestationDriftIntervalMinutes,omitempty"`

	// TLS
	TLSCertFile string `json:"tlsCertFile"` // path to TLS cert
	TLSKeyFile  string `json:"tlsKeyFile"`  // path to TLS key

	// PublicAddr binds direct HTTPS. A loopback PublicHTTPAddr backend can
	// instead use independently owned TLS ingress; configuring both is rejected.
	PublicAddr string `json:"publicAddr"`
	// PublicBaseURL is the externally reachable unsubscribe origin used in
	// List-Unsubscribe headers. Empty disables those headers and the public handler.
	PublicBaseURL string `json:"publicBaseURL"`

	// AdminBaseURL must reach admin-mux endpoints for operator mail links.
	// Empty falls back to PublicBaseURL with a startup warning; public hosts
	// may not serve those admin paths.
	AdminBaseURL string `json:"adminBaseUrl"`

	// OperatorBootstrap seeds did[=role] entries separated by commas at startup.
	// Bare DIDs use admin; roles are admin, operator, or viewer. Existing roles
	// are preserved, and parse or seed errors are logged without aborting startup.
	// Env override: OPERATOR_BOOTSTRAP.
	OperatorBootstrap string `json:"operatorBootstrap,omitempty"`

	// PublicDomains assigns hostname routes: site, infra, redirect, proxy,
	// console, docs, or mta-sts. Redirect uses 301 plus the request path;
	// mta-sts serves the RFC 8461 policy. Direct TLS uses per-host certificates.
	// Empty uses the legacy single-certificate site handler without host isolation.
	PublicDomains []PublicDomain `json:"publicDomains"`

	// FBLAllowedCIDRs optionally restricts operator-DKIM-verified feedback by IP.
	// Empty configuration preserves DKIM-only attribution. Invalid configured
	// ranges disable attribution. There is no environment override.
	FBLAllowedCIDRs []string `json:"fblAllowedCIDRs,omitempty"`

	// Storage
	StateDir             string `json:"stateDir"` // default "./state"
	AccountsDatabasePath string `json:"accountsDatabasePath"`

	// Rate limits
	HourlyLimit     int `json:"hourlyLimit"`     // default 100
	DailyLimit      int `json:"dailyLimit"`      // default 1000
	GlobalPerMinute int `json:"globalPerMinute"` // default 500

	// Optional Osprey integration; empty disables it.
	KafkaBroker       string `json:"kafkaBroker"` // e.g. "localhost:9092"
	KafkaUsername     string `json:"kafkaUsername"`
	KafkaPasswordFile string `json:"kafkaPasswordFile"`
	kafkaPassword     string
	OspreyURL         string `json:"ospreyURL"` // e.g. "https://osprey-api.example.com"

	// SiteBaseURL is the externally reachable HTTPS site origin for OAuth
	// metadata and /enroll/attest/{start,callback}. The OAuth client_id must
	// match the publicly served metadata URL.
	SiteBaseURL string `json:"siteBaseURL"`

	// BuildConsoleBaseURL is the HTTPS console origin for /auth/login and session
	// handoff. The shared OAuth callback issues a short-lived FlowConsoleHandoff
	// ticket checked for signature, UA, single-use jti, and nonce before creating
	// the console account session. Empty disables handoff routes.
	BuildConsoleBaseURL string `json:"buildConsoleBaseUrl,omitempty"`

	// DocsBaseURL is the canonical documentation origin. When set, /docs on
	// the marketing host redirects there; the matching publicDomains entry
	// uses the narrow "docs" role so account and API routes stay unavailable.
	DocsBaseURL string `json:"docsBaseUrl,omitempty"`

	// LegacySiteBaseURL enables host-aware OAuth metadata for a legacy HTTPS origin.
	// New flows use the canonical client. In-flight legacy callbacks can still fail
	// token exchange because the canonical ClientID differs; metadata availability
	// does not guarantee those flows complete. Empty disables this compatibility path.
	LegacySiteBaseURL string `json:"legacySiteBaseURL,omitempty"`

	// LegacyClientName populates the client_name field in the legacy
	// metadata document. Only relevant when LegacySiteBaseURL is set.
	// Empty falls back to "comail".
	LegacyClientName string `json:"legacyClientName,omitempty"`

	// OAuthClientMetadataURL overrides client_id, otherwise derived from SiteBaseURL
	// plus /.well-known/atproto-oauth-client-metadata.json. It lets a public host
	// serve metadata for a private network callback reachable by the user's browser.
	// When set, the configured URL's owner must serve the metadata document.
	OAuthClientMetadataURL string `json:"oauthClientMetadataURL"`

	// StagingOAuthClients serves extra public documents at
	// /.well-known/<Slug>-client-metadata.json for staging or preview callbacks
	// that the user's browser can reach. Empty registers no extra documents.
	StagingOAuthClients []StagingOAuthClient `json:"stagingOAuthClients"`

	// Pool-level operator DKIM. Every outbound message gets a second DKIM
	// signature with d=OperatorDKIMDomain so FBL complaints (Microsoft JMRP,
	// Yahoo CFL, etc.) route to one pool-level registration instead of each
	// member registering individually. Omit to disable operator signing
	// (message gets member-domain-only signatures).
	OperatorDKIMKeyPath string `json:"operatorDKIMKeyPath"` // default: StateDir/operator-dkim-keys.json
	OperatorDKIMDomain  string `json:"operatorDKIMDomain"`  // default: Domain (relay domain)

	// RelayPublicIP supplies the outbound IPv4 for members' SPF ip4 mechanisms.
	// Empty preserves the operator-address placeholder for previews.
	RelayPublicIP string `json:"relayPublicIP"`

	// DMARCRelaySourceIPs optionally lists every outbound relay egress IP
	// that should count toward Comail DMARC health. When omitted, startup
	// uses RelayPublicIP as the single source. An empty effective list is
	// fail-closed: reports remain visible but no traffic is scored as Comail.
	DMARCRelaySourceIPs []string `json:"dmarcRelaySourceIPs,omitempty"`
	// DMARCTrustedReporterDomains lists exact trusted DKIM signing domains.
	// Nil uses the built-in reporter set; an explicit empty list disables ingestion.
	DMARCTrustedReporterDomains []string `json:"dmarcTrustedReporterDomains"`

	// OperatorForwardTo is the fallback destination for operator mail and events.
	// Without a recipient, FBL mail retains only sanitized inbound summaries.
	OperatorForwardTo string `json:"operatorForwardTo"`
	// OperatorMailRecipients overrides postmaster, abuse, dmarc, tls-reports,
	// fbl and signups via OPERATOR_MAIL_RECIPIENTS. Missing categories use
	// OperatorForwardTo. Keep this out of JSON for older config readers.
	OperatorMailRecipients relay.OperatorMailRecipients `json:"-"`

	// SystemMailReplyTo sets Reply-To (and Resend reply_to) on system mail.
	// It falls back to OperatorForwardTo; when both are empty, Reply-To is omitted.
	SystemMailReplyTo string `json:"systemMailReplyTo"`

	// MailTemplateDir overrides the embedded system-mail templates.
	// Files present there replace same-named embedded defaults; missing
	// files fall back. A malformed override fails startup. Default:
	// StateDir/mail-templates when that directory exists, else embedded
	// only. See pkg/relay/mailtemplates.go.
	MailTemplateDir string `json:"mailTemplateDir"`

	// Brand overrides for system mail. Empty values keep the Comail
	// defaults. URLs must be absolute https; palette entries must be
	// plain CSS #hex or named colors — violations fail startup.
	BrandSupportEmail string            `json:"brandSupportEmail"`
	BrandRelayDomain  string            `json:"brandRelayDomain"`
	BrandName         string            `json:"brandName"`
	BrandHomeURL      string            `json:"brandHomeURL"`
	BrandDocsURL      string            `json:"brandDocsURL"`
	BrandAccountURL   string            `json:"brandAccountURL"`
	BrandLogoURL      string            `json:"brandLogoURL"`
	BrandPalette      map[string]string `json:"brandPalette"`

	// SignupNtfyTopicURL adds best-effort signup notifications with an admin review link.
	// Empty URL or missing NTFY_ATMOS_TOKEN disables them.
	SignupNtfyTopicURL string `json:"signupNtfyTopicURL"`

	// AlertNtfyTopicURL, when set, is the authenticated ntfy topic used by
	// Sentinel and by the operator dashboard's "Send test page" button. It is
	// the same isolated paging channel used by infra crash/metrics alerts, so
	// the button exercises the production transport end-to-end. Token comes
	// from NTFY_ATMOS_TOKEN. Empty URL/token disables both paths safely.
	AlertNtfyTopicURL string `json:"alertNtfyTopicURL"`

	// OperatorWebhookURL receives enrollment and member-state events by HTTP POST.
	// Empty disables notifications.
	OperatorWebhookURL string `json:"operatorWebhookURL"`
	// OperatorWebhookSecret signs webhook POSTs with HMAC-SHA256 in X-Atmos-Signature.
	// Receivers should verify it when they lack another way to authenticate the sender.
	OperatorWebhookSecret string `json:"operatorWebhookSecret"`

	// SessionSecretFile contains the base64 member signing seed (at least 32
	// decoded bytes). New sessions use Ed25519; existing HMAC cookies still
	// verify during the console move. Accounts receives only the public key.
	SessionSecretFile string `json:"sessionSecretFile"`

	// BuildersMembershipSecretFile verifies Bulwark's read-only membership assertions.
	BuildersMembershipSecretFile string `json:"buildersMembershipSecretFile,omitempty"`

	// OperatorSessionKeyFile contains the Ed25519 private key used only by relay.
	OperatorSessionKeyFile string `json:"operatorSessionKeyFile"`

	// Deprecated: ignored; remove after Infra stops writing this field.
	WebProxyURL string `json:"webProxyURL,omitempty"`

	// FrontendDistDir supplies frontend error shells for local handlers.
	// Empty disables replacement; the relay needs read access to the configured files.
	FrontendDistDir         string `json:"frontendDistDir,omitempty"`
	PublicFrontendDistDir   string `json:"publicFrontendDistDir,omitempty"`
	BuildersFrontendDistDir string `json:"buildersFrontendDistDir,omitempty"`

	// StagingHostname must exactly match the host when loading staging config.
	// The default is defaultStagingHostname; mismatch rejects startup.
	StagingHostname string `json:"stagingHostname,omitempty"`

	// StagingMarkerPath must exist when loading staging config.
	// The default is defaultStagingMarkerPath; the host must provide it.
	StagingMarkerPath string `json:"stagingMarkerPath,omitempty"`

	// StagingAllowedUser must match the Tailscale-User-Login header supplied by
	// trusted staging ingress for POST /enroll/_dev/mint-session. A mismatch
	// returns 403 and a notification; empty disables development session minting.
	StagingAllowedUser string `json:"stagingAllowedUser,omitempty"`

	// StagingSignupFixtureDID allows resetting only an empty, synthetic signup
	// fixture. Empty disables the endpoint; production never registers it.
	StagingSignupFixtureDID string `json:"stagingSignupFixtureDID,omitempty"`

	// PublicHTTPAddr is an optional literal-loopback backend for an independently
	// owned TLS ingress. Staging requires it; production may retain direct TLS
	// or use this local backend. Never bind it to a network-facing address.
	PublicHTTPAddr string `json:"publicHTTPAddr,omitempty"`

	// Features loads only ATMOS_FEATURE_<NAME>=<bool> environment entries.
	// The JSON exclusion prevents config files from enabling flags.
	Features Features `json:"-"`

	// Sentinel configures sender anomaly detection; see pkg/sentinel.
	Sentinel SentinelConfig `json:"sentinel,omitempty"`
}

// SentinelConfig is the relay-config block that controls the Sentinel
// engine. Fields are optional; zero values fall through to
// sentinel.DefaultConfig(). Set Enabled=false to disable the engine
// entirely (no goroutine, no hooks, no SQLite writes).
type SentinelConfig struct {
	// Enabled toggles the engine. Defaults to true on production
	// configs that omit the sentinel block. When enabled, relay events
	// update profiles and the tick loop evaluates rules, persists alerts,
	// and dispatches configured notifications. Autonomous red-tier
	// suspension is gated separately by EnforcementEnabled.
	Enabled *bool `json:"enabled,omitempty"`

	// TickIntervalSeconds is how often the engine wakes (default 60).
	TickIntervalSeconds int `json:"tickIntervalSeconds,omitempty"`

	// TickBudgetSeconds is the per-tick context deadline (default 45).
	TickBudgetSeconds int `json:"tickBudgetSeconds,omitempty"`

	// WindowDurationSeconds defaults to 3600 (one hour); tests can shorten it.
	WindowDurationSeconds int `json:"windowDurationSeconds,omitempty"`

	// EMAAlphaSlow is the smoothing factor for slow EMAs (default 0.1).
	EMAAlphaSlow float64 `json:"emaAlphaSlow,omitempty"`

	// EMAAlphaFast is the smoothing factor for fast EMAs (default 0.3).
	EMAAlphaFast float64 `json:"emaAlphaFast,omitempty"`

	// Thresholds uses sentinel.DefaultThresholds for zero values.
	Thresholds SentinelThresholdsConfig `json:"thresholds,omitempty"`

	// MinSendsForDetection is the per-window send floor below which
	// most rules skip evaluation (default 10).
	MinSendsForDetection int64 `json:"minSendsForDetection,omitempty"`

	// MinWindowsForEmaRules is the maturity gate (default 48 windows).
	MinWindowsForEmaRules int64 `json:"minWindowsForEmaRules,omitempty"`

	// AlertDedupHours is the per-(member, rule, tier) suppression
	// window in hours (default 2).
	AlertDedupHours int `json:"alertDedupHours,omitempty"`

	// YellowAutoResolveWindows / OrangeAutoResolveWindows control
	// auto-step-down cadence (defaults 2 / 4).
	YellowAutoResolveWindows int64 `json:"yellowAutoResolveWindows,omitempty"`
	OrangeAutoResolveWindows int64 `json:"orangeAutoResolveWindows,omitempty"`

	// ListWashingLookbackHours is the rolling window for unique-
	// recipient bounce-ratio aggregation (default 24).
	ListWashingLookbackHours int `json:"listWashingLookbackHours,omitempty"`

	// ListWashingMinUnique is the floor below which list_washing
	// never fires (default 10).
	ListWashingMinUnique int64 `json:"listWashingMinUnique,omitempty"`

	// AlertWebhookURL receives Sentinel alert events. Empty disables dispatch;
	// alerts still persist and remain available through /admin/sentinel/alerts.
	AlertWebhookURL string `json:"alertWebhookURL,omitempty"`

	// AlertMentionUser is the MXID @-mentioned on red tier alerts.
	// Example: "@user:matrix.example.com". Empty leaves red
	// alerts still posting but without an inline mention.
	AlertMentionUser string `json:"alertMentionUser,omitempty"`

	// AlertMaxAttempts caps dispatcher retries per alert before delivery_failed (default 3).
	AlertMaxAttempts int64 `json:"alertMaxAttempts,omitempty"`

	// EnforcementEnabled defaults to nil, which detects, alerts, and transitions
	// tiers without changing member state. True also permits red-tier suspension
	// and the bounce-rate auto-suspension migration.
	EnforcementEnabled *bool `json:"enforcementEnabled,omitempty"`
}

// SentinelThresholdsConfig mirrors sentinel.Thresholds for JSON
// parsing. Zero values pass through to the package defaults.
type SentinelThresholdsConfig struct {
	VolumeSpikeYellow          float64 `json:"volumeSpikeYellow,omitempty"`
	VolumeSpikeOrange          float64 `json:"volumeSpikeOrange,omitempty"`
	VolumeSpikeRed             float64 `json:"volumeSpikeRed,omitempty"`
	BounceRateAbsoluteRed      float64 `json:"bounceRateAbsoluteRed,omitempty"`
	ComplaintRateAbsoluteRed   float64 `json:"complaintRateAbsoluteRed,omitempty"`
	ContentDupeRatioYellow     float64 `json:"contentDupeRatioYellow,omitempty"`
	ContentDupeRatioOrange     float64 `json:"contentDupeRatioOrange,omitempty"`
	ContentDupeRatioRed        float64 `json:"contentDupeRatioRed,omitempty"`
	RecipientEntropyDropYellow float64 `json:"recipientEntropyDropYellow,omitempty"`
	RecipientEntropyDropOrange float64 `json:"recipientEntropyDropOrange,omitempty"`
	OffHoursMultiplierYellow   float64 `json:"offHoursMultiplierYellow,omitempty"`
	OffHoursMultiplierOrange   float64 `json:"offHoursMultiplierOrange,omitempty"`
	OffHoursMultiplierRed      float64 `json:"offHoursMultiplierRed,omitempty"`
	ListWashingYellow          float64 `json:"listWashingYellow,omitempty"`
	ListWashingOrange          float64 `json:"listWashingOrange,omitempty"`
	ListWashingRed             float64 `json:"listWashingRed,omitempty"`
	TransactionalBypassYellow  float64 `json:"transactionalBypassYellow,omitempty"`
	TransactionalBypassOrange  float64 `json:"transactionalBypassOrange,omitempty"`
	TransactionalBypassRed     float64 `json:"transactionalBypassRed,omitempty"`
}

// StagingOAuthClient describes a single additional OAuth
// client_metadata document the relay serves on behalf of a staging
// or preview deployment that can't host its own (private-only).
type StagingOAuthClient struct {
	// Slug is the URL-path-safe identifier. The metadata document is
	// served at /.well-known/<Slug>-client-metadata.json. Example:
	// "example-staging" → /.well-known/example-staging-client-metadata.json
	Slug string `json:"slug"`

	// RedirectURI is the OAuth callback for new requests.
	// The PDS redirects the user's browser here after auth, so the URL only
	// needs to be reachable from the browser (including over a private network).
	RedirectURI string `json:"redirectUri"`
	// LegacyRedirectURI remains advertised while old callbacks are pending.
	LegacyRedirectURI string `json:"legacyRedirectUri,omitempty"`

	// ClientName is the human-friendly name shown to users at the
	// PDS auth screen.
	ClientName string `json:"clientName"`
}

var flagConfigPath = flag.String("config", "./relay-config.json", "path to relay config file")

// stagingMarkerPath is the host-side file whose existence is one of the
// three independent factors required for IsStaging() to return true.
// Created for staging hosts; absent on production hosts.
const stagingMarkerPath = "/etc/comail-staging-marker"

const (
	defaultStagingHostname   = "comail-staging"
	defaultStagingMarkerPath = "/etc/comail-staging-marker"
)

// stagingHostnameFn and stagingMarkerStatFn allow deterministic host tests.
// Tests restore them after use; no environment setting bypasses these probes.
var (
	stagingHostnameFn   = os.Hostname
	stagingMarkerStatFn = func(path string) error {
		_, err := os.Stat(path)
		return err
	}
)

// IsStaging requires the staging environment, a hostname containing staging
// (case-insensitive), and stagingMarkerPath. Probe errors return false.
// This runtime check uses the fixed marker and substring match, separately
// from loadConfig's exact hostname and configurable marker checks.
func (cfg *RelayConfig) IsStaging() bool {
	if cfg == nil || cfg.Environment != EnvironmentStaging {
		return false
	}
	h, err := stagingHostnameFn()
	if err != nil || !strings.Contains(strings.ToLower(h), "staging") {
		return false
	}
	if err := stagingMarkerStatFn(stagingMarkerPath); err != nil {
		return false
	}
	return true
}

type stagingChecks struct {
	hostname func() (string, error)
	statFile func(path string) error
}

var defaultStagingChecks = stagingChecks{
	hostname: os.Hostname,
	statFile: func(p string) error {
		_, err := os.Stat(p)
		return err
	},
}

func loadConfig(path string) (*RelayConfig, error) {
	return loadConfigWithChecks(path, defaultStagingChecks)
}

func loadConfigWithChecks(path string, checks stagingChecks) (*RelayConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	var cfg RelayConfig
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}

	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("config must contain one JSON object")
	}

	if strings.TrimSpace(cfg.AccountsDatabasePath) == "" {
		return nil, errors.New("accountsDatabasePath is required")
	}

	// Empty selects production; reject unknown environments before listener setup.
	switch cfg.Environment {
	case "", EnvironmentProduction, EnvironmentStaging:
	default:
		return nil, fmt.Errorf("invalid environment %q in %s: must be \"\", %q, or %q",
			cfg.Environment, path, EnvironmentProduction, EnvironmentStaging)
	}

	if cfg.Environment == EnvironmentStaging {
		if cfg.StagingHostname == "" {
			cfg.StagingHostname = defaultStagingHostname
		}
		if cfg.StagingMarkerPath == "" {
			cfg.StagingMarkerPath = defaultStagingMarkerPath
		}

		hostname, err := checks.hostname()
		if err != nil {
			return nil, fmt.Errorf("staging gate: read hostname: %w", err)
		}
		if hostname != cfg.StagingHostname {
			return nil, fmt.Errorf(
				"staging gate: hostname mismatch — config says environment=%q but hostname=%q (want %q); "+
					"refusing to boot",
				EnvironmentStaging, hostname, cfg.StagingHostname,
			)
		}
		if err := checks.statFile(cfg.StagingMarkerPath); err != nil {
			return nil, fmt.Errorf(
				"staging gate: marker file %q is required when environment=%q but stat failed (%w); "+
					"refusing to boot",
				cfg.StagingMarkerPath, EnvironmentStaging, err,
			)
		}

		// Staging ingress terminates TLS and needs an explicit loopback backend.
		if cfg.PublicHTTPAddr == "" {
			return nil, fmt.Errorf(
				"staging gate: PublicHTTPAddr is required when environment=%q; "+
					"the ingress terminates TLS and forwards to this loopback HTTP listener, "+
					"without it the staging relay has no public surface "+
					"(recommended value: \"127.0.0.1:8090\"; see docs/staging-spec.md rev 2)",
				EnvironmentStaging,
			)
		}
	}
	if cfg.PublicHTTPAddr != "" && !cfg.hasLoopbackPublicHTTP() {
		return nil, errors.New("PublicHTTPAddr requires a literal loopback IP and valid port behind owned TLS ingress")
	}
	if cfg.PublicHTTPAddr != "" && cfg.PublicAddr != "" {
		return nil, errors.New("both public listeners configured; choose direct HTTPS or the loopback backend")
	}

	// Detect explicitly empty fields as well as absent fields.
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return nil, errors.New("invalid config object")
	}
	usernameSet, fileSet := false, false
	for key := range fields {
		if strings.EqualFold(key, "kafkaUsername") {
			usernameSet = true
		}
		if strings.EqualFold(key, "kafkaPasswordFile") {
			fileSet = true
		}
	}
	if value, ok := os.LookupEnv("RELAY_KAFKA_USERNAME"); ok {
		cfg.KafkaUsername, usernameSet = value, true
	}
	if value, ok := os.LookupEnv("RELAY_KAFKA_PASSWORD_FILE"); ok {
		cfg.KafkaPasswordFile, fileSet = value, true
	}
	if usernameSet || fileSet {
		if !usernameSet || !fileSet || cfg.KafkaUsername == "" || cfg.KafkaPasswordFile == "" || strings.ContainsRune(cfg.KafkaUsername, 0) {
			return nil, errors.New("kafka username and password file must both be nonempty")
		}
		password, err := os.ReadFile(cfg.KafkaPasswordFile)
		if err != nil {
			return nil, errors.New("cannot read Kafka password file")
		}
		cfg.kafkaPassword = string(password)
		if strings.HasSuffix(cfg.kafkaPassword, "\n") {
			cfg.kafkaPassword = strings.TrimSuffix(strings.TrimSuffix(cfg.kafkaPassword, "\n"), "\r")
		}
		if cfg.kafkaPassword == "" || strings.ContainsRune(cfg.kafkaPassword, 0) {
			return nil, errors.New("kafka password file contains an invalid password")
		}
	}

	// Env var overrides
	if v := os.Getenv("ADMIN_TOKEN"); v != "" {
		cfg.AdminToken = v
	}
	if v := os.Getenv("ADMIN_TOKEN_PREV"); v != "" {
		cfg.AdminTokenPrev = v
	}
	if v := os.Getenv("ENABLE_MIGRATION_ENDPOINTS"); strings.EqualFold(v, "true") || v == "1" {
		cfg.EnableMigrationEndpoints = true
	}
	if v := os.Getenv("MAIL_TRANSPORT"); v != "" {
		cfg.MailTransport = strings.ToLower(strings.TrimSpace(v))
	}
	if v := os.Getenv("RESEND_FROM_ADDRESS"); v != "" {
		cfg.ResendFromAddress = strings.TrimSpace(v)
	}
	if v := os.Getenv("SYSTEM_MAIL_REPLY_TO"); v != "" {
		cfg.SystemMailReplyTo = strings.TrimSpace(v)
	}
	if v := os.Getenv("OPERATOR_MAIL_RECIPIENTS"); v != "" {
		if err := json.Unmarshal([]byte(v), &cfg.OperatorMailRecipients); err != nil {
			return nil, fmt.Errorf("OPERATOR_MAIL_RECIPIENTS: %w", err)
		}
		if cfg.OperatorMailRecipients == nil {
			return nil, errors.New("OPERATOR_MAIL_RECIPIENTS must be a JSON object")
		}
		for category, recipient := range cfg.OperatorMailRecipients {
			switch category {
			case "postmaster", "abuse", "dmarc", "tls-reports", "fbl", "signups":
			default:
				return nil, fmt.Errorf("OPERATOR_MAIL_RECIPIENTS: unknown category %q", category)
			}
			if recipient == "" {
				continue
			}
			address, err := mail.ParseAddress(recipient)
			if err != nil || address.Address != recipient || strings.ContainsAny(recipient, "\r\n") {
				return nil, fmt.Errorf("OPERATOR_MAIL_RECIPIENTS: %s requires a bare email address", category)
			}
		}
	}
	if v := os.Getenv("LABELER_URL"); v != "" {
		cfg.LabelerURL = v
	}
	if v := os.Getenv("LABELER_ADMIN_URL"); v != "" {
		cfg.LabelerAdminURL = v
	}
	if v := os.Getenv("LABELER_ADMIN_TOKEN"); v != "" {
		cfg.LabelerAdminToken = v
	}
	// Defaults
	if cfg.SMTPAddr == "" {
		cfg.SMTPAddr = ":587"
	}
	if cfg.AdminAddr == "" {
		// An omitted address must not expose admin routes on every interface.
		cfg.AdminAddr = "127.0.0.1:8080"
	}
	if cfg.StateDir == "" {
		cfg.StateDir = "./state"
	}
	if cfg.Domain == "" {
		cfg.Domain = "atmos.email"
	}
	if err := relay.ValidateDownstreamSMTPRoutes(cfg.DownstreamSMTPRoutes, cfg.Domain); err != nil {
		return nil, fmt.Errorf("downstream SMTP routes: %w", err)
	}
	if cfg.DownstreamSMTPRoutesDirectory == "" {
		cfg.DownstreamSMTPRoutesDirectory = os.Getenv("COMAIL_DOWNSTREAM_SMTP_ROUTES_DIRECTORY")
	}
	if cfg.DownstreamSMTPRoutesDirectory != "" && !filepath.IsAbs(cfg.DownstreamSMTPRoutesDirectory) {
		return nil, errors.New("downstream SMTP routing directory must be absolute")
	}
	if cfg.InboundRateLimitMsgsPerMinute == 0 {
		cfg.InboundRateLimitMsgsPerMinute = 30
	}
	if cfg.InboundRateLimitBurst == 0 {
		cfg.InboundRateLimitBurst = 10
	}
	if cfg.InboundAddr == "" {
		cfg.InboundAddr = ":25"
	}
	if cfg.LabelerURL == "" && !(cfg.IsStaging() && cfg.hasLoopbackPublicHTTP()) {
		return nil, errors.New("labelerURL is required (set in config or LABELER_URL env var)")
	}
	if cfg.HourlyLimit == 0 {
		cfg.HourlyLimit = 100
	}
	if cfg.DailyLimit == 0 {
		cfg.DailyLimit = 1000
	}
	if cfg.GlobalPerMinute == 0 {
		cfg.GlobalPerMinute = 500
	}
	if cfg.OperatorDKIMKeyPath == "" {
		cfg.OperatorDKIMKeyPath = cfg.StateDir + "/operator-dkim-keys.json"
	}
	if cfg.OperatorDKIMDomain == "" {
		cfg.OperatorDKIMDomain = cfg.Domain
	}

	// Load an env-only, non-nil flag map; IsEnabled also accepts nil test fixtures.
	cfg.Features = featureflags.LoadFromEnv()

	return &cfg, nil
}

// loadSessionSecret reads the session HMAC secret from the given path.
// The file is expected to contain a single base64-encoded value (with
// optional surrounding whitespace / trailing newline). The decoded
// secret must be at least 32 bytes. The path itself is reported in
// errors so misconfiguration is easy to diagnose at startup.
func loadSessionSecret(path string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("session secret file path is empty")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read session secret %s: %w", path, err)
	}
	encoded := strings.TrimSpace(string(data))
	if encoded == "" {
		return nil, fmt.Errorf("session secret %s is empty", path)
	}
	secret, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode session secret %s: %w", path, err)
	}
	if len(secret) < 32 {
		return nil, fmt.Errorf("session secret %s decoded to %d bytes, need at least 32", path, len(secret))
	}
	return secret, nil
}

func (cfg *RelayConfig) hasLoopbackPublicHTTP() bool {
	if cfg == nil {
		return false
	}
	host, portText, err := net.SplitHostPort(cfg.PublicHTTPAddr)
	ip := net.ParseIP(host)
	port, portErr := strconv.Atoi(portText)
	return err == nil && ip != nil && ip.IsLoopback() && portErr == nil && port > 0 && port <= 65535
}

func (cfg *RelayConfig) usesPublicHTTPBackend() bool {
	return cfg != nil && cfg.hasLoopbackPublicHTTP() && (cfg.Environment == "" || cfg.Environment == EnvironmentProduction || cfg.IsStaging())
}
