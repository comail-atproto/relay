// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"
)

// ErrMessageNotFound is returned by UpdateMessageStatus when the
// targeted row does not exist. Caused by a delivery callback firing
// for a spool-only entry whose DB row was never inserted (or was
// purged early). Callers should log + increment a metric so the
// orphan rate is visible — silently dropping these updates is the
// safety hole closed previously.
var ErrMessageNotFound = errors.New("relaystore: message row not found")

// Member status constants.
//
// Lifecycle (account-first onboarding, docs/account-first-onboarding-spec.md):
//
//	email_unverified — OAuth completed, email link sent, not yet clicked
//	no_domain        — email verified, no domain attached yet
//	pending          — domain attached, awaiting operator approval
//	active           — operator approved, can SMTP AUTH
//	suspended        — operator suspended (rate limit, complaints, etc.)
//
// Members enrolled via the legacy /enroll wizard land directly at
// pending (skipping email_unverified / no_domain). The new /signup
// flow walks the full ladder.
const (
	StatusActive    = "active"
	StatusSuspended = "suspended"
	// StatusPending is the default for new self-service enrollments
	// before operator review. Pending members cannot SMTP AUTH. Used as
	// a manual approval gate while the relay's IP reputation is still
	// building — one bad actor on a shared IP damages every member.
	StatusPending = "pending"
	// StatusEmailUnverified is the initial state for an account-first
	// signup: OAuth has completed, a verification email has been sent,
	// but the user has not yet clicked the link. They cannot add a
	// domain (or do anything else) until they verify.
	StatusEmailUnverified = "email_unverified"
	// StatusNoDomain is the post-verification, pre-domain state. The
	// user has a verified contact email but has not yet attached a
	// sending domain. Domain-add UI is unlocked here.
	StatusNoDomain = "no_domain"
)

// Member plan tier constants. The plan column gates downstream caps,
// quotas, and warming thresholds. 'self-host' is the default for all
// members until billing flips a row.
//
// Add new tiers by appending to ValidMemberPlans below — UpdateMemberPlan
// validates against that set so the column never receives a typo'd value.
const (
	PlanSelfHost = "self-host"
	PlanPersonal = "personal"
	PlanBusiness = "business"
	PlanAgency   = "agency"
)

// ValidMemberPlans is the closed set of plan strings accepted by
// UpdateMemberPlan. Wider than a sql CHECK constraint because Go-side
// validation lets the caller surface a typed error (vs. an opaque
// SQLITE_CONSTRAINT) while keeping the column schema simple — the
// underlying TEXT column stays free of CHECK so a future tier addition
// is a code-only change, not a migration.
var ValidMemberPlans = map[string]struct{}{
	PlanSelfHost: {},
	PlanPersonal: {},
	PlanBusiness: {},
	PlanAgency:   {},
}

// Account classes are an operator-approved sender-policy classification. They
// are intentionally separate from Plan: a commercial plan is not evidence
// that a sender's traffic pattern is safe, and a safety profile must not be
// accidentally changed by a billing transition.
const (
	AccountClassStandard   = "standard"
	AccountClassEnterprise = "enterprise"
)

// ValidAccountClasses is the closed set accepted by SetMemberAccountClassAudited.
// An empty value is normalized to standard only on member creation; mutations
// must name an explicit class so a malformed admin request cannot silently
// change policy.
var ValidAccountClasses = map[string]struct{}{
	AccountClassStandard:   {},
	AccountClassEnterprise: {},
}

// CurrentTermsVersion is the date-based version of the Terms of Service
// that enrolling members agree to. Bump this when the terms change
// materially; the old value is preserved in member records so we know
// which version each member accepted.
const CurrentTermsVersion = "2026-04-23"

// Message status constants.
const (
	MsgQueued  = "queued"
	MsgSent    = "sent"
	MsgBounced = "bounced"
	// MsgFailed is the terminal state for messages that did not produce a
	// member-attributable receiver-side delivery result (orphan reconciliation,
	// spool corruption, a recipient domain that explicitly accepts no mail, or
	// a shared-IP provider block). Distinct from MsgBounced so these failures
	// cannot enter sender reputation accounting.
	MsgFailed   = "failed"
	MsgDeferred = "deferred"
	// MsgDeliveryUnknown means no reliable receiver acceptance result exists.
	MsgDeliveryUnknown = "delivery_unknown"
)

// Default member rate limits for the standard free (clean-sender) tier.
// Schema DDL uses these as column defaults; all INSERT paths must use them
// too (not literal 0).
//
// Founding alpha members enrolled before this change keep their stored
// 100/1000 values — they are grandfathered automatically because lowering
// these constants only affects NEW member rows; existing rows are never
// rewritten. Standard tier is half the founder ceiling:
// 50/hour, 500/day, no monthly cap. The paid lever (post-launch) raises
// the daily/hourly ceiling + dedicated IP, not a monthly meter.
const (
	DefaultHourlyLimit = 50
	DefaultDailyLimit  = 500
)

// FoundingMemberCutoff is the default time limit for the founding-member
// cohort. FoundingCutoff reads the optional ATMOS_FOUNDER_CUTOFF override.
const FoundingMemberCutoff = "2026-06-09T00:00:00Z"

// Rate window type constants.
const (
	WindowHourly = "hourly"
	WindowDaily  = "daily"
)

// Member represents a DID-level relay member (identity, status, rate limits).
type Member struct {
	DID           string
	Status        string
	SuspendReason string
	SendCount     int64
	HourlyLimit   int
	DailyLimit    int
	// DomainCapOverride is nil when the member uses the default domain limit.
	DomainCapOverride *int
	// Plan is the member's billing/feature tier, one of the ValidMemberPlans
	// constants. Defaults to PlanSelfHost at INSERT via the schema column
	// default. Downstream caps, quotas, and warming thresholds key off this
	// value.
	Plan string
	// FoundingMember marks a member carrying the permanent founding-seat
	// entitlement. The original verified cohort was stamped
	// before FoundingMemberCutoff; later seats require an explicit audited
	// admin grant. It defaults false for ordinary enrollments.
	// Cohort identity is intentionally SEPARATE from Plan (billing tier):
	// a founder may sit on any plan. Future founder perks/recognition
	// should DERIVE from this flag rather than inferring founder status
	// from limit values, which is fragile (support edits, tier changes).
	FoundingMember bool
	// DIDVerified reports whether the member proved cryptographic control
	// of the DID during enrollment. False for self-service enrollments that
	// only proved domain ownership via DNS TXT; true for admin-force
	// enrollments (operator vouches) and for members who later complete
	// atproto OAuth (Phase 2). Downstream consumers (labeler, trust scoring)
	// read this to distinguish weak vs strong identity proof.
	DIDVerified     bool
	TermsAcceptedAt time.Time
	TermsVersion    string
	// ContactEmail is the verified address for account-level email
	// (verification links, status notifications). Lives at the member
	// level rather than per-domain so the account-first flow can record
	// it before any domain is attached. The denormalized cache on
	// member_domains stays in place for backward compat with the
	// existing welcome/regenerate pipeline. See
	// docs/account-first-onboarding-spec.md §"Data model changes".
	ContactEmail       string
	EmailVerified      bool
	EmailVerifyToken   string // sha256 of raw token, never the raw token
	EmailVerifyExpires time.Time
	// PendingEmail holds a new contact_email submitted via /account/email
	// but not yet confirmed by clicking the verification link. The
	// existing ContactEmail stays valid until VerifyMemberEmail's
	// pending-email branch promotes pending → contact_email. Empty
	// when no change is in flight.
	PendingEmail string
	// WarmingOverride pins the member's warming tier to an explicit
	// operator-chosen value (gitea #1410). One of
	// "warming", "ramping", "warmed", or "" (no override — the default;
	// the tier advances by enrollment age via relay.MemberTier). When
	// set, the override takes precedence in tier/limit resolution; the
	// member's own configured limits still cap via min(). Mutated only
	// through SetMemberWarmingOverride / ClearMemberWarmingOverride so
	// every change is validated and paired with a member_review_notes
	// audit row by the admin API.
	WarmingOverride string
	// AccountClass is an operator-approved sender-policy classification.
	// `enterprise` exempts only the recipient-domain-spray and static hourly
	// velocity suspensions; it never bypasses bounce, complaint, DNS, content,
	// or rate-limit protections. See docs/enterprise-sender-profile.md.
	AccountClass string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// AgeDays returns whole days since the member was created, floored at zero.
// Used to compute the warming/ramping tier: new members get reduced caps to
// protect the shared IP's reputation while they bake in. A zero-valued
// CreatedAt (e.g. stub member constructed in a test without a timestamp)
// returns 0 rather than a negative / gigantic value, so callers that feed
// this to rate-cap logic don't accidentally unlock the warmed tier.
func (m *Member) AgeDays(now time.Time) int {
	if m == nil || m.CreatedAt.IsZero() {
		return 0
	}
	age := now.Sub(m.CreatedAt)
	if age < 0 {
		return 0
	}
	return int(age / (24 * time.Hour))
}

// PendingEnrollment tracks a self-service enrollment attempt that is waiting
// for the user to publish a TXT record proving domain control. The token
// is the secret — possession of it (plus its presence at
// _atmos-enroll.<domain>) proves the caller controls the domain.
//
// Rows expire after a short TTL (default 24h, enforced by caller) and are
// pruned by CleanExpiredPendingEnrollments. Each domain can have at most
// one pending enrollment at a time; creating a second replaces the first
// so re-running the wizard with a fresh token works cleanly.
type PendingEnrollment struct {
	Token         string
	DID           string
	Domain        string
	ContactEmail  string
	TermsAccepted bool
	CreatedAt     time.Time
	ExpiresAt     time.Time
}

// MemberDomain represents a sending domain registered under a member DID.
type MemberDomain struct {
	Domain      string
	DID         string
	OwnershipID string `json:"-"`
	APIKeyHash  []byte
	// DKIM private keys are PKCS8 DER. Encrypted at rest with AES-256-GCM
	// when RELAY_PII_KEY is configured. Legacy raw PKCS8 remains readable.
	DKIMRSAPriv  []byte // RSA-2048 private key (PKCS8)
	DKIMEdPriv   []byte // Ed25519 private key (PKCS8)
	DKIMSelector string
	// Public records are populated by the scoped Builders API; private keys stay on Relay.
	DKIMRSARecord string `json:",omitempty"`
	DKIMEdRecord  string `json:",omitempty"`
	// ForwardTo is the member's real mailbox. Inbound mail to any recipient
	// under this domain is SRS-forwarded here. Empty = inbound forwarding
	// disabled for this domain (replies get 550).
	ForwardTo string
	// ContactEmail is the mailbox the relay uses to send the member
	// operator-ping + welcome + regenerate-notification system mail. Supplied
	// by the member at enrollment time. Empty = welcome/regenerate emails
	// are skipped with a logged warning (operator-ping still fires, since
	// that uses the relay-configured operator-forward address).
	ContactEmail string
	// AttestationRkey is the atproto record key (usually the domain) of
	// the email.atmos.attestation record published to the member's PDS.
	// Empty string means the OAuth publish step never ran for this domain;
	// those members never receive labels and can self-serve the publish
	// from /account/manage.
	AttestationRkey string
	CreatedAt       time.Time
	// LastUsedAt is the most recent timestamp at which any send-path
	// (SMTP submission, /v1/send, /member/status) successfully
	// authenticated against the current API key hash. Zero time means
	// "never used" — the row predates the column or the key has been
	// minted but never exercised. Updated by UpdateDomainAPIKeyLastUsed.
	LastUsedAt time.Time
	// KeyRegeneratedAt is the most recent timestamp at which the API key
	// hash was replaced (admin opmail rotation, /account/regenerate, or
	// recovery flow). Zero time means the original minted-at-enrollment
	// key is still in use. Set atomically with the hash update in
	// UpdateDomainAPIKeyHash.
	KeyRegeneratedAt time.Time
	// WarmingPhase is a free-form label (e.g. "soft-launch",
	// "ramped", "graduated") tracking where this domain sits in its
	// reputation-warming curve. Empty means
	// "derive on read from age" — the warming layer will compute a
	// phase from WarmStartAt + the current threshold table (#552).
	WarmingPhase string
	// WarmStartAt is the canonical start of this domain's warming
	// clock. Each domain owns its own clock so a new domain added
	// by an established member does not inherit the member's age.
	// Backfilled to member.created_at for pre-#551 rows (the
	// previous single-clock-per-member behavior).
	WarmStartAt time.Time
	// WarmingOverride is the operator-pinned warming tier for THIS domain
	// ("warming"/"ramping"/"warmed", or "" = none). It takes precedence over
	// the member-level warming override when resolving the domain's
	// warming gate, so a single domain can be advanced without touching the
	// member's other (or future) domains.
	WarmingOverride string
	// HourlyLimitOverride / DailyLimitOverride are optional per-domain send
	// ceilings. Zero means inherit the account aggregate ceiling. The send path
	// first takes min(account, domain), then resolves the domain's warming tier
	// and label policy within that ceiling. These fields can isolate a noisy
	// domain but cannot bypass the account boundary; warming may only reduce
	// them unless an explicit policy is allowed to bypass age-based warming.
	HourlyLimitOverride int
	DailyLimitOverride  int
}

type Message struct {
	ID                 int64
	MemberDID          string
	FromAddr           string
	ToAddr             string
	MessageID          string
	Status             string
	SMTPCode           int
	CreatedAt          time.Time
	DeliveredAt        time.Time
	ContentFingerprint string
	// IsTest marks a message as relay-originated test traffic that must
	// be excluded from every reputation/stats read site.
	// Today's writers: WarmupSender.SendTestEmail and the warmup batch
	// callback in cmd/relay/admin.go. Real member submissions leave this
	// at the zero value, so legacy rows (which default to 0) continue to
	// count as real mail — correct, because they were.
	IsTest bool
	// Category is the sender's X-Atmos-Category claim as parsed at
	// submission (#542): one of the relay.MessageCategory values, or ""
	// when the header was absent or unrecognized. The claim decides the
	// suppression bypass and used to be discarded once that decision was
	// made; recording it per recipient row is what makes "which members
	// tag transactional mail, and how much" answerable from relay data.
	Category string
}

type Stats struct {
	Members  int64
	Domains  int64
	Messages int64
	Bounces  int64
}

type Store struct {
	inboxSendersEnabled atomic.Bool
	db                  *sql.DB
	accountsDB          *sql.DB
	memberStateNotifier MemberStateNotifier
	stateMu             sync.Mutex // serializes lifecycle read/change/outbox transactions

	applicationBounceMu    sync.Mutex
	applicationBounceLocks map[string]*applicationBounceLock

	// operatorWarmupDomains is an immutable, deployment-scoped exact sender
	// allowlist. It is initialized before migrations and never widened from
	// member enrollment or process-global mutable state. A nil or empty option
	// authorizes no warming domains.
	operatorWarmupDomains []string
	dmarcMu               sync.RWMutex // protects dmarcRelaySourceIPs
	dmarcRelaySourceIPs   []string     // normalized outbound relay IPs used for DMARC health
	busyRecorder          BusyRecorder // optional; counts SQLITE_BUSY errors at hot writers
	piiKey                PIIKey       // optional; encrypts private fields at rest when set
	piiMode               PIIMode

	creditClockMu sync.RWMutex     // protects creditNow
	creditNow     func() time.Time // nil means time.Now
	// unsavedCreditBudgetSnapshot is set when Relay dropped a valid
	// Accounts snapshot on a local save error. It keeps outage overdraft
	// closed until ReplaceCreditBudgets commits a fresh snapshot.
	unsavedCreditBudgetSnapshot atomic.Bool
	// creditOutageSince is the first failed budget poll's time, in Unix
	// nanoseconds. It is deliberately in memory only: a restarted process
	// must defer retryably against an expired snapshot until its own first
	// poll saves a fresh snapshot or records a live outage.
	creditOutageSince atomic.Int64
}

// StoreOptions controls deployment-scoped store behavior. The warmup domain
// list is exact and case-insensitive. A nil or empty list disables warmup
// writes and dashboard rows; deployments must explicitly approve sender domains.
type StoreOptions struct {
	AccountsDatabasePath  string
	OperatorWarmupDomains []string
	// PIIMode defaults to legacy writes; strict also rejects unbound saved values.
	PIIMode PIIMode
}

// NewReadOnly opens the store for read-only querying and does NOT run
// migrations. Offline tools such as the CLI bounce export can use it
// alongside the live relay. WAL journal mode means the
// reader never blocks (or is blocked by) the relay's writes, which is the
// non-blocking guarantee we need; we open WAL-capable (not URI mode=ro) so
// SQLite can read frames still resident in the -wal that a pure read-only
// connection cannot see. The connection pool is capped at 1 — this is a
// single-goroutine batch tool, and one conn keeps the footprint minimal.
// Callers must Close it.
func NewReadOnly(dsn string) (*Store, error) {
	dsn = withSQLitePragmas(dsn,
		"busy_timeout(5000)",
		"journal_mode(WAL)",
		"foreign_keys(ON)",
	)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite read-only: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("open sqlite read-only: %w", err)
	}
	return &Store{db: db}, nil
}

// NewWithOptions opens the store with at-rest keys and deployment-scoped
// warmup configuration wired before migrations run. The allowlist is copied
// so later caller mutations cannot change the persistence boundary.
func NewWithOptions(dsn string, key PIIKey, opts StoreOptions) (*Store, error) {
	if strings.TrimSpace(opts.AccountsDatabasePath) == "" {
		return nil, errors.New("accountsDatabasePath is required")
	}
	accounts, err := openAccountsDatabase(opts.AccountsDatabasePath, dsn)
	if err != nil {
		return nil, fmt.Errorf("open Accounts database: %w", err)
	}
	s, err := connectRelayDatabase(dsn, key, opts)
	if err != nil {
		_ = accounts.Close()
		return nil, err
	}
	s.accountsDB = accounts
	if err := initializeRelayDatabase(s); err != nil {
		_ = accounts.Close()
		return nil, err
	}
	return s, nil
}

// InitializeDatabase prepares an empty Relay database for local test fixtures.
func InitializeDatabase(dsn string) error {
	s, err := openRelayDatabase(dsn, nil, StoreOptions{})
	if err != nil {
		return err
	}
	return s.Close()
}

func openRelayDatabase(dsn string, key PIIKey, opts StoreOptions) (*Store, error) {
	s, err := connectRelayDatabase(dsn, key, opts)
	if err != nil {
		return nil, err
	}
	if err := initializeRelayDatabase(s); err != nil {
		return nil, err
	}
	return s, nil
}

func initializeRelayDatabase(s *Store) error {
	if err := s.migrate(); err != nil {
		s.db.Close()
		return fmt.Errorf("migrate: %w", err)
	}
	if s.piiMode == PIIModeStrict {
		if err := VerifyBoundPII(context.Background(), s.db, s.piiKey); err != nil {
			s.db.Close()
			return fmt.Errorf("strict private-field startup: %w", err)
		}
	}
	return nil
}

func connectRelayDatabase(dsn string, key PIIKey, opts StoreOptions) (*Store, error) {
	mode, err := normalizePIIMode(opts.PIIMode, key)
	if err != nil {
		return nil, err
	}
	// modernc.org/sqlite applies PRAGMAs at connection-open time when
	// they're included as `_pragma` DSN params. Setting them via
	// db.Exec() only configures the *first* connection in the pool —
	// any new connection that the pool spins up under load (e.g. when
	// signup traffic spikes and writers stack up) opens without the
	// busy_timeout, which surfaced 2026-05-17 as a single
	// "database is locked (5) (SQLITE_BUSY)" on the cleanup worker.
	// Encoding the PRAGMAs into the DSN guarantees every pooled
	// connection gets them. Keeps the post-Open db.Exec PRAGMAs as
	// belt-and-braces (idempotent on a connection that already has
	// the right values).
	dsn = withSQLitePragmas(dsn,
		"busy_timeout(5000)",
		"journal_mode(WAL)",
		"foreign_keys(ON)",
	)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// :memory: SQLite databases are per-connection — each new pooled
	// connection gets a fresh empty database. That was fine when every
	// caller drove the store through a single goroutine, but the
	// post-auth UpdateDomainAPIKeyLastUsed fire-and-forget can now race
	// the main request goroutine and open a second pooled conn, which
	// then sees "no such table". Pin the pool to 1 connection for
	// in-memory DSNs so test rigs continue to see a coherent database;
	// production DSNs (file paths) are unaffected.
	if dsn == ":memory:" || strings.HasPrefix(dsn, "file::memory:") {
		db.SetMaxOpenConns(1)
	}
	if _, err := db.Exec("PRAGMA journal_mode=WAL"); err != nil {
		db.Close()
		return nil, fmt.Errorf("set WAL mode: %w", err)
	}
	if _, err := db.Exec("PRAGMA busy_timeout = 5000"); err != nil {
		db.Close()
		return nil, fmt.Errorf("set busy timeout: %w", err)
	}
	if _, err := db.Exec("PRAGMA foreign_keys=ON"); err != nil {
		db.Close()
		return nil, fmt.Errorf("enable foreign keys: %w", err)
	}
	if mode != PIIModeLegacy {
		var activated bool
		if err := db.QueryRow(`SELECT EXISTS(SELECT 1 FROM schema_version WHERE version=?)`, BoundPIISchemaVersion).Scan(&activated); err != nil || !activated {
			db.Close()
			return nil, fmt.Errorf("private-field mode requires bound PII schema activation")
		}
	}
	operatorWarmupDomains := NormalizeWarmupSenderDomains(opts.OperatorWarmupDomains)
	return &Store{db: db, piiKey: key, piiMode: mode, operatorWarmupDomains: operatorWarmupDomains}, nil
}

func (s *Store) Close() error {
	if s.accountsDB != nil {
		return errors.Join(s.accountsDB.Close(), s.db.Close())
	}
	return s.db.Close()
}

func (s *Store) Ping(ctx context.Context) error {
	var ready int
	if err := s.accountsDB.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema").Scan(&ready); err != nil {
		return err
	}
	return s.db.PingContext(ctx)
}

func (s *Store) migrate() error {
	dbVersion, err := s.EnsureSchemaVersion()
	if err != nil {
		return err
	}
	if dbVersion < minimumUpgradeSchemaVersion {
		var hasSchema bool
		if err := s.db.QueryRow(`SELECT EXISTS(
			SELECT 1 FROM sqlite_schema WHERE name <> 'schema_version' AND name NOT GLOB 'sqlite_*'
		)`).Scan(&hasSchema); err != nil {
			return fmt.Errorf("inspect Relay schema: %w", err)
		}
		if dbVersion != 0 || hasSchema {
			return fmt.Errorf("database schema v%d is too old; upgrade to schema v%d with the previous Relay release first", dbVersion, minimumUpgradeSchemaVersion)
		}
	}
	if dbVersion < 24 {
		if err := s.migrateDropAccountTables(); err != nil {
			return fmt.Errorf("drop legacy account tables: %w", err)
		}
	}
	if err := s.migrateInboxSendingPauses(); err != nil {
		return fmt.Errorf("create Inbox sending pause table: %w", err)
	}
	if err := s.migrateCreditBilling(); err != nil {
		return fmt.Errorf("create credit billing tables: %w", err)
	}
	if err := s.migrateSupportTiers(); err != nil {
		return err
	}
	complete, err := s.schemaMigrationComplete(CurrentSchemaVersion)
	if err != nil {
		return err
	}
	if !complete {
		if err := s.migrateMailSchema(); err != nil {
			return err
		}
	}
	if err := s.migrateSendingSafetyAges(); err != nil {
		return fmt.Errorf("add sending safety age fields: %w", err)
	}
	if err := s.migrateComplaintDeliveries(); err != nil {
		return err
	}
	if complete {
		if err := s.migratePDSAccounting(); err != nil {
			return err
		}
		if err := s.migrateInboxDomainClaims(); err != nil {
			return err
		}
		if err := s.migrateDKIMRotationColumns(); err != nil {
			return err
		}
		if err := s.migrateSentinel(); err != nil {
			return err
		}
		return s.migrateApplicationBounces()
	}
	if err := s.RecordSchemaVersion("Protect hosted Inbox delivery metadata", ""); err != nil {
		return err
	}
	if err := s.RunPendingDataMigrations(context.Background()); err != nil {
		return fmt.Errorf("data migrations: %w", err)
	}
	allApplied, err := s.allDataMigrationsApplied()
	if err != nil {
		return err
	}
	if err := s.truncateHostedPrivacyWAL(); err != nil {
		return err
	}
	if allApplied {
		if err := s.markSchemaMigrationComplete(); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) migrateMailSchema() error {
	_, err := s.db.Exec(`
		` + mailStateSchema + `
		CREATE TABLE IF NOT EXISTS member_mail_holds (
			member_did TEXT NOT NULL,
			source     TEXT NOT NULL CHECK (source IN ('bounce', 'sentinel')),
			reason     TEXT NOT NULL CHECK (reason <> ''),
			held_at    TEXT NOT NULL,
			PRIMARY KEY (member_did, source)
		);

		CREATE TABLE IF NOT EXISTS messages (
			id          INTEGER PRIMARY KEY AUTOINCREMENT,
			member_did  TEXT NOT NULL,
			from_addr   TEXT NOT NULL,
			to_addr     TEXT NOT NULL,
			message_id  TEXT NOT NULL,
			status      TEXT NOT NULL,
			smtp_code   INTEGER NOT NULL DEFAULT 0,
			created_at  TEXT NOT NULL,
			delivered_at TEXT NOT NULL DEFAULT ''
		);
		CREATE INDEX IF NOT EXISTS idx_messages_member ON messages(member_did);
		CREATE INDEX IF NOT EXISTS idx_messages_message_id ON messages(message_id);
		CREATE INDEX IF NOT EXISTS idx_messages_status ON messages(status);
		CREATE INDEX IF NOT EXISTS idx_messages_member_created ON messages(member_did, created_at);

		CREATE TABLE IF NOT EXISTS rate_counters (
			member_did   TEXT NOT NULL,
			window_type  TEXT NOT NULL,
			window_start TEXT NOT NULL,
			count        INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (member_did, window_type, window_start)
		);

		-- Each sending domain starts warming at member_domains.created_at.
		-- Its own counters keep that schedule separate from the account limit.
		-- A send must be within both the domain and account limits.
		CREATE TABLE IF NOT EXISTS domain_rate_counters (
			member_did   TEXT NOT NULL,
			domain       TEXT NOT NULL,
			window_type  TEXT NOT NULL,
			window_start TEXT NOT NULL,
			count        INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (member_did, domain, window_type, window_start)
		);

		CREATE TABLE IF NOT EXISTS feedback_events (
			id          INTEGER PRIMARY KEY AUTOINCREMENT,
			member_did  TEXT NOT NULL,
			event_type  TEXT NOT NULL,
			message_id  TEXT NOT NULL DEFAULT '',
			recipient   TEXT NOT NULL DEFAULT '',
			details     TEXT NOT NULL DEFAULT '',
			created_at  TEXT NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_feedback_events_member ON feedback_events(member_did);

		CREATE TABLE IF NOT EXISTS bypass_dids (
			did        TEXT PRIMARY KEY,
			expires_at TEXT NOT NULL DEFAULT '',
			reason     TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL DEFAULT ''
		);

		-- Historical, inert label-bypass tables are retained so upgrades
		-- do not destroy incident history or require a destructive schema
		-- migration. No live code reads or writes these tables.
		CREATE TABLE IF NOT EXISTS bypass_audit (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			did        TEXT NOT NULL,
			action     TEXT NOT NULL,             -- 'add' or 'remove'
			reason     TEXT NOT NULL DEFAULT '',
			expires_at TEXT NOT NULL DEFAULT '',  -- only meaningful for 'add'
			created_at TEXT NOT NULL
		);
		CREATE INDEX IF NOT EXISTS bypass_audit_created_at_idx
			ON bypass_audit(created_at);

		CREATE TABLE IF NOT EXISTS suppressions (
			member_did      TEXT NOT NULL,
			recipient_addr  TEXT NOT NULL,
			source          TEXT NOT NULL,
			created_at      TEXT NOT NULL,
			PRIMARY KEY (member_did, recipient_addr)
		);
		CREATE INDEX IF NOT EXISTS idx_suppressions_recipient ON suppressions(recipient_addr);

		-- member_review_notes is an audit trail for operator decisions on
		-- suspended members: either confirming the suspension ("keep") or
		-- overturning it ("reactivate"). One row per operator action so
		-- the review queue UI can show the history of who looked at a
		-- member and what they decided. Not foreign-keyed to members so
		-- the audit trail survives member deletion.
		CREATE TABLE IF NOT EXISTS member_review_notes (
			id            INTEGER PRIMARY KEY AUTOINCREMENT,
			member_did    TEXT NOT NULL,
			action        TEXT NOT NULL,
			actor         TEXT NOT NULL DEFAULT '',
			note          TEXT NOT NULL DEFAULT '',
			reviewed_at   TEXT NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_member_review_notes_did ON member_review_notes(member_did);
		CREATE INDEX IF NOT EXISTS idx_member_review_notes_reviewed_at ON member_review_notes(reviewed_at);

		-- Append-only log of changes made through the admin portal.
		-- actor comes from authentication: a DID for atproto, a Tailscale login,
		-- 'machine' for bearer auth, or 'unknown' if no identity is available.
		-- action names the change, target identifies the affected account,
		-- domain, or recipient, and detail records the operator's note.
		CREATE TABLE IF NOT EXISTS operator_action_audit (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			actor        TEXT NOT NULL DEFAULT '',
			actor_source TEXT NOT NULL DEFAULT '',
			action       TEXT NOT NULL,
			target       TEXT NOT NULL DEFAULT '',
			detail       TEXT NOT NULL DEFAULT '',
			created_at   TEXT NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_operator_action_audit_created ON operator_action_audit(created_at);

		-- provider_delivery_holds is the durable relay-wide circuit breaker for
		-- receiver-provider incidents (for example Microsoft's S3150 shared-IP
		-- block). An active row prevents the queue from opening an SMTP
		-- connection to that provider. Released rows remain as incident history.
		CREATE TABLE IF NOT EXISTS provider_delivery_holds (
			id                   INTEGER PRIMARY KEY AUTOINCREMENT,
			provider             TEXT NOT NULL,
			active               INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
			reason               TEXT NOT NULL,
			source               TEXT NOT NULL,
			opened_at            TEXT NOT NULL,
			updated_at           TEXT NOT NULL,
			last_blocked_at      TEXT NOT NULL DEFAULT '',
			last_blocked_code    INTEGER NOT NULL DEFAULT 0,
			block_count          INTEGER NOT NULL DEFAULT 0 CHECK (block_count >= 0),
			prevented_count      INTEGER NOT NULL DEFAULT 0 CHECK (prevented_count >= 0),
			last_prevented_at    TEXT NOT NULL DEFAULT '',
			probe_allowance      INTEGER NOT NULL DEFAULT 0 CHECK (probe_allowance IN (0, 1)),
			last_probe_at        TEXT NOT NULL DEFAULT '',
			last_probe_status    TEXT NOT NULL DEFAULT '',
			last_probe_smtp_code INTEGER NOT NULL DEFAULT 0,
			released_at          TEXT NOT NULL DEFAULT '',
			released_by          TEXT NOT NULL DEFAULT '',
			release_reason       TEXT NOT NULL DEFAULT ''
		);
		CREATE UNIQUE INDEX IF NOT EXISTS idx_provider_delivery_holds_one_active
			ON provider_delivery_holds(provider) WHERE active = 1;
		CREATE INDEX IF NOT EXISTS idx_provider_delivery_holds_recent
			ON provider_delivery_holds(id DESC);

		-- These indexes support status filters and date sorting in Members
		-- and Bounces, feedback lookups for each bounce, and the default date
		-- order in Suppressions. IF NOT EXISTS keeps startup safe on existing
		-- databases.
		CREATE INDEX IF NOT EXISTS idx_messages_status_created ON messages(status, created_at);
		CREATE INDEX IF NOT EXISTS idx_feedback_events_msg_member ON feedback_events(message_id, member_did);
		CREATE INDEX IF NOT EXISTS idx_suppressions_created ON suppressions(created_at);
	`)
	if err != nil {
		return err
	}

	// Ensure the mail schema includes columns and tables added to earlier releases.
	if err := s.migrateHostedMessageColumns(); err != nil {
		return err
	}
	if err := s.migrateMessageCategory(); err != nil {
		return err
	}
	if err := s.migrateVERPBounceClaims(); err != nil {
		return err
	}
	if err := s.migrateFBLReportClaims(); err != nil {
		return err
	}
	if err := s.migrateConsumedConsoleTickets(); err != nil {
		return err
	}
	if err := s.migratePDSAccounting(); err != nil {
		return err
	}
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS account_notice_receipts (
		did_hash BLOB PRIMARY KEY NOT NULL, last_id INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS account_cleanup_receipts (
		operation_id TEXT PRIMARY KEY, request_digest TEXT NOT NULL
	)`); err != nil {
		return fmt.Errorf("create account receipts: %w", err)
	}
	if err := s.migrateInboxDomainClaims(); err != nil {
		return err
	}
	if err := s.migrateDKIMRotationColumns(); err != nil {
		return err
	}
	if err := s.migrateSentinelReviews(); err != nil {
		return err
	}
	if err := s.migrateAccountsMailReceipts(); err != nil {
		return err
	}
	if err := s.migrateApplicationBounces(); err != nil {
		return err
	}
	// Send-test results table. One row per (domain,
	// receiver) test send: inserted with sent_at + message_id, then updated
	// through the admin receiver-result endpoint. The update path auto-flips
	// warmup_eligible at the DKIM-pass threshold; #433 tracks automatic fetch.
	if _, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS send_test_results (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			domain TEXT NOT NULL,
			receiver TEXT NOT NULL,
			message_id TEXT NOT NULL,
			sent_at INTEGER NOT NULL,
			fetched_at INTEGER NOT NULL DEFAULT 0,
			dkim_result TEXT NOT NULL DEFAULT '',
			spf_result TEXT NOT NULL DEFAULT '',
			dmarc_result TEXT NOT NULL DEFAULT '',
			raw_auth_results TEXT NOT NULL DEFAULT ''
		)`); err != nil {
		return fmt.Errorf("create send_test_results table: %w", err)
	}
	if _, err := s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_send_test_results_domain ON send_test_results(domain, sent_at)`); err != nil {
		return fmt.Errorf("create send_test_results domain index: %w", err)
	}
	if _, err := s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_send_test_results_message_id ON send_test_results(message_id)`); err != nil {
		return fmt.Errorf("create send_test_results message_id index: %w", err)
	}

	// Add content_fingerprint column to messages if missing. Stores a
	// hex-sha256 of the normalized (subject, body) pair so we can count
	// how many unique recipients received the same content from a sender
	// in a time window — the core signal for bulk/newsletter detection.
	var hasFP int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('messages') WHERE name = 'content_fingerprint'`).Scan(&hasFP)
	if hasFP == 0 {
		if _, err := s.db.Exec(`ALTER TABLE messages ADD COLUMN content_fingerprint TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("add content_fingerprint column: %w", err)
		}
		if _, err := s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_messages_fingerprint ON messages(member_did, content_fingerprint, created_at)`); err != nil {
			return fmt.Errorf("create fingerprint index: %w", err)
		}
	}

	// Add is_test column to messages. Tagged on insert
	// for relay-originated warmup + dashboard test-sends; every reputation
	// read site filters is_test=0 so those rows can't poison bounce rate,
	// complaint rate, or the auto-suspend trigger. Legacy rows default to
	// 0 (treated as real) — correct, because they were.
	var hasIsTest int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('messages') WHERE name = 'is_test'`).Scan(&hasIsTest)
	if hasIsTest == 0 {
		if _, err := s.db.Exec(`ALTER TABLE messages ADD COLUMN is_test INTEGER NOT NULL DEFAULT 0`); err != nil {
			return fmt.Errorf("add is_test column: %w", err)
		}
		if _, err := s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_messages_is_test ON messages(is_test, status)`); err != nil {
			return fmt.Errorf("create is_test index: %w", err)
		}
	}

	// Add soft-clear columns to messages. An operator can
	// mark a bogus bounce (e.g. a pre-#910 test-send) as cleared with a
	// captured actor + reason; cleared bounces stop contributing to
	// reputation stats but stay visible in /admin/bounces?show_cleared=1
	// for audit. cleared_at='' means "not cleared" (the default for every
	// existing row). The partial index keeps the cleared-only lookups cheap.
	var hasClearedAt int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('messages') WHERE name = 'cleared_at'`).Scan(&hasClearedAt)
	if hasClearedAt == 0 {
		for _, ddl := range []string{
			`ALTER TABLE messages ADD COLUMN cleared_at TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE messages ADD COLUMN cleared_actor TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE messages ADD COLUMN cleared_reason TEXT NOT NULL DEFAULT ''`,
		} {
			if _, err := s.db.Exec(ddl); err != nil {
				return fmt.Errorf("add cleared columns: %w", err)
			}
		}
		if _, err := s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_messages_cleared ON messages(cleared_at) WHERE cleared_at != ''`); err != nil {
			return fmt.Errorf("create cleared index: %w", err)
		}
	}

	// Relay-local events store (replaces Druid for Osprey rule-evaluation
	// events). Split into its own method so the migration lives next to
	// the RelayEvent model.
	if err := s.migrateRelayEvents(); err != nil {
		return err
	}
	// Inbound SMTP audit log — bounces, FBL complaints, operator mail.
	// Kept in its own module so the table DDL sits next to the row model.
	if err := s.migrateInboundMessages(); err != nil {
		return err
	}
	// DMARC aggregate report storage — dmarc_reports + dmarc_records.
	// Same pattern as migrateInboundMessages: idempotent CREATE … IF NOT EXISTS.
	if err := s.migrateDMARCReports(); err != nil {
		return err
	}
	// Durable notification queue — rotation/welcome emails enqueue rows
	// here instead of sending inline so a broken SMTP path can't kill
	// the caller's already-successful DB write (audit).
	if err := s.migratePendingNotifications(); err != nil {
		return err
	}
	// Durable label-revocation queue — relay-side member deletes enqueue
	// here so the labeler-side revoke is eventually-consistent across
	// labeler outages. The worker that drains this
	// queue lives in internal/relay/revoke_worker.go.
	if err := s.migratePendingRevocations(); err != nil {
		return err
	}
	// Durable label-unrevocation queue. The mirror of
	// pending_revocations: when an authenticated owner re-enrolls a
	// previously-revoked DID, the relay enqueues an unrevoke here so
	// the labeler clears the tombstone with retry + backoff. The worker
	// that drains this queue lives in internal/relay/unrevoke_worker.go.
	if err := s.migratePendingUnrevocations(); err != nil {
		return err
	}
	// Operator email-warming tables: seed-address config and per-send
	// audit. Kept in a dedicated module close to the WarmupSender code.
	if err := s.migrateWarmupTables(); err != nil {
		return err
	}
	// Bypass-DID expiry + audit columns. Existing deployments
	// have a bypass_dids table without expires_at/reason/created_at —
	// add them as defaults so the schema is consistent. Old rows get
	// expires_at='' (legacy permanent). The bypass mechanism is now
	// retired; these rows are inert and no live code reads them.
	if err := s.migrateBypassExpiry(); err != nil {
		return err
	}

	// Sentinel: per-sender behavioural profiles, per-window fingerprint
	// sets, recipient-attempt log, alert log, and operator overrides.
	// Owns the tables Phases 1-3 of the autonomous anomaly monitor read
	// and write (see admin/atmosphere-mail/decisions/2026-05-19-sentinel-abuse-detection.md).
	if err := s.migrateSentinel(); err != nil {
		return err
	}

	// Member-facing outbound webhooks. Persistent
	// retry queue + per-endpoint config so the dispatcher worker can
	// survive relay restart without losing in-flight deliveries.
	if err := s.migrateWebhooks(); err != nil {
		return err
	}

	// Count the first transition to sent and keep the total across message purges.
	if _, err := s.db.Exec(`
		CREATE TABLE IF NOT EXISTS lifetime_counters (
			name       TEXT PRIMARY KEY,
			value      INTEGER NOT NULL DEFAULT 0,
			updated_at TEXT NOT NULL
		);
		INSERT OR IGNORE INTO lifetime_counters (name, value, updated_at)
			VALUES ('messages_sent_total', (SELECT COUNT(*) FROM messages WHERE status = 'sent'), strftime('%Y-%m-%dT%H:%M:%SZ','now'));
		CREATE TRIGGER IF NOT EXISTS trg_lifetime_messages_sent
			AFTER UPDATE OF status ON messages
			WHEN NEW.status = 'sent' AND OLD.status <> 'sent'
			BEGIN
				INSERT INTO lifetime_counters (name, value, updated_at)
					VALUES ('messages_sent_total', 1, strftime('%Y-%m-%dT%H:%M:%SZ','now'))
					ON CONFLICT(name) DO UPDATE SET value = value + 1, updated_at = excluded.updated_at;
			END;
	`); err != nil {
		return fmt.Errorf("create lifetime_counters: %w", err)
	}
	return nil
}

func (s *Store) migrateBypassExpiry() error {
	type col struct{ name, sql string }
	wanted := []col{
		{"expires_at", `ALTER TABLE bypass_dids ADD COLUMN expires_at TEXT NOT NULL DEFAULT ''`},
		{"reason", `ALTER TABLE bypass_dids ADD COLUMN reason TEXT NOT NULL DEFAULT ''`},
		{"created_at", `ALTER TABLE bypass_dids ADD COLUMN created_at TEXT NOT NULL DEFAULT ''`},
	}
	for _, c := range wanted {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('bypass_dids') WHERE name = ?`, c.name).Scan(&n); err != nil {
			return fmt.Errorf("check bypass_dids.%s: %w", c.name, err)
		}
		if n == 0 {
			if _, err := s.db.Exec(c.sql); err != nil {
				return fmt.Errorf("add bypass_dids.%s: %w", c.name, err)
			}
		}
	}
	return nil
}

// scanner is satisfied by both *sql.Row and *sql.Rows.
type scanner interface {
	Scan(dest ...any) error
}

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// nowUTC lets tests fix timestamps for storage operations.
var nowUTC = func() time.Time { return time.Now().UTC() }

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		log.Printf("parseTime: invalid RFC3339 value %q: %v", s, err)
		return time.Time{}
	}
	return t
}

// boolToInt maps Go's bool to the SQLite integer representation (0/1).
// Used for boolean columns like members.did_verified where we want a
// discrete typed column rather than TEXT("true"/"false") for indexability.
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
