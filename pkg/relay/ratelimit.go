// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// RateLimiterConfig holds rate limit defaults.
type RateLimiterConfig struct {
	DefaultHourlyLimit int
	DefaultDailyLimit  int
	GlobalPerMinute    int
}

// Plan tier identifiers. These mirror the members.plan column values.
// Empty string and unknown values fall back to the tightest (self-host)
// tier so a missing / typo'd plan never silently unlocks a higher tier.
const (
	PlanSelfHost = "self-host"
	PlanPersonal = "personal"
	PlanBusiness = "business"
	PlanAgency   = "agency"
)

// RateLimitError is returned when a rate limit is exceeded.
type RateLimitError struct {
	LimitType string // "hourly", "daily", "global"
	Limit     int
	Current   int
	// Tier, when non-empty, names the warming tier that imposed this cap:
	// "warming" (0..WarmingPeriod), "ramping" (..RampingPeriod), or

	// "warmed" (no tier cap). Populated by the caller (main.go's
	// sendCheck/onAccept) so the SMTP rejection can tell the sender
	// which tier is throttling them. Empty for global-per-minute
	// rejections where tier is not applicable.
	Tier string
	// RetryAfter, when non-zero, is the UTC wall-clock at which the
	// window that rejected this send resets. Hourly caps reset at the
	// next top-of-hour boundary; daily at next UTC midnight; global at
	// the next minute boundary. Included in the SMTP rejection message
	// so senders can schedule a retry without polling blindly.
	RetryAfter time.Time
}

func (e *RateLimitError) Error() string {
	// Warming-aware message for per-domain warming rejects (chainlink #1219).
	// Instead of the opaque "domain_hourly limit 2", explain that the DOMAIN
	// is still warming and will ramp to full speed on its own — the confusion
	// behind the locale.at incident, where a sender got a bare 429 and read it
	// as a hard ceiling rather than a transient per-domain ramp. Only fires
	// when a per-domain gate (domain_hourly/domain_daily) rejected AND the
	// reported tier is warming/ramping; every other reject keeps the
	// technical form (and machine-parseable retry_after token).
	if (e.LimitType == "domain_hourly" || e.LimitType == "domain_daily") &&
		(e.Tier == TierWarming || e.Tier == TierRamping) {
		unit := "hour"
		if e.LimitType == "domain_daily" {
			unit = "day"
		}
		msg := fmt.Sprintf("this domain is still warming up: new domains are capped at %d emails/%s and ramp up to full speed over about two weeks (current usage %d/%d this %s). See https://comail.at/account for warming status",
			e.Limit, unit, e.Current, e.Limit, unit)
		if !e.RetryAfter.IsZero() {
			msg += ", retry_after=" + e.RetryAfter.UTC().Format(time.RFC3339)
		}
		return msg
	}

	base := fmt.Sprintf("rate limit exceeded: %s limit %d (current %d", e.LimitType, e.Limit, e.Current)

	if e.Tier != "" && e.Tier != TierWarmed {
		base += ", tier=" + e.Tier
	}
	if !e.RetryAfter.IsZero() {
		base += ", retry_after=" + e.RetryAfter.UTC().Format(time.RFC3339)
	}
	return base + ")"
}

// RateLimiter enforces per-member and global rate limits.
type RateLimiter struct {
	store  *relaystore.Store
	config RateLimiterConfig

	// Global per-minute counter (in-memory, not persisted)
	globalMu    sync.Mutex
	globalCount int
	globalReset time.Time
}

// NewRateLimiter creates a rate limiter backed by the relay store.
func NewRateLimiter(store *relaystore.Store, config RateLimiterConfig) *RateLimiter {
	return &RateLimiter{
		store:       store,
		config:      config,
		globalReset: time.Now().Truncate(time.Minute),
	}
}

// Check verifies that a send is allowed for the given member.
// hourlyLimit and dailyLimit are the per-member limits (from the member
// record). The plan argument is accepted for call-site symmetry with the
// record path but no longer gates any per-tier behavior.
func (rl *RateLimiter) Check(ctx context.Context, did, _ string, hourlyLimit, dailyLimit int) error {

	now := time.Now().UTC()

	// Check global per-minute limit
	if err := rl.checkGlobal(); err != nil {
		return err
	}

	hourlyWindow := now.Truncate(time.Hour)

	// Check per-member hourly limit

	hourlyCount, err := rl.store.GetRateCount(ctx, did, relaystore.WindowHourly, hourlyWindow)
	if err != nil {
		return fmt.Errorf("check hourly rate: %w", err)
	}
	if hourlyCount >= hourlyLimit {
		return &RateLimitError{
			LimitType:  "hourly",
			Limit:      hourlyLimit,
			Current:    hourlyCount,
			RetryAfter: hourlyWindow.Add(time.Hour),
		}
	}

	// Check per-member daily limit
	dailyWindow := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	dailyCount, err := rl.store.GetRateCount(ctx, did, relaystore.WindowDaily, dailyWindow)
	if err != nil {
		return fmt.Errorf("check daily rate: %w", err)
	}
	if dailyCount >= dailyLimit {
		return &RateLimitError{
			LimitType:  "daily",
			Limit:      dailyLimit,
			Current:    dailyCount,
			RetryAfter: dailyWindow.Add(24 * time.Hour),
		}
	}

	return nil
}

// CheckBatchAndRecordSend charges every deliverable recipient against domain,
// account, and global limits. Durable counters commit together. The global
// mutex keeps its budget available until that transaction has committed.
func (rl *RateLimiter) CheckBatchAndRecordSend(ctx context.Context, did, domain string, count, domainHourly, domainDaily, accountHourly, accountDaily int, at time.Time) error {
	return rl.checkBatchAndRecordSend(ctx, did, did, domain, count, domainHourly, domainDaily, accountHourly, accountDaily, at, "", nil)
}

// RefundSend returns quota for a recipient that definitely did not reach delivery.
func (rl *RateLimiter) RefundSend(ctx context.Context, did, domain string, at time.Time) error {
	rl.globalMu.Lock()
	defer rl.globalMu.Unlock()
	if err := rl.store.RefundSendRates(ctx, did, domain, at); err != nil {
		return err
	}
	// The quota time can precede the actual debit across a minute boundary.
	// In that case retain the global charge rather than refund another window.
	if rl.globalReset.Equal(at.UTC().Truncate(time.Minute)) && rl.globalCount > 0 {
		rl.globalCount--
	}
	return nil
}

// CheckBatchAndRecordPDSSend reuses the send limits and commits the PDS replay
// proof in the same transaction as the durable counters.
func (rl *RateLimiter) CheckBatchAndRecordPDSSend(ctx context.Context, did, domain, operation string, recipients []string, domainHourly, domainDaily, accountHourly, accountDaily int, at time.Time) error {
	return rl.checkBatchAndRecordSend(ctx, did, did, domain, len(recipients), domainHourly, domainDaily, accountHourly, accountDaily, at, operation, recipients)
}

// CapacityLimits gives warming and safety policies a ceiling independent of a paid plan.
func (rl *RateLimiter) CapacityLimits() (hourly, daily int) {
	perMinute := min(rl.config.GlobalPerMinute, math.MaxInt/(24*60))
	return perMinute * 60, perMinute * 24 * 60
}

// RecordInboxPDSSend keeps hosted mailbox use separate from the sender's Relay plan.
// The PDS replay journal always belongs to the actual mailbox DID.
func (rl *RateLimiter) RecordInboxPDSSend(ctx context.Context, actor, operation string, recipients []string, domainHourly, domainDaily, accountHourly, accountDaily int, at time.Time) error {
	return rl.checkBatchAndRecordSend(ctx, actor, relaystore.InboxRateCounterKey(actor), "comail.at", len(recipients), domainHourly, domainDaily, accountHourly, accountDaily, at, operation, recipients)
}

func (rl *RateLimiter) checkBatchAndRecordSend(ctx context.Context, did, counterOwner, domain string, count, domainHourly, domainDaily, accountHourly, accountDaily int, at time.Time, operation string, recipients []string) error {
	if domain == "" || count <= 0 {
		return fmt.Errorf("a send requires a domain and positive recipient count")
	}
	rl.globalMu.Lock()
	defer rl.globalMu.Unlock()

	minute := time.Now().UTC().Truncate(time.Minute)
	if minute.After(rl.globalReset) {
		rl.globalCount = 0
		rl.globalReset = minute
	}
	if count > rl.config.GlobalPerMinute-rl.globalCount {
		// Keep domain-first rejection when both gates are exhausted.
		if err := rl.checkDomainWarming(ctx, counterOwner, domain, domainHourly, domainDaily, count, at); err != nil {
			return err
		}
		return &RateLimitError{LimitType: "global", Limit: rl.config.GlobalPerMinute, Current: rl.globalCount, RetryAfter: minute.Add(time.Minute)}
	}
	charged := count
	var err error
	if recipients == nil {
		err = rl.store.CheckAndIncrementSendRates(ctx, did, domain, count, domainHourly, domainDaily, accountHourly, accountDaily, at)
	} else if counterOwner != did {
		charged, err = rl.store.RecordInboxPDSSendRates(ctx, did, operation, recipients, domainHourly, domainDaily, accountHourly, accountDaily, at)
	} else {
		charged, err = rl.store.CheckAndIncrementPDSSendRates(ctx, did, domain, operation, recipients, domainHourly, domainDaily, accountHourly, accountDaily, at)
	}
	if err != nil {
		var exceeded *relaystore.RateLimitExceeded
		if !errors.As(err, &exceeded) {
			return fmt.Errorf("record send rates: %w", err)
		}
		kind := exceeded.WindowType
		if exceeded.Domain != "" {
			kind = "domain_" + kind
		}
		duration := time.Hour
		if exceeded.WindowType == relaystore.WindowDaily {
			duration = 24 * time.Hour
		}
		return &RateLimitError{LimitType: kind, Limit: exceeded.Limit, Current: exceeded.Current, RetryAfter: exceeded.WindowStart.Add(duration)}
	}
	rl.globalCount += charged
	return nil
}

// CheckDomainWarming gives an early rejection without charging quota.
// CheckBatchAndRecordSend owns the final check and debit.
func (rl *RateLimiter) CheckDomainWarming(ctx context.Context, did, domain string, hourlyCap, dailyCap int) error {
	return rl.checkDomainWarming(ctx, did, domain, hourlyCap, dailyCap, 1, time.Now().UTC())
}

func (rl *RateLimiter) checkDomainWarming(ctx context.Context, did, domain string, hourlyCap, dailyCap, count int, at time.Time) error {
	now := at.UTC()
	hourlyWindow := now.Truncate(time.Hour)
	hc, err := rl.store.GetDomainRateCount(ctx, did, domain, relaystore.WindowHourly, hourlyWindow)
	if err != nil {
		return fmt.Errorf("check domain hourly rate: %w", err)
	}
	if hc > hourlyCap-count {
		return &RateLimitError{LimitType: "domain_hourly", Limit: hourlyCap, Current: hc, RetryAfter: hourlyWindow.Add(time.Hour)}
	}
	dailyWindow := now.Truncate(24 * time.Hour)
	dc, err := rl.store.GetDomainRateCount(ctx, did, domain, relaystore.WindowDaily, dailyWindow)
	if err != nil {
		return fmt.Errorf("check domain daily rate: %w", err)
	}
	if dc > dailyCap-count {
		return &RateLimitError{LimitType: "domain_daily", Limit: dailyCap, Current: dc, RetryAfter: dailyWindow.Add(24 * time.Hour)}
	}
	return nil
}

// Cleanup removes old rate counter entries.
func (rl *RateLimiter) Cleanup(ctx context.Context, before time.Time) (int64, error) {
	return rl.store.CleanupOldRateCounters(ctx, before)
}

func (rl *RateLimiter) checkGlobal() error {
	rl.globalMu.Lock()
	defer rl.globalMu.Unlock()

	currentMinute := time.Now().UTC().Truncate(time.Minute)
	if currentMinute.After(rl.globalReset) {
		rl.globalCount = 0
		rl.globalReset = currentMinute
	}

	if rl.globalCount >= rl.config.GlobalPerMinute {
		return &RateLimitError{
			LimitType:  "global",
			Limit:      rl.config.GlobalPerMinute,
			Current:    rl.globalCount,
			RetryAfter: currentMinute.Add(time.Minute),
		}
	}

	return nil
}
