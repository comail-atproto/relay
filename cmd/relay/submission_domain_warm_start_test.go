// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/comail-atproto/comail-relay/pkg/osprey"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

// Zero warming caps force the first cold-domain send to reject; later tiers
// retain their normal caps so the tests distinguish the warming clocks.
func warmClockTestConfig() relay.WarmingConfig {
	cfg := relay.DefaultWarmingConfig()
	cfg.WarmingHourly = 0
	cfg.WarmingDaily = 0
	return cfg
}

// Exercise real stored rate counters with zero warming caps.
func newWarmClockHandler(t *testing.T) *submissionHandler {
	t.Helper()
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	now := time.Now().UTC()
	if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{
		DID: "did:plc:aaaaaaaaaaaaaaaayamzoou2", Status: relaystore.StatusActive,
		AccountClass: relaystore.AccountClassStandard, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	if err := relaystoretest.InsertMemberDomain(t.Context(), store, &relaystore.MemberDomain{
		DID: "did:plc:aaaaaaaaaaaaaaaayamzoou2", Domain: "warm.example.test",
		APIKeyHash: []byte("hash"), DKIMRSAPriv: []byte("rsa"), DKIMEdPriv: []byte("ed"),
		DKIMSelector: "selector", CreatedAt: now,
	}); err != nil {
		t.Fatalf("InsertMemberDomain: %v", err)
	}

	metrics := relay.NewMetrics(prometheus.NewRegistry())
	queue := relay.NewQueue(func(_ relay.DeliveryResult) {}, relay.QueueConfig{MaxSize: 100, Workers: 0})
	queue.SetMetrics(metrics)
	rl := relay.NewRateLimiter(store, relay.RateLimiterConfig{
		DefaultHourlyLimit: 100, DefaultDailyLimit: 1000, GlobalPerMinute: 10000,
	})

	return &submissionHandler{
		store:                 store,
		accounts:              store,
		queue:                 queue,
		metrics:               metrics,
		rateLimiter:           rl,
		domainControlVerifier: &stubSenderDomainControlVerifier{ok: true, method: "atmos-control"},
		ospreyEmitter:         osprey.Noop(),
		cfg:                   &RelayConfig{},
		warmingCfg:            warmClockTestConfig(),
	}
}

// Generous account limits isolate the domain warming clock.
func memberWithClocks(account, domainCreated, warmStart time.Time) *relay.AuthMember {
	return &relay.AuthMember{
		DID:               "did:plc:aaaaaaaaaaaaaaaayamzoou2",
		Domain:            "warm.example.test",
		Status:            relaystore.StatusActive,
		Plan:              relaystore.PlanSelfHost,
		HourlyLimit:       100,
		DailyLimit:        1000,
		CreatedAt:         account,
		DomainCreatedAt:   domainCreated,
		DomainWarmStartAt: warmStart,
	}
}

func asRateLimitError(t *testing.T, err error) *relay.RateLimitError {
	t.Helper()
	if err == nil {
		t.Fatal("expected a rate-limit rejection, got nil error")
	}
	rle, ok := err.(*relay.RateLimitError)
	if !ok {
		t.Fatalf("error is %T, want *relay.RateLimitError: %v", err, err)
	}
	return rle
}

func TestCheck_DomainGateTierFromWarmStart(t *testing.T) {
	h := newWarmClockHandler(t)
	now := time.Now()
	member := memberWithClocks(
		now.Add(-60*24*time.Hour), // account: warmed
		now.Add(-10*24*time.Hour), // domain created: ramping
		now.Add(-1*time.Hour),     // warm_start advanced: warming
	)

	err := h.Check(context.Background(), member, "alice@warm.example.test", "bob@dest.test")
	rle := asRateLimitError(t, err)

	if rle.LimitType != "domain_hourly" {
		t.Fatalf("LimitType = %q, want domain_hourly (the per-domain gate must fire, not the account ceiling)", rle.LimitType)
	}
	if rle.Tier != relay.TierWarming {
		t.Errorf("Check reported Tier = %q, want %q — the domain-gate reject must use the domain warm clock (warm_start_at, 1h ago = warming), not account age (60d = warmed)",
			rle.Tier, relay.TierWarming)
	}
}

func TestCheck_DomainGateTierFromDomainCreated(t *testing.T) {
	h := newWarmClockHandler(t)
	now := time.Now()
	member := memberWithClocks(
		now.Add(-60*24*time.Hour), // account: warmed
		now.Add(-3*24*time.Hour),  // domain created: warming
		time.Time{},               // warm_start: zero
	)

	err := h.Check(context.Background(), member, "alice@warm.example.test", "bob@dest.test")
	rle := asRateLimitError(t, err)

	if rle.LimitType != "domain_hourly" {
		t.Fatalf("LimitType = %q, want domain_hourly", rle.LimitType)
	}
	if rle.Tier != relay.TierWarming {
		t.Errorf("Check reported Tier = %q, want %q — zero warm_start_at must fall back to the domain created_at (3d = warming), not account age (60d = warmed)",
			rle.Tier, relay.TierWarming)
	}
}

func TestCheck_DomainGateTierFromAccountWhenBothZero(t *testing.T) {
	h := newWarmClockHandler(t)
	now := time.Now()
	member := memberWithClocks(
		now.Add(-1*time.Hour), // account: warming
		time.Time{},           // domain created: zero
		time.Time{},           // warm_start: zero
	)

	err := h.Check(context.Background(), member, "alice@warm.example.test", "bob@dest.test")
	rle := asRateLimitError(t, err)

	if rle.LimitType != "domain_hourly" {
		t.Fatalf("LimitType = %q, want domain_hourly", rle.LimitType)
	}
	if rle.Tier != relay.TierWarming {
		t.Errorf("Check reported Tier = %q, want %q — all-zero domain clocks must fall back to account created_at (1h = warming) and never bypass the gate",
			rle.Tier, relay.TierWarming)
	}
}

func TestAcceptWithOutcomes_DomainGateTierFromWarmStart(t *testing.T) {
	h := newWarmClockHandler(t)
	now := time.Now()
	member := memberWithClocks(
		now.Add(-60*24*time.Hour), // account: warmed
		now.Add(-10*24*time.Hour), // domain created: ramping
		now.Add(-1*time.Hour),     // warm_start advanced: warming
	)

	_, err := h.AcceptWithOutcomes(context.Background(), member, "alice@warm.example.test",
		[]string{"bob@dest.test"}, []byte("Subject: hi\r\n\r\nhello\r\n"))
	rle := asRateLimitError(t, err)

	if rle.LimitType != "domain_hourly" {
		t.Fatalf("LimitType = %q, want domain_hourly (the per-domain batch gate must fire)", rle.LimitType)
	}
	if rle.Tier != relay.TierWarming {
		t.Errorf("AcceptWithOutcomes reported Tier = %q, want %q — the domain batch gate must use the domain warm clock (warm_start_at 1h = warming), not account age (60d = warmed)",
			rle.Tier, relay.TierWarming)
	}
}

func TestCheck_AccountCeilingTierStaysAccountAge(t *testing.T) {
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	cfg := relay.DefaultWarmingConfig() // WarmingHourly=2
	metrics := relay.NewMetrics(prometheus.NewRegistry())
	queue := relay.NewQueue(func(_ relay.DeliveryResult) {}, relay.QueueConfig{MaxSize: 100, Workers: 0})
	queue.SetMetrics(metrics)
	rl := relay.NewRateLimiter(store, relay.RateLimiterConfig{
		DefaultHourlyLimit: 100, DefaultDailyLimit: 1000, GlobalPerMinute: 10000,
	})
	h := &submissionHandler{
		store: store, accounts: store, queue: queue, metrics: metrics, rateLimiter: rl,
		ospreyEmitter: osprey.Noop(), cfg: &RelayConfig{}, warmingCfg: cfg,
	}

	now := time.Now()
	const did = "did:plc:acctceiling3456abcdefghij"
	member := &relay.AuthMember{
		DID:             did,
		Domain:          "warm.example.test",
		Status:          relaystore.StatusActive,
		Plan:            relaystore.PlanSelfHost,
		HourlyLimit:     100,
		DailyLimit:      1000,
		CreatedAt:       now.Add(-3 * 24 * time.Hour),  // account: warming
		DomainCreatedAt: now.Add(-60 * 24 * time.Hour), // domain: warmed → gate won't fire
	}

	ctx := context.Background()
	hourlyWindow := time.Now().UTC().Truncate(time.Hour)
	if _, err := store.CheckAndIncrementRate(ctx, did, relaystore.WindowHourly, hourlyWindow,
		cfg.WarmingHourly, cfg.WarmingHourly); err != nil {
		t.Fatalf("seed account hourly counter: %v", err)
	}

	err = h.Check(ctx, member, "alice@warm.example.test", "bob@dest.test")
	rle := asRateLimitError(t, err)

	if rle.LimitType != "hourly" {
		t.Fatalf("LimitType = %q, want hourly (the ACCOUNT ceiling must be the rejecting check, not the domain gate)", rle.LimitType)
	}
	if rle.Tier != relay.TierWarming {
		t.Errorf("Check reported Tier = %q, want %q — the account-ceiling reject must use ACCOUNT created_at (3d = warming); the domain-clock split must not leak into the account path (domain is 60d = warmed)",
			rle.Tier, relay.TierWarming)
	}
}

func TestSendAPI_WarmStartAt_GatesEndToEnd(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	rig.h.warmingCfg = warmClockTestConfig()

	if err := rig.store.AdvanceDomainWarming(t.Context(), rig.did, rig.domain, "warming"); err != nil {
		t.Fatalf("AdvanceDomainWarming: %v", err)
	}

	_, startAt, err := rig.store.GetDomainWarmingState(t.Context(), rig.did, rig.domain)
	if err != nil {
		t.Fatalf("GetDomainWarmingState: %v", err)
	}
	if startAt.IsZero() {
		t.Fatal("precondition: warm_start_at must be stamped non-zero after AdvanceDomainWarming")
	}
	if tier := relay.MemberTier(rig.h.warmingCfg, startAt, time.Now()); tier != relay.TierWarming {
		t.Fatalf("precondition: a just-stamped warm_start_at must be in the warming tier, got %q", tier)
	}

	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, body))

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429 — an operator-advanced warm_start_at must drive the per-domain warming gate end-to-end through HandleSendAPI; body=%q",
			rec.Code, rec.Body.String())
	}
	if got := decodeError(rec.Body.Bytes()); got.Code != "RATE_LIMITED" {
		t.Errorf("code = %q, want RATE_LIMITED", got.Code)
	}
}

func TestAcceptWithOutcomes_DailyLimitDoesNotChargeHourlyQuota(t *testing.T) {
	for _, domainLimit := range []bool{false, true} {
		name := "account"
		if domainLimit {
			name = "domain"
		}
		t.Run(name, func(t *testing.T) {
			h := newWarmClockHandler(t)
			now := time.Now().UTC()
			old := now.Add(-60 * 24 * time.Hour)
			member := memberWithClocks(old, old, time.Time{})
			member.DailyLimit = 2
			window := now.Truncate(24 * time.Hour)
			wantLimit := "daily"
			if domainLimit {
				wantLimit = "domain_daily"
				if _, err := h.store.CheckAndIncrementDomainRate(t.Context(), member.DID, member.Domain, relaystore.WindowDaily, window, 1, 2); err != nil {
					t.Fatal(err)
				}
			} else if _, err := h.store.CheckAndIncrementRate(t.Context(), member.DID, relaystore.WindowDaily, window, 1, 2); err != nil {
				t.Fatal(err)
			}

			_, err := h.AcceptWithOutcomes(t.Context(), member, "alice@warm.example.test",
				[]string{"bob@dest.test", "carol@dest.test"}, []byte("Subject: hi\r\n\r\nhello\r\n"))
			if rle := asRateLimitError(t, err); rle.LimitType != wantLimit || rle.Current != 1 || !rle.RetryAfter.Equal(window.Add(24*time.Hour)) {
				t.Fatalf("daily rejection = %+v, want %s with count 1 and next UTC midnight", rle, wantLimit)
			}
			hour := now.Truncate(time.Hour)
			account, err := h.store.GetRateCount(t.Context(), member.DID, relaystore.WindowHourly, hour)
			if err != nil {
				t.Fatal(err)
			}
			domain, err := h.store.GetDomainRateCount(t.Context(), member.DID, member.Domain, relaystore.WindowHourly, hour)
			if err != nil {
				t.Fatal(err)
			}
			if account != 0 || domain != 0 {
				t.Errorf("rejection charged hourly quota (account %d, domain %d)", account, domain)
			}
			if depth := h.queue.Depth(); depth != 0 {
				t.Errorf("rejected batch added %d recipients to the queue", depth)
			}
		})
	}
}

func TestSubmission_TrustedPolicyReportsEffectiveWarmingTier(t *testing.T) {
	h := newWarmClockHandler(t)
	ospreyAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"labels":{"highly_trusted":{"status":1}}}`))
	}))
	t.Cleanup(ospreyAPI.Close)
	h.ospreyEnforcer = relay.NewOspreyEnforcer(ospreyAPI.URL, ospreyAPI.Client())
	now := time.Now().UTC()
	member := memberWithClocks(now, now, time.Time{})
	member.DomainHourlyLimitOverride = 1
	if _, err := h.store.CheckAndIncrementDomainRate(t.Context(), member.DID, member.Domain,
		relaystore.WindowHourly, now.Truncate(time.Hour), 1, 1); err != nil {
		t.Fatal(err)
	}

	check := func() error {
		return h.Check(t.Context(), member, "alice@warm.example.test", "bob@dest.test")
	}
	accept := func() error {
		_, err := h.AcceptWithOutcomes(t.Context(), member, "alice@warm.example.test",
			[]string{"bob@dest.test"}, []byte("Subject: hi\r\n\r\nhello\r\n"))
		return err
	}
	for _, verify := range []struct {
		name string
		run  func() error
	}{{"advisory", check}, {"acceptance", accept}} {
		t.Run(verify.name, func(t *testing.T) {
			rle := asRateLimitError(t, verify.run())
			if rle.LimitType != "domain_hourly" || rle.Tier != relay.TierWarmed || rle.Limit != 1 {
				t.Errorf("trusted policy rejection = %+v, want warmed domain hourly limit of 1", rle)
			}
		})
	}
}

// Policy checks can outlast a rate window. Debit and report the windows
// current when acceptance reaches the quota gate.
func TestAcceptWithOutcomes_UsesQuotaTimeAfterPolicyChecks(t *testing.T) {
	h := newWarmClockHandler(t)
	synctest.Test(t, func(t *testing.T) {
		start := time.Now().UTC()
		quotaTime := start.Add(2 * time.Hour)
		old := start.Add(-60 * 24 * time.Hour)
		member := memberWithClocks(old, old, time.Time{})
		member.HourlyLimit = 1
		member.DailyLimit = 1
		if _, err := h.store.CheckAndIncrementRate(t.Context(), member.DID, relaystore.WindowHourly, quotaTime.Truncate(time.Hour), 1, 1); err != nil {
			t.Fatal(err)
		}
		if _, err := h.store.CheckAndIncrementRate(t.Context(), member.DID, relaystore.WindowDaily, start.Truncate(24*time.Hour), 1, 1); err != nil {
			t.Fatal(err)
		}
		h.domainPauseCheck = func(context.Context, string) (bool, string, error) {
			time.Sleep(2 * time.Hour)
			return false, "", nil
		}
		_, err := h.AcceptWithOutcomes(t.Context(), member, "alice@warm.example.test",
			[]string{"bob@dest.test"}, []byte("Subject: hi\r\n\r\nhello\r\n"))
		rle := asRateLimitError(t, err)
		if rle.LimitType != "hourly" || !rle.RetryAfter.Equal(quotaTime.Truncate(time.Hour).Add(time.Hour)) {
			t.Errorf("rejection = %+v, want hourly window at the quota gate", rle)
		}
	})
}
