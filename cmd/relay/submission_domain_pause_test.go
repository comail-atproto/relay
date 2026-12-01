// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/comail-atproto/comail-relay/pkg/osprey"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// Generous rate limits and verified labels isolate the early pause gate.
func newPauseTestHandler(t *testing.T, pauseCheck func(ctx context.Context, domain string) (bool, string, error)) *submissionHandler {
	t.Helper()
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	metrics := relay.NewMetrics(prometheus.NewRegistry())
	queue := relay.NewQueue(func(_ relay.DeliveryResult) {}, relay.QueueConfig{MaxSize: 100, Workers: 0})
	queue.SetMetrics(metrics)
	rl := relay.NewRateLimiter(store, relay.RateLimiterConfig{
		DefaultHourlyLimit: 1000, DefaultDailyLimit: 10000, GlobalPerMinute: 100000,
	})

	labelChecker := relay.NewLabelChecker("http://labeler.invalid", verifiedLabelsClient())

	return &submissionHandler{
		store:            store,
		accounts:         store,
		queue:            queue,
		metrics:          metrics,
		rateLimiter:      rl,
		labelChecker:     labelChecker,
		ospreyEmitter:    osprey.Noop(),
		cfg:              &RelayConfig{},
		warmingCfg:       relay.DefaultWarmingConfig(),
		domainPauseCheck: pauseCheck,
	}
}

const pauseTestDID = "did:plc:pausetest234567abcdefghij"

func warmedPauseMember(domain string) *relay.AuthMember {
	old := time.Now().Add(-60 * 24 * time.Hour)
	return &relay.AuthMember{
		DID:             pauseTestDID,
		Domain:          domain,
		Status:          relaystore.StatusActive,
		Plan:            relaystore.PlanSelfHost,
		HourlyLimit:     1000,
		DailyLimit:      10000,
		CreatedAt:       old,
		DomainCreatedAt: old,
	}
}

func TestCheck_PausedDomainRejected(t *testing.T) {
	const paused = "paused.example.test"
	h := newPauseTestHandler(t, func(_ context.Context, domain string) (bool, string, error) {
		return domain == paused, "bounce rate 0.42 > 0.05", nil
	})

	err := h.Check(context.Background(), warmedPauseMember(paused), "a@"+paused, "b@dest.test")
	if err == nil {
		t.Fatal("Check accepted a send from a reputation-PAUSED domain — the auto-pause gate is bypassed; an auto-paused domain can keep burning the shared IP")
	}
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
		t.Fatalf("paused-domain rejection = %v; want a 550 SMTPError", err)
	}
}

func TestCheck_UnpausedDomainAllowed(t *testing.T) {
	h := newPauseTestHandler(t, func(_ context.Context, domain string) (bool, string, error) {
		return domain == "paused.example.test", "x", nil
	})
	err := h.Check(context.Background(), warmedPauseMember("good.example.test"), "a@good.example.test", "b@dest.test")
	if err != nil {
		t.Fatalf("Check rejected a non-paused warmed domain: %v — the pause gate must only block actually-paused domains", err)
	}
}

func TestAcceptWithOutcomes_PausedDomainRejected(t *testing.T) {
	const paused = "paused.example.test"
	h := newPauseTestHandler(t, func(_ context.Context, domain string) (bool, string, error) {
		return domain == paused, "complaint rate breach", nil
	})

	_, err := h.AcceptWithOutcomes(context.Background(), warmedPauseMember(paused),
		"a@"+paused, []string{"b@dest.test"}, []byte("Subject: hi\r\n\r\nhello\r\n"))
	if err == nil {
		t.Fatal("AcceptWithOutcomes accepted a batch send from a reputation-PAUSED domain — /v1/send batch bypasses the auto-pause gate")
	}
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
		t.Fatalf("paused-domain batch rejection = %v; want a 550 SMTPError", err)
	}
}

func TestCheck_PauseLookupErrorFailsOpen(t *testing.T) {
	h := newPauseTestHandler(t, func(_ context.Context, _ string) (bool, string, error) {
		return false, "", errors.New("store hiccup")
	})
	err := h.Check(context.Background(), warmedPauseMember("good.example.test"), "a@good.example.test", "b@dest.test")
	if err != nil {
		t.Fatalf("Check rejected on a pause-lookup ERROR (%v) — must fail open like warmup, not block all sends on a transient store glitch", err)
	}
}
