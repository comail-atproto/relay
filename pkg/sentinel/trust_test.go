// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/internal/trustsignal"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func TestTrustSignalTracksCompletedEvaluation(t *testing.T) {
	ctx := context.Background()
	st := setupStore(t)
	did := "did:plc:abcdefghijklmnopqrstuvwx"
	insertMember(t, st, did, "trust.example")
	clock := &fakeClock{time.Now().UTC()}
	e := New(st, Config{Enabled: true}, nil)
	e.SetClock(clock.Now)
	e.RecordSubmission(ctx, did, 1, "fingerprint")
	s, err := e.GetTrustSignal(ctx, did)
	if err != nil || s != nil {
		t.Fatalf("cold engine published evidence: %v %v", s, err)
	}
	e.runTick(ctx)
	s, err = e.GetTrustSignal(ctx, did)
	if err != nil || s == nil || s.Effect(clock.Now()) != "learning" {
		t.Fatalf("learning signal: %v %v", s, err)
	}
	if err := st.RotateSentinelWindow(ctx, relaystore.RotatedSentinelWindow{MemberDID: did, NewWindowStart: clock.Now(), CompletedWindows: 48, UpdatedAt: clock.Now(), ObservedSends: 1}); err != nil {
		t.Fatal(err)
	}
	e.runTick(ctx)
	s, err = e.GetTrustSignal(ctx, did)
	if err != nil || s == nil || s.Effect(clock.Now()) != "positive" {
		t.Fatalf("mature signal: %v %v", s, err)
	}
	// A caller cannot mutate the cached snapshot.
	s.Tier = "red"
	s, _ = e.GetTrustSignal(ctx, did)
	if s.Tier != "green" {
		t.Fatal("caller mutated cache")
	}
	evaluated := s.EvaluatedAt
	clock.Advance(trustsignal.MaxAge + time.Second)
	e.RecordSubmission(ctx, did, 1, "another")
	s, _ = e.GetTrustSignal(ctx, did)
	if !s.EvaluatedAt.Equal(evaluated) || s.Effect(clock.Now()) != "stale" {
		t.Fatal("inline hook refreshed evaluation evidence")
	}
	e.runTick(ctx)
	s, _ = e.GetTrustSignal(ctx, did)
	if s.Effect(clock.Now()) != "positive" {
		t.Fatalf("recovery: %+v", s)
	}
	// Historical, resolved alerts still prevent a positive endorsement.
	_, err = st.InsertSentinelAlert(ctx, &relaystore.SentinelAlert{MemberDID: did, RuleName: "test", AlertTier: "yellow", CreatedAt: clock.Now().Add(-time.Hour), ResolvedAt: clock.Now()})
	if err != nil {
		t.Fatal(err)
	}
	e.runTick(ctx)
	s, _ = e.GetTrustSignal(ctx, did)
	if s.AnomalyCount != 1 || s.Effect(clock.Now()) != "history" {
		t.Fatalf("history: %+v", s)
	}
	clock.Advance(trustsignal.HistoryWindow)
	e.runTick(ctx)
	s, _ = e.GetTrustSignal(ctx, did)
	if s == nil || s.AnomalyCount != 0 {
		t.Fatalf("expired history: %+v", s)
	}
	// A failed pass must clear its old evidence, not make it look newly checked.
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	e.runTick(canceled)
	s, err = e.GetTrustSignal(ctx, did)
	if err != nil || s != nil {
		t.Fatalf("failed evaluation retained evidence: %v %v", s, err)
	}
	e.runTick(ctx)
	e.enabled.Store(false)
	s, err = e.GetTrustSignal(ctx, did)
	if err != nil || s != nil {
		t.Fatal("disabled engine published evidence")
	}
	var missing *Engine
	s, err = missing.GetTrustSignal(ctx, did)
	if err != nil || s != nil {
		t.Fatal("nil engine published evidence")
	}
}

func TestReviewedFalsePositivesRestoreTrustAfterFreshEvaluation(t *testing.T) {
	ctx := t.Context()
	st := setupStore(t)
	const did = "did:plc:abcdefghijklmnopqrstuvwx"
	insertMember(t, st, did, "review.example")
	clock := &fakeClock{time.Now().UTC()}
	e := New(st, Config{Enabled: true}, nil)
	e.SetClock(clock.Now)
	e.RecordSubmission(ctx, did, 1, "fingerprint")
	if err := st.RotateSentinelWindow(ctx, relaystore.RotatedSentinelWindow{MemberDID: did, NewWindowStart: clock.Now(), CompletedWindows: 48, UpdatedAt: clock.Now(), ObservedSends: 1}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateSentinelTier(ctx, did, TierRed, 0, clock.Now()); err != nil {
		t.Fatal(err)
	}
	var alerts []int64
	for _, rule := range []string{"volume_spike", "off_hours_burst"} {
		id, err := st.InsertSentinelAlert(ctx, &relaystore.SentinelAlert{MemberDID: did, RuleName: rule, AlertTier: TierRed, CreatedAt: clock.Now()})
		if err != nil {
			t.Fatal(err)
		}
		alerts = append(alerts, id)
	}
	for _, id := range alerts {
		e.runTick(ctx)
		signal, err := e.GetTrustSignal(ctx, did)
		if err != nil || signal == nil || signal.Effect(clock.Now()) != "hard_negative" {
			t.Fatalf("unreviewed alert should withhold endorsement: %+v, %v", signal, err)
		}
		if _, err := st.ReviewSentinelFalsePositive(ctx, did, id, "operator", "approved campaign", clock.Now()); err != nil {
			t.Fatal(err)
		}
		// Review does not fabricate an evaluation or refresh the cached evidence.
		cached, _ := e.GetTrustSignal(ctx, did)
		if cached.Effect(clock.Now()) != "hard_negative" {
			t.Fatal("review changed the completed evaluation")
		}
	}
	e.runTick(ctx)
	signal, err := e.GetTrustSignal(ctx, did)
	if err != nil || signal == nil || signal.Effect(clock.Now()) != "positive" || signal.Confidence != 1 {
		t.Fatalf("review did not restore the mature sender's trust: %+v, %v", signal, err)
	}
	if _, err := st.InsertSentinelAlert(ctx, &relaystore.SentinelAlert{MemberDID: did, RuleName: "bounce_surge", AlertTier: TierRed, CreatedAt: clock.Now()}); err != nil {
		t.Fatal(err)
	}
	e.runTick(ctx)
	signal, err = e.GetTrustSignal(ctx, did)
	if err != nil || signal == nil || signal.Effect(clock.Now()) == "positive" {
		t.Fatalf("review erased later independent evidence: %+v, %v", signal, err)
	}
}
