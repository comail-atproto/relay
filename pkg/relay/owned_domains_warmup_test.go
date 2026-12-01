// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

// newTestQueue returns a Queue whose onDelivery callback is a no-op. Shared by
// the warmup tests (formerly defined in warmup_scheduler_test.go).
func newTestQueue() *Queue {
	return NewQueue(func(r DeliveryResult) {}, DefaultQueueConfig())
}

// testDKIMKeys generates a fresh DKIM keypair for warmup tests. Shared by the
// warmup tests (formerly defined in warmup_scheduler_test.go).
func testDKIMKeys(t *testing.T) *DKIMKeys {
	t.Helper()
	keys, err := GenerateDKIMKeys("test20260101")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys: %v", err)
	}
	return keys
}

// newOwnedDomainsTestStore builds an in-memory relaystore for the warmer tests.
func newOwnedDomainsTestStore(t *testing.T) *relaystore.Store {
	t.Helper()
	s, err := relaystoretest.OpenWithOptions(t, nil, relaystore.StoreOptions{
		OperatorWarmupDomains: []string{"operator.example.com", "cooperative.example.com", "comail.at"},
	})
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// waitFor polls cond until it returns true or the timeout elapses. Returns
// cond()'s last result. Used by the timing-sensitive warmer tests so they
// don't flake on goroutine-scheduling latency under load: a lane "fired" is
// observable in the store within a generous 2s window regardless of when the
// goroutine first gets scheduled.
func waitFor(t *testing.T, timeout time.Duration, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cond()
}

// warmupSendCounts returns (ourDomain, sharedPlatform) row counts from the
// unified warming record.
func warmupSendCounts(store *relaystore.Store, ctx context.Context) (int, int) {
	sends, err := store.ListOperatorWarmupSends(ctx, 5000, time.Time{})
	if err != nil {
		return 0, 0
	}
	our, sp := 0, 0
	for _, s := range sends {
		switch s.Kind {
		case relaystore.OpWarmupOurDomain:
			our++
		case relaystore.OpWarmupSharedPlatform:
			sp++
		}
	}
	return our, sp
}

// ownedDomainTestSender builds a WarmupSender configured like production
// owned-domains warming: a memberLookup mapping each owned DID to its domain,
// a real queue, operator keys/domain, and the store wired so both lanes
// persist on the unified warming record. operatorDomain is the shared-platform
// sending domain (e.g. atmos.email).
func ownedDomainTestSender(t *testing.T, store *relaystore.Store, didToDomain map[string]string, operatorDomain string) *WarmupSender {
	t.Helper()
	keys, err := GenerateDKIMKeys("ownedtest20260627")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys: %v", err)
	}
	q := newTestQueue()
	ownedSenderDomains := []string{operatorDomain}
	for _, domain := range didToDomain {
		ownedSenderDomains = append(ownedSenderDomains, domain)
	}
	return NewWarmupSender(WarmupConfig{
		SeedAddresses:      []string{"seed-a@example.com", "seed-b@example.com"},
		FromLocalParts:     []string{"scott", "hello"},
		OwnedSenderDomains: ownedSenderDomains,
		MemberLookup: func(ctx context.Context, did string) (*MemberWithDomains, error) {
			domain, ok := didToDomain[did]
			if !ok {
				return nil, nil
			}
			return &MemberWithDomains{
				DID:     did,
				Domains: []DomainInfo{{Domain: domain, DKIMKeys: keys}},
			}, nil
		},
		OperatorKeys:       keys,
		OperatorDKIMDomain: operatorDomain,
		RelayDomain:        operatorDomain,
		Queue:              q,
		InsertMessage: func(ctx context.Context, did, from, to, msgID string) (int64, error) {
			return store.InsertMessage(ctx, &relaystore.Message{
				MemberDID: did,
				FromAddr:  from,
				ToAddr:    to,
				MessageID: msgID,
				Status:    relaystore.MsgQueued,
				CreatedAt: time.Now().UTC(),
				IsTest:    true,
			})
		},
		IncrSendCount: func(ctx context.Context, did string) {},
	})
}

// --- Defaults preserve the former cadences (behavior-preservation) ---

// TestOwnedDomainsWarmer_DefaultCadences pins that the warmer's default
// cadences match the former operator/member warmup defaults exactly: drip
// 20min + 10min jitter, batch 6h. The batch startup grace is NOT defaulted
// (0 = no grace for tests; production passes 30s explicitly via admin.go).
// Changing the cadence defaults would silently change which domains warm at
// which cadence.
func TestOwnedDomainsWarmer_DefaultCadences(t *testing.T) {
	w := NewOwnedDomainsWarmer(OwnedDomainsWarmerConfig{
		Sender:        &WarmupSender{},
		OurDomainDIDs: []string{"did:plc:scott"},
		BatchInterval: 6 * time.Hour,
	})
	if w.dripInterval != 20*time.Minute {
		t.Errorf("dripInterval = %v, want 20m (former member-warmup default)", w.dripInterval)
	}
	if w.dripJitter != 10*time.Minute {
		t.Errorf("dripJitter = %v, want 10m (former member-warmup default)", w.dripJitter)
	}
	if w.batchInterval != 6*time.Hour {
		t.Errorf("batchInterval = %v, want 6h (former operator-warmup default)", w.batchInterval)
	}
	if w.batchGrace != 0 {
		t.Errorf("batchGrace = %v, want 0 (no default; production sets 30s explicitly)", w.batchGrace)
	}
}

// TestOwnedDomainsWarmer_NoPauseControlWhenBatchDisabled asserts the pause
// control is nil when the batch lane is off (OPWARMUP_INTERVAL=off), so the
// dashboard's pause toggle is unavailable exactly as before.
func TestOwnedDomainsWarmer_NoPauseControlWhenBatchDisabled(t *testing.T) {
	w := NewOwnedDomainsWarmer(OwnedDomainsWarmerConfig{
		Sender:        &WarmupSender{},
		OurDomainDIDs: []string{"did:plc:scott"},
		BatchInterval: 0, // off
	})
	if w.PauseControl() != nil {
		t.Error("PauseControl should be nil when batch lane is disabled")
	}
	if w.BatchInterval() != 0 {
		t.Errorf("BatchInterval = %v, want 0", w.BatchInterval())
	}
}

// --- Round-robin selection (replaces the multi-tenant SelectMember) ---

// TestSelectOwnedDomain_RoundRobin asserts the drip lane round-robins across
// the owned-DID set: every owned DID is picked once before any repeats. With a
// single owned DID it returns that DID every call — identical to the former
// member-warmup fairness rotation over a one-element candidate list.
func TestSelectOwnedDomain_RoundRobin(t *testing.T) {
	w := NewOwnedDomainsWarmer(OwnedDomainsWarmerConfig{
		Sender:        &WarmupSender{},
		OurDomainDIDs: []string{"a", "b", "c"},
	})
	dids := []string{"a", "b", "c"}
	seen := map[string]bool{}
	for i := 0; i < 3; i++ {
		pick := w.SelectOwnedDomain(dids)
		if seen[pick] {
			t.Errorf("tick %d picked %q again before rotation completed", i, pick)
		}
		seen[pick] = true
	}
	if len(seen) != 3 {
		t.Errorf("after 3 ticks saw %d distinct DIDs, want 3", len(seen))
	}
	// Second round: each DID picked exactly once more (rotation repeats).
	seen2 := map[string]int{}
	for i := 0; i < 3; i++ {
		seen2[w.SelectOwnedDomain(dids)]++
	}
	for _, d := range dids {
		if seen2[d] != 1 {
			t.Errorf("second round picks = %v, want each DID once", seen2)
		}
	}
}

// TestSelectOwnedDomain_SingleDIDPickedEveryTick is the production-shape
// assertion: with one owned DID (Scott's PDS), the round-robin returns it
// every tick — proving the drip warms operator.example.com every tick, identical to
// the former member-warmup behavior.
func TestSelectOwnedDomain_SingleDIDPickedEveryTick(t *testing.T) {
	scott := "did:plc:aaaaaaaaaaaaaaaa2vbdqhea"
	w := NewOwnedDomainsWarmer(OwnedDomainsWarmerConfig{
		Sender:        &WarmupSender{},
		OurDomainDIDs: []string{scott},
	})
	for i := 0; i < 5; i++ {
		if pick := w.SelectOwnedDomain([]string{scott}); pick != scott {
			t.Errorf("tick %d picked %q, want %q (single owned DID)", i, pick, scott)
		}
	}
}

func TestSelectOwnedDomain_EmptyReturnsEmpty(t *testing.T) {
	w := NewOwnedDomainsWarmer(OwnedDomainsWarmerConfig{Sender: &WarmupSender{}})
	if pick := w.SelectOwnedDomain(nil); pick != "" {
		t.Errorf("empty input picked %q, want empty", pick)
	}
}

// --- Start/Stop idempotency ---

func TestOwnedDomainsWarmer_StartStopIdempotent(t *testing.T) {
	lookupDIDs := make(chan string, 1)
	w := NewOwnedDomainsWarmer(OwnedDomainsWarmerConfig{
		Sender: &WarmupSender{
			seedAddresses:  []string{"a@test.com"},
			fromLocalParts: []string{"scott"},
			memberLookup: func(ctx context.Context, did string) (*MemberWithDomains, error) {
				select {
				case lookupDIDs <- did:
				default:
				}
				return nil, nil
			},
		},
		OurDomainDIDs: []string{"did:plc:x"},
		DripInterval:  10 * time.Millisecond,
		DripJitter:    1 * time.Millisecond,
	})
	t.Cleanup(w.Stop)
	ctx := context.Background()
	w.Start(ctx)
	w.Start(ctx)
	select {
	case did := <-lookupDIDs:
		if did != "did:plc:x" {
			t.Fatalf("scheduled lookup DID = %q, want did:plc:x", did)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("drip lane never reached member lookup")
	}
	w.Stop()
	w.Stop()
}

// --- Restart after parent cancel (generation guard) ---

// TestOwnedDomainsWarmer_RestartsAfterParentCancel pins the behavior the
// dashboard relies on: if the warmer's parent context is cancelled out from
// under it without an explicit Stop, a subsequent Start with a fresh context
// must relaunch the loop. (Carried over from the former WarmupScheduler guard.)
func TestOwnedDomainsWarmer_RestartsAfterParentCancel(t *testing.T) {
	var ticks atomic.Int32
	w := NewOwnedDomainsWarmer(OwnedDomainsWarmerConfig{
		Sender: &WarmupSender{
			seedAddresses:  []string{"a@test.com"},
			fromLocalParts: []string{"scott"},
			memberLookup: func(ctx context.Context, did string) (*MemberWithDomains, error) {
				ticks.Add(1) // SendOne is called every drip tick
				return nil, nil
			},
			queue: newTestQueue(),
		},
		OurDomainDIDs: []string{"did:plc:tick"},
		DripInterval:  5 * time.Millisecond,
		DripJitter:    1 * time.Millisecond,
	})

	parent1, cancel1 := context.WithCancel(context.Background())
	w.Start(parent1)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && ticks.Load() == 0 {
		time.Sleep(2 * time.Millisecond)
	}
	if ticks.Load() == 0 {
		t.Fatalf("drip lane never ticked under first parent")
	}
	cancel1()

	// Wait for the loop to observe cancellation and exit before relaunching.
	deadline = time.Now().Add(2 * time.Second)
	last := ticks.Load()
	for time.Now().Before(deadline) {
		time.Sleep(w.dripInterval + w.dripJitter + 10*time.Millisecond)
		if ticks.Load() == last {
			break
		}
		last = ticks.Load()
	}

	before := ticks.Load()
	parent2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	w.Start(parent2)
	defer w.Stop()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ticks.Load() > before {
			return // success — loop relaunched
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("drip lane did not restart after parent cancel: ticks before=%d after=%d", before, ticks.Load())
}

// --- Same domains warm at the same cadence (headline behavior-preservation) ---

// TestOwnedDomainsWarmer_SameDomainsWarmAsBefore is the behavior-preservation
// proof. With the production-shape config (one owned DID = Scott's PDS mapping
// to operator.example.com, plus the shared-platform operator relay domain), the
// warmer warms EXACTLY those two domains — operator.example.com via the our_domain
// drip (kind=our_domain, sender_did=Scott's DID) and the operator domain via
// the shared_platform batch (kind=shared_platform, no sender_did) — and no
// other. The cadences are short for the test, but the KINDS + DOMAINS + DIDs
// are what matter: they prove the same identities warm under the unified model
// as under the former split.
func TestOwnedDomainsWarmer_SameDomainsWarmAsBefore(t *testing.T) {
	store := newOwnedDomainsTestStore(t)
	ctx := context.Background()

	scottDID := "did:plc:aaaaaaaaaaaaaaaa2vbdqhea"
	scottDomain := "operator.example.com"
	operatorDomain := "comail.at"
	now := time.Now().UTC()

	// The our-domain lane writes a real messages row before recording its
	// unified warmup observation. Mirror production by seeding the owning
	// member so the messages.member_did foreign key is satisfied; a missing
	// member is deliberately fail-open in the sender, but is not the behavior
	// this identity-preservation test is intended to exercise.
	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{
		DID:         scottDID,
		Status:      relaystore.StatusActive,
		HourlyLimit: 100,
		DailyLimit:  1000,
		CreatedAt:   now,
		UpdatedAt:   now,
	}); err != nil {
		t.Fatalf("InsertMember %s: %v", scottDID, err)
	}

	// Both lanes use the active stored recipient list.
	for _, s := range []string{"seed-a@example.com", "seed-b@example.com"} {
		if err := store.InsertWarmupSeed(ctx, s); err != nil {
			t.Fatalf("InsertWarmupSeed %s: %v", s, err)
		}
	}

	sender := ownedDomainTestSender(t, store, map[string]string{scottDID: scottDomain}, operatorDomain)
	sender.SetStore(store)

	w := NewOwnedDomainsWarmer(OwnedDomainsWarmerConfig{
		Sender:        sender,
		OurDomainDIDs: []string{scottDID},
	})

	// Drive one operation through each lane synchronously. Start/Stop and the
	// relative timer cadences have their own tests; using wall-clock timers
	// here made this persistence/identity assertion depend on goroutine order
	// and concurrent SQLite lock acquisition under CI load.
	if result, err := sender.SendOperatorBatch(ctx); err != nil {
		t.Fatalf("SendOperatorBatch: %v", err)
	} else if result.Sent == 0 {
		t.Fatalf("SendOperatorBatch sent no messages: %+v", result)
	}
	w.tickDrip(ctx)

	sends, err := store.ListOperatorWarmupSends(ctx, 5000, time.Time{})
	if err != nil {
		t.Fatalf("ListOperatorWarmupSends: %v", err)
	}
	if len(sends) == 0 {
		t.Fatal("expected warming sends, got none — both lanes silent")
	}

	ourDomain := 0
	sharedPlatform := 0
	warmedDomains := map[string]bool{}
	for _, s := range sends {
		warmedDomains[s.SenderDomain] = true
		switch s.Kind {
		case relaystore.OpWarmupOurDomain:
			ourDomain++
			if s.SenderDID != scottDID {
				t.Errorf("our_domain row sender_did = %q, want %q", s.SenderDID, scottDID)
			}
			if s.SenderDomain != scottDomain {
				t.Errorf("our_domain row sender_domain = %q, want %q", s.SenderDomain, scottDomain)
			}
		case relaystore.OpWarmupSharedPlatform:
			sharedPlatform++
			if s.SenderDomain != operatorDomain {
				t.Errorf("shared_platform row sender_domain = %q, want %q", s.SenderDomain, operatorDomain)
			}
			if s.SenderDID != "" {
				t.Errorf("shared_platform row sender_did = %q, want empty", s.SenderDID)
			}
		default:
			t.Errorf("unexpected kind %q", s.Kind)
		}
	}
	if ourDomain == 0 {
		t.Error("no our_domain (drip) sends recorded — operator.example.com did not warm")
	}
	if sharedPlatform == 0 {
		t.Error("no shared_platform (batch) sends recorded — operator relay domain did not warm")
	}
	// The headline: exactly the two owned domains warmed, nothing else.
	if !warmedDomains[scottDomain] {
		t.Errorf("operator.example.com did not warm; warmed domains = %v", warmedDomains)
	}
	if !warmedDomains[operatorDomain] {
		t.Errorf("operator relay domain %q did not warm; warmed domains = %v", operatorDomain, warmedDomains)
	}
	for d := range warmedDomains {
		if d != scottDomain && d != operatorDomain {
			t.Errorf("a domain that did not warm before now warms: %q (silently started warming)", d)
		}
	}
}

// TestOwnedDomainsWarmer_DripCadenceFasterThanBatch proves the two lanes retain
// distinct scheduler inputs and that even the drip's maximum jittered delay is
// shorter than the batch period. The exact production defaults are pinned
// above; this focused assertion guards against collapsing the two configured
// cadences without making correctness depend on wall-clock scheduling, DKIM
// cost, or concurrent SQLite lock acquisition on a loaded runner.
func TestOwnedDomainsWarmer_DripCadenceFasterThanBatch(t *testing.T) {
	w := NewOwnedDomainsWarmer(OwnedDomainsWarmerConfig{
		Sender:        &WarmupSender{},
		OurDomainDIDs: []string{"did:plc:owned"},
		DripInterval:  10 * time.Millisecond,
		DripJitter:    1 * time.Millisecond,
		BatchInterval: 200 * time.Millisecond,
	})
	if w.dripInterval != 10*time.Millisecond {
		t.Errorf("dripInterval = %v, want 10ms", w.dripInterval)
	}
	if w.dripJitter != time.Millisecond {
		t.Errorf("dripJitter = %v, want 1ms", w.dripJitter)
	}
	if w.BatchInterval() != 200*time.Millisecond {
		t.Errorf("BatchInterval = %v, want 200ms", w.BatchInterval())
	}
	if maxDripDelay := w.dripInterval + w.dripJitter; maxDripDelay >= w.batchInterval {
		t.Errorf("maximum drip delay %v is not faster than batch interval %v", maxDripDelay, w.batchInterval)
	}
}

// TestOwnedDomainsWarmer_PauseStopsOnlyBatchLane proves the pause control gates
// ONLY the shared-platform batch lane, not the our-domain drip — preserving the
// former behavior where pausing stopped the operator batch but the member drip
// kept running.
func TestOwnedDomainsWarmer_PauseStopsOnlyBatchLane(t *testing.T) {
	store := newOwnedDomainsTestStore(t)
	ctx := context.Background()
	scottDID := "did:plc:aaaaaaaaaaaaaaaa2vbdqhea"
	if err := store.InsertWarmupSeed(ctx, "seed-a@example.com"); err != nil {
		t.Fatalf("InsertWarmupSeed: %v", err)
	}
	sender := ownedDomainTestSender(t, store, map[string]string{scottDID: "operator.example.com"}, "comail.at")
	sender.SetStore(store)

	w := NewOwnedDomainsWarmer(OwnedDomainsWarmerConfig{
		Sender:        sender,
		OurDomainDIDs: []string{scottDID},
		DripInterval:  10 * time.Millisecond,
		DripJitter:    1 * time.Millisecond,
		BatchInterval: 30 * time.Millisecond,
		BatchGrace:    0,
	})
	pause := w.PauseControl()
	if pause == nil {
		t.Fatal("PauseControl is nil with batch lane enabled")
	}
	pause.Pause()
	w.Start(ctx)
	// The drip lane must keep warming operator.example.com despite the batch being
	// paused. Poll for at least one our_domain send.
	if !waitFor(t, 2*time.Second, func() bool {
		our, _ := warmupSendCounts(store, ctx)
		return our > 0
	}) {
		w.Stop()
		t.Fatal("drip lane did not warm operator.example.com while batch was paused — pause must NOT gate the drip")
	}
	w.Stop()

	// The batch lane must NOT have fired anything while paused (pause gates the
	// send deterministically — it's checked before every SendOperatorBatch).
	_, sharedPlatform := warmupSendCounts(store, ctx)
	if sharedPlatform != 0 {
		t.Errorf("batch lane fired %d time(s) while paused — pause must gate only the shared-platform batch", sharedPlatform)
	}
}

// TestOwnedDomainsWarmer_NoOwnedDIDsNoDrip proves the drip lane is silent when
// no owned DIDs are configured (WARMUP_OWNED_DIDS unset) — only the batch lane
// warms. This preserves the former behavior where WARMUP_DIDS unset meant no
// member drip.
func TestOwnedDomainsWarmer_NoOwnedDIDsNoDrip(t *testing.T) {
	store := newOwnedDomainsTestStore(t)
	ctx := context.Background()
	if err := store.InsertWarmupSeed(ctx, "seed-a@example.com"); err != nil {
		t.Fatalf("InsertWarmupSeed: %v", err)
	}
	sender := ownedDomainTestSender(t, store, nil, "comail.at")
	sender.SetStore(store)

	w := NewOwnedDomainsWarmer(OwnedDomainsWarmerConfig{
		Sender:        sender,
		OurDomainDIDs: nil, // no drip lane
		BatchInterval: 20 * time.Millisecond,
		BatchGrace:    0,
	})
	w.Start(ctx)
	// Poll until the batch lane fires at least once.
	if !waitFor(t, 2*time.Second, func() bool {
		_, sp := warmupSendCounts(store, ctx)
		return sp > 0
	}) {
		w.Stop()
		t.Fatal("batch lane did not fire with no owned DIDs — batch must still warm the relay domain")
	}
	w.Stop()

	ourDomain, sharedPlatform := warmupSendCounts(store, ctx)
	if ourDomain != 0 {
		sends, _ := store.ListOperatorWarmupSends(ctx, 500, time.Time{})
		t.Errorf("drip lane fired with no owned DIDs configured; our_domain rows = %+v", sends)
	}
	if sharedPlatform == 0 {
		t.Error("batch lane did not fire with no owned DIDs — batch must still warm the relay domain")
	}
}

// TestOwnedDomainsWarmer_NoSeedsNoSends proves neither lane sends when there
// are no seed addresses (SeedCount==0), preserving the former
// no-seeds-no-warming guard.
func TestOwnedDomainsWarmer_NoSeedsNoSends(t *testing.T) {
	store := newOwnedDomainsTestStore(t) // no seeds inserted
	ctx := context.Background()
	scottDID := "did:plc:aaaaaaaaaaaaaaaa2vbdqhea"
	sender := ownedDomainTestSender(t, store, map[string]string{scottDID: "operator.example.com"}, "comail.at")
	sender.SetStore(store)

	w := NewOwnedDomainsWarmer(OwnedDomainsWarmerConfig{
		Sender:        sender,
		OurDomainDIDs: []string{scottDID},
		DripInterval:  10 * time.Millisecond,
		DripJitter:    1 * time.Millisecond,
		BatchInterval: 20 * time.Millisecond,
		BatchGrace:    0,
	})
	w.Start(ctx)
	// With no seeds, neither lane can send: the drip's SeedCount==0 guard
	// skips, and SendOperatorBatch errors "no seeds" and records nothing.
	// Give both lanes a few ticks to attempt (and skip/error), then stop.
	time.Sleep(120 * time.Millisecond)
	w.Stop()

	sends, err := store.ListOperatorWarmupSends(ctx, 500, time.Time{})
	if err != nil {
		t.Fatalf("ListOperatorWarmupSends: %v", err)
	}
	if len(sends) != 0 {
		t.Errorf("expected no warming sends with no seeds, got %d: %+v", len(sends), sends)
	}
}

// TestOwnedDomainsWarmer_PauseControlNilSafe preserves the former
// OperatorWarmupPauseControl nil-safety: a control wrapping a nil paused flag
// reports not-paused and Pause/Resume are no-ops.
func TestOwnedDomainsWarmer_PauseControlNilSafe(t *testing.T) {
	c := NewSharedPlatformPauseControl(nil)
	if c.IsPaused() {
		t.Error("control with nil paused flag should report not paused")
	}
	c.Pause() // must not panic
	if c.IsPaused() {
		t.Error("Pause on nil flag should be a no-op (still not paused)")
	}
	c.Resume() // must not panic
}

// TestSharedPlatformPauseControl_PauseResume pins the pause control semantics
// (formerly TestOperatorWarmupPauseControl_PauseResume).
func TestSharedPlatformPauseControl_PauseResume(t *testing.T) {
	c := NewSharedPlatformPauseControl(new(atomic.Bool))
	if c.IsPaused() {
		t.Error("fresh control should not be paused")
	}
	c.Pause()
	if !c.IsPaused() {
		t.Error("after Pause, IsPaused should be true")
	}
	c.Pause() // idempotent
	if !c.IsPaused() {
		t.Error("second Pause should keep it paused")
	}
	c.Resume()
	if c.IsPaused() {
		t.Error("after Resume, IsPaused should be false")
	}
	c.Resume() // idempotent
	if c.IsPaused() {
		t.Error("second Resume should keep it resumed")
	}
}

// TestOwnedDomainsWarmer_BatchStateRoundtripViaWarmer proves the warmer's
// LastBatchSent accessor reads what the batch lane persists, wiring the
// dashboard Scheduler panel to real send times.
func TestOwnedDomainsWarmer_BatchStateRoundtripViaWarmer(t *testing.T) {
	dir := t.TempDir()
	path := dir + string(os.PathSeparator) + "opwarmup-last.txt"
	w := NewOwnedDomainsWarmer(OwnedDomainsWarmerConfig{
		Sender:         &WarmupSender{},
		BatchInterval:  6 * time.Hour,
		BatchStatePath: path,
	})
	if _, ok := w.LastBatchSent(); ok {
		t.Fatal("no batch run yet, LastBatchSent should return ok=false")
	}
	writeOwnedDomainsBatchLast(path, time.Unix(1700000000, 0))
	got, ok := w.LastBatchSent()
	if !ok {
		t.Fatal("after a batch, LastBatchSent should return ok=true")
	}
	if got.Unix() != 1700000000 {
		t.Errorf("LastBatchSent = %v, want unix 1700000000", got)
	}
}
