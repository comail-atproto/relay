// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/osprey"
	"github.com/comail-atproto/comail-relay/pkg/relay/dmarc"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

// fakeDMARCStore is a stub dmarcAlerterStore that returns canned pass-rate
// results. Mirrors the testing pattern used in bounce_test.go (in-memory
// store) but lighter because we only need one method.
type fakeDMARCStore struct {
	rate    relaystore.DMARCPassRate
	err     error
	calls   int
	lastDom string
	mu      sync.Mutex
}

func (f *fakeDMARCStore) DMARCPassRateByDomain(_ context.Context, _ string, domain string, _ time.Time) (relaystore.DMARCPassRate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastDom = domain
	if f.err != nil {
		return relaystore.DMARCPassRate{}, f.err
	}
	out := f.rate
	if out.Domain == "" {
		out.Domain = domain
	}
	return out, nil
}

// fakeEventEmitter captures the EventData passed to Emit so tests can assert
// on emitted events.
type fakeEventEmitter struct {
	mu     sync.Mutex
	events []osprey.EventData
}

func (f *fakeEventEmitter) Emit(_ context.Context, data osprey.EventData) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, data)
}

func (f *fakeEventEmitter) snapshot() []osprey.EventData {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]osprey.EventData, len(f.events))
	copy(out, f.events)
	return out
}

// fakeDMARCNotifier captures notify calls.
type fakeDMARCNotifier struct {
	mu        sync.Mutex
	calls     []notifyCall
	returnErr error
}

type notifyCall struct {
	Severity DMARCAlertSeverity
	Domain   string
	Msg      string
}

func (f *fakeDMARCNotifier) Notify(_ context.Context, severity DMARCAlertSeverity, domain, msg string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, notifyCall{Severity: severity, Domain: domain, Msg: msg})
	return f.returnErr
}

func (f *fakeDMARCNotifier) snapshot() []notifyCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]notifyCall, len(f.calls))
	copy(out, f.calls)
	return out
}

// reportFor builds a minimal AggregateReport whose PolicyPublished.Domain is
// the only field the alerter reads.
func reportFor(domain string) *dmarc.AggregateReport {
	return &dmarc.AggregateReport{
		PolicyPublished: dmarc.PolicyPublished{Domain: domain},
	}
}

// rateOf builds a DMARCPassRate with the given pass rate over total records.
func rateOf(passRate float64, total int64) relaystore.DMARCPassRate {
	pass := int64(float64(total) * passRate)
	return relaystore.DMARCPassRate{
		TotalCount: total,
		PassCount:  pass,
		FailCount:  total - pass,
		PassRate:   passRate,
	}
}

// --- Tests ---

func TestEvaluateReport_NilReport_Noop(t *testing.T) {
	store := &fakeDMARCStore{}
	emit := &fakeEventEmitter{}
	notifier := &fakeDMARCNotifier{}
	a := NewDMARCAlerter(store, emit, notifier, DMARCAlertConfig{})

	a.EvaluateReport(context.Background(), nil)

	if store.calls != 0 {
		t.Fatalf("expected 0 store calls, got %d", store.calls)
	}
	if len(emit.snapshot()) != 0 {
		t.Fatalf("expected 0 events, got %d", len(emit.snapshot()))
	}
	if len(notifier.snapshot()) != 0 {
		t.Fatalf("expected 0 notify calls, got %d", len(notifier.snapshot()))
	}
}

func TestEvaluateReport_NilAlerter_Noop(t *testing.T) {
	var a *DMARCAlerter
	// Must not panic on nil receiver.
	a.EvaluateReport(context.Background(), reportFor("example.com"))
}

func TestEvaluateReport_EmptyDomain_Noop(t *testing.T) {
	store := &fakeDMARCStore{rate: rateOf(0.5, 100)}
	emit := &fakeEventEmitter{}
	a := NewDMARCAlerter(store, emit, nil, DMARCAlertConfig{})

	a.EvaluateReport(context.Background(), reportFor(""))

	if store.calls != 0 {
		t.Fatalf("empty domain should short-circuit before store lookup, got %d calls", store.calls)
	}
	if len(emit.snapshot()) != 0 {
		t.Fatalf("expected 0 events, got %d", len(emit.snapshot()))
	}
}

func TestEvaluateReport_BelowMinSample_Noop(t *testing.T) {
	store := &fakeDMARCStore{rate: rateOf(0.5, 30)} // 50% fail but only 30 records
	emit := &fakeEventEmitter{}
	notifier := &fakeDMARCNotifier{}
	a := NewDMARCAlerter(store, emit, notifier, DMARCAlertConfig{}) // defaults: min 50

	a.EvaluateReport(context.Background(), reportFor("example.com"))

	if store.calls != 1 {
		t.Fatalf("expected 1 store call, got %d", store.calls)
	}
	if len(emit.snapshot()) != 0 {
		t.Fatalf("below-min should not emit; got %d events", len(emit.snapshot()))
	}
	if len(notifier.snapshot()) != 0 {
		t.Fatalf("below-min should not notify; got %d calls", len(notifier.snapshot()))
	}
}

func TestEvaluateReport_Healthy_Noop(t *testing.T) {
	// 95% pass = 5% fail, below 10% warning
	store := &fakeDMARCStore{rate: rateOf(0.95, 200)}
	emit := &fakeEventEmitter{}
	notifier := &fakeDMARCNotifier{}
	a := NewDMARCAlerter(store, emit, notifier, DMARCAlertConfig{})

	a.EvaluateReport(context.Background(), reportFor("example.com"))

	if got := len(emit.snapshot()); got != 0 {
		t.Fatalf("healthy domain emitted %d events, want 0", got)
	}
	if got := len(notifier.snapshot()); got != 0 {
		t.Fatalf("healthy domain notified %d times, want 0", got)
	}
}

func TestEvaluateReport_Warning_EmitsWarning(t *testing.T) {
	// 88% pass = 12% fail, between 10% warning and 25% critical
	store := &fakeDMARCStore{rate: rateOf(0.88, 200)}
	emit := &fakeEventEmitter{}
	notifier := &fakeDMARCNotifier{}
	a := NewDMARCAlerter(store, emit, notifier, DMARCAlertConfig{})

	a.EvaluateReport(context.Background(), reportFor("example.com"))

	events := emit.snapshot()
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if events[0].EventType != osprey.EventDMARCWarningAlert {
		t.Errorf("event type = %q, want %q", events[0].EventType, osprey.EventDMARCWarningAlert)
	}
	if events[0].SenderDomain != "example.com" {
		t.Errorf("sender domain = %q, want example.com", events[0].SenderDomain)
	}
	if events[0].DMARCFailRate <= 0.10 || events[0].DMARCFailRate >= 0.25 {
		t.Errorf("fail rate = %f, want between 0.10 and 0.25", events[0].DMARCFailRate)
	}
	if events[0].DMARCRecordCount != 200 {
		t.Errorf("record count = %d, want 200", events[0].DMARCRecordCount)
	}

	calls := notifier.snapshot()
	if len(calls) != 1 {
		t.Fatalf("expected 1 notify call, got %d", len(calls))
	}
	if calls[0].Severity != DMARCAlertWarning {
		t.Errorf("severity = %q, want warning", calls[0].Severity)
	}
	if calls[0].Domain != "example.com" {
		t.Errorf("notify domain = %q, want example.com", calls[0].Domain)
	}
	if calls[0].Msg == "" {
		t.Errorf("notify msg empty")
	}
}

func TestEvaluateReport_Critical_EmitsCritical(t *testing.T) {
	// 70% pass = 30% fail, above 25% critical
	store := &fakeDMARCStore{rate: rateOf(0.70, 500)}
	emit := &fakeEventEmitter{}
	notifier := &fakeDMARCNotifier{}
	a := NewDMARCAlerter(store, emit, notifier, DMARCAlertConfig{})

	a.EvaluateReport(context.Background(), reportFor("example.com"))

	events := emit.snapshot()
	if len(events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(events))
	}
	if events[0].EventType != osprey.EventDMARCFailureAlert {
		t.Errorf("event type = %q, want %q", events[0].EventType, osprey.EventDMARCFailureAlert)
	}
	if events[0].DMARCFailRate < 0.25 {
		t.Errorf("fail rate = %f, want >= 0.25", events[0].DMARCFailRate)
	}

	calls := notifier.snapshot()
	if len(calls) != 1 {
		t.Fatalf("expected 1 notify call, got %d", len(calls))
	}
	if calls[0].Severity != DMARCAlertCritical {
		t.Errorf("severity = %q, want critical", calls[0].Severity)
	}
}

func TestEvaluateReport_NilNotifier_StillEmitsEvent(t *testing.T) {
	store := &fakeDMARCStore{rate: rateOf(0.70, 500)} // critical
	emit := &fakeEventEmitter{}
	a := NewDMARCAlerter(store, emit, nil, DMARCAlertConfig{})

	a.EvaluateReport(context.Background(), reportFor("example.com"))

	events := emit.snapshot()
	if len(events) != 1 {
		t.Fatalf("expected 1 event even without notifier, got %d", len(events))
	}
	if events[0].EventType != osprey.EventDMARCFailureAlert {
		t.Errorf("event type = %q, want failure alert", events[0].EventType)
	}
}

func TestEvaluateReport_StoreError_NoEvent(t *testing.T) {
	store := &fakeDMARCStore{err: errors.New("db is wedged")}
	emit := &fakeEventEmitter{}
	notifier := &fakeDMARCNotifier{}
	a := NewDMARCAlerter(store, emit, notifier, DMARCAlertConfig{})

	// Must not panic.
	a.EvaluateReport(context.Background(), reportFor("example.com"))

	if got := len(emit.snapshot()); got != 0 {
		t.Errorf("store-error emitted %d events, want 0", got)
	}
	if got := len(notifier.snapshot()); got != 0 {
		t.Errorf("store-error notified %d times, want 0", got)
	}
}

func TestEvaluateReport_NotifierError_NoPanic(t *testing.T) {
	store := &fakeDMARCStore{rate: rateOf(0.70, 500)} // critical
	emit := &fakeEventEmitter{}
	notifier := &fakeDMARCNotifier{returnErr: errors.New("webhook 500")}
	a := NewDMARCAlerter(store, emit, notifier, DMARCAlertConfig{})

	// Must not panic. Event must still emit (notify fires after).
	a.EvaluateReport(context.Background(), reportFor("example.com"))

	if got := len(emit.snapshot()); got != 1 {
		t.Errorf("expected 1 emitted event despite notify failure, got %d", got)
	}
	if got := len(notifier.snapshot()); got != 1 {
		t.Errorf("expected notifier called once even on error, got %d", got)
	}
}

func TestDMARCAlertConfig_WithDefaults(t *testing.T) {
	cfg := DMARCAlertConfig{}.withDefaults()
	if cfg.WarningFailRate != 0.10 {
		t.Errorf("WarningFailRate = %f, want 0.10", cfg.WarningFailRate)
	}
	if cfg.CriticalFailRate != 0.25 {
		t.Errorf("CriticalFailRate = %f, want 0.25", cfg.CriticalFailRate)
	}
	if cfg.MinRecordCount != 50 {
		t.Errorf("MinRecordCount = %d, want 50", cfg.MinRecordCount)
	}
	if cfg.WindowHours != 168 {
		t.Errorf("WindowHours = %d, want 168", cfg.WindowHours)
	}

	// Non-zero values are preserved.
	cfg2 := DMARCAlertConfig{
		WarningFailRate:  0.05,
		CriticalFailRate: 0.20,
		MinRecordCount:   10,
		WindowHours:      24,
	}.withDefaults()
	if cfg2.WarningFailRate != 0.05 || cfg2.CriticalFailRate != 0.20 ||
		cfg2.MinRecordCount != 10 || cfg2.WindowHours != 24 {
		t.Errorf("non-zero config not preserved: %+v", cfg2)
	}
}
