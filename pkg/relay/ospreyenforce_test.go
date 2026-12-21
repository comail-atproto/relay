// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
)

func policyMutationAt(observedAt time.Time) PolicyMutationPosition {
	return PolicyMutationPosition{ObservedAt: observedAt}
}

func ospreyServer(t *testing.T, labels map[string]int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/entities/labels" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		resp := ospreyLabelsResponse{Labels: make(map[string]ospreyLabelState)}
		for name, status := range labels {
			resp.Labels[name] = ospreyLabelState{Status: status}
		}
		json.NewEncoder(w).Encode(resp)
	}))
}

func TestOspreyEnforcerNotSuspended(t *testing.T) {
	srv := ospreyServer(t, map[string]int{"trusted_sender": 1})
	defer srv.Close()

	e := NewOspreyEnforcer(srv.URL, srv.Client())
	suspended, err := e.CheckSuspended(context.Background(), "did:plc:good")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if suspended {
		t.Error("expected not suspended")
	}
}

func TestOspreyEnforcerAuthoritativePolicyBypassesFreshCacheAndFailsClosed(t *testing.T) {
	var mode atomic.Int32
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		switch mode.Load() {
		case 0:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"labels":{}}`))
		case 1:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"labels":{"auto_suspended":{"status":1}}}`))
		default:
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()

	e := NewOspreyEnforcer(srv.URL, srv.Client())
	did := "did:plc:authoritative"
	if policy, err := e.GetPolicy(context.Background(), did); err != nil || policy.Suspended {
		t.Fatalf("initial policy = %+v err=%v, want clear", policy, err)
	}
	mode.Store(1)
	policy, err := e.GetPolicyAuthoritative(context.Background(), did)
	if err != nil || !policy.Suspended {
		t.Fatalf("authoritative policy = %+v err=%v, want fresh suspension", policy, err)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("Osprey requests = %d, want fresh authoritative query", got)
	}

	mode.Store(2)
	if policy, err := e.GetPolicyAuthoritative(context.Background(), did); err == nil || policy.Suspended {
		t.Fatalf("unavailable authoritative policy = %+v err=%v, want clear default plus error instead of stale cache", policy, err)
	}
}

func TestOspreyEnforcerHealthCancellationDoesNotInterruptSubmission(t *testing.T) {
	healthStarted := make(chan struct{})
	submitStarted := make(chan struct{})
	finishSubmit := make(chan struct{})
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			close(healthStarted)
			<-r.Context().Done()
			return
		}
		close(submitStarted)
		select {
		case <-finishSubmit:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write([]byte(`{"labels":{}}`))
	}))
	defer srv.Close()
	e := NewOspreyEnforcer(srv.URL, srv.Client())
	const did = "did:plc:health"
	healthCtx, cancelHealth := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelHealth()
	healthErr := make(chan error, 1)
	go func() {
		_, err := e.GetPolicyForHealth(healthCtx, did)
		healthErr <- err
	}()
	select {
	case <-healthStarted:
	case <-healthCtx.Done():
		t.Fatal("health lookup never reached Osprey")
	}
	submitErr := make(chan error, 1)
	submitCtx, cancelSubmit := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancelSubmit()
	go func() {
		_, err := e.GetPolicyAuthoritative(submitCtx, did)
		submitErr <- err
	}()
	select {
	case <-submitStarted:
	case <-submitCtx.Done():
		t.Fatal("submission waited for the health lookup")
	}
	cancelHealth()
	if err := <-healthErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("health policy check = %v, want cancellation", err)
	}
	close(finishSubmit)
	if err := <-submitErr; err != nil {
		t.Fatalf("submission policy check: %v", err)
	}
}

func TestOspreyEnforcerProjectsMutationAgainstCompleteCachedPolicy(t *testing.T) {
	e := NewOspreyEnforcer("http://unused.example", nil)
	did := "did:plc:compositepolicy"
	e.cache[did] = &ospreyEntry{
		activeLabels: map[string]struct{}{
			"auto_suspended":         {},
			"domain_spray_suspended": {},
		},
		fetchedAt: time.Now(),
		complete:  true,
	}

	policy, known, accepted, err := e.ApplyPolicyMutation(did, "auto_suspended", false, policyMutationAt(time.Now().Add(time.Second)))
	if err != nil {
		t.Fatalf("ApplyPolicyMutation: %v", err)
	}
	if !accepted {
		t.Fatal("fresh mutation was rejected")
	}
	if !known {
		t.Fatal("projected policy should remain authoritative after a complete cache mutation")
	}
	if policy.Suspended || !policy.DomainSpraySuspended || !PolicyBlocksAccount(policy, relaystore.AccountClassStandard) {
		t.Fatalf("policy = %+v, want remaining domain-spray block", policy)
	}
}

func TestOspreyEnforcerDoesNotClaimCompletePolicyFromMutationOnly(t *testing.T) {
	e := NewOspreyEnforcer("http://unused.example", nil)
	did := "did:plc:mutationonly"
	policy, known, accepted, err := e.ApplyPolicyMutation(did, "auto_suspended", false, policyMutationAt(time.Now()))
	if err != nil {
		t.Fatalf("ApplyPolicyMutation: %v", err)
	}
	if !accepted {
		t.Fatal("mutation without a cached snapshot was rejected")
	}
	if known {
		t.Fatal("mutation-only policy must not be marked authoritative")
	}
	if PolicyBlocksAccount(policy, relaystore.AccountClassStandard) {
		t.Fatalf("policy = %+v, want projected clear value with unknown completeness", policy)
	}
	if cached := e.cache[did]; cached == nil || cached.complete {
		t.Fatalf("mutation-only cache = %+v, want incomplete ordering state that cannot serve the send path", cached)
	}
}

func TestOspreyEnforcerInFlightSnapshotCannotOverwriteNewerMutation(t *testing.T) {
	requestStarted := make(chan struct{})
	releaseResponse := make(chan struct{})
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		request := requests.Add(1)
		if request == 1 {
			close(requestStarted)
			<-releaseResponse
		}
		w.Header().Set("Content-Type", "application/json")
		labels := map[string]ospreyLabelState{}
		if request > 1 {
			labels["auto_suspended"] = ospreyLabelState{Status: 1}
		}
		_ = json.NewEncoder(w).Encode(ospreyLabelsResponse{Labels: labels})
	}))
	defer srv.Close()

	did := "did:plc:inflightmutation"
	e := NewOspreyEnforcer(srv.URL, srv.Client())
	base := time.Now().Add(-time.Hour)
	e.cache[did] = &ospreyEntry{
		activeLabels: map[string]struct{}{},
		fetchedAt:    base,
		mutationAsOf: map[string]PolicyMutationPosition{},
		complete:     true,
	}

	type result struct {
		policy *LabelPolicy
		err    error
	}
	done := make(chan result, 1)
	go func() {
		policy, err := e.GetPolicy(context.Background(), did)
		done <- result{policy: policy, err: err}
	}()

	<-requestStarted
	observedAt := time.Now().UTC()
	if policy, known, accepted, err := e.ApplyPolicyMutation(did, "auto_suspended", true, policyMutationAt(observedAt)); err != nil || !known || !accepted || !policy.Suspended {
		t.Fatalf("mutation projection = known:%v accepted:%v policy:%+v", known, accepted, policy)
	}
	close(releaseResponse)

	got := <-done
	if got.err != nil {
		t.Fatalf("GetPolicy: %v", got.err)
	}
	if got.policy == nil || !got.policy.Suspended {
		t.Fatalf("in-flight stale snapshot erased suspension: %+v", got.policy)
	}
	if cached := policyFromLabels(e.cache[did].activeLabels); !cached.Suspended {
		t.Fatalf("cache lost concurrent suspension: %+v", cached)
	}
}

func TestOspreyEnforcerColdCacheInFlightSnapshotCannotOverwriteNewerMutation(t *testing.T) {
	requestStarted := make(chan struct{})
	releaseResponse := make(chan struct{})
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		request := requests.Add(1)
		if request == 1 {
			close(requestStarted)
			<-releaseResponse
		}
		w.Header().Set("Content-Type", "application/json")
		labels := map[string]ospreyLabelState{}
		if request > 1 {
			labels["auto_suspended"] = ospreyLabelState{Status: 1}
		}
		_ = json.NewEncoder(w).Encode(ospreyLabelsResponse{Labels: labels})
	}))
	defer srv.Close()

	did := "did:plc:coldinflightmutation"
	e := NewOspreyEnforcer(srv.URL, srv.Client())

	type result struct {
		policy *LabelPolicy
		err    error
	}
	done := make(chan result, 1)
	go func() {
		policy, err := e.GetPolicy(context.Background(), did)
		done <- result{policy: policy, err: err}
	}()

	<-requestStarted
	if policy, known, accepted, err := e.ApplyPolicyMutation(did, "auto_suspended", true, policyMutationAt(time.Now().UTC())); err != nil || known || !accepted || !policy.Suspended {
		t.Fatalf("cold-cache mutation projection = known:%v accepted:%v policy:%+v", known, accepted, policy)
	}
	close(releaseResponse)

	got := <-done
	if got.err != nil {
		t.Fatalf("GetPolicy: %v", got.err)
	}
	if got.policy == nil || !got.policy.Suspended {
		t.Fatalf("in-flight cold-cache snapshot erased suspension: %+v", got.policy)
	}
	if cached := policyFromLabels(e.cache[did].activeLabels); !cached.Suspended {
		t.Fatalf("cache lost concurrent cold-cache suspension: %+v", cached)
	}
}

func TestOspreyEnforcerCleanupBetweenQueryAndMutationPreservesGeneration(t *testing.T) {
	requestStarted := make(chan struct{})
	releaseResponse := make(chan struct{})
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		request := requests.Add(1)
		if request == 1 {
			close(requestStarted)
			<-releaseResponse
		}
		w.Header().Set("Content-Type", "application/json")
		labels := map[string]ospreyLabelState{}
		if request > 1 {
			labels["auto_suspended"] = ospreyLabelState{Status: 1}
		}
		_ = json.NewEncoder(w).Encode(ospreyLabelsResponse{Labels: labels})
	}))
	defer srv.Close()

	did := "did:plc:cleanupinflightmutation"
	e := NewOspreyEnforcer(srv.URL, srv.Client())
	e.ttl = 10 * time.Millisecond
	e.cache[did] = &ospreyEntry{
		activeLabels: map[string]struct{}{},
		fetchedAt:    time.Now().Add(-time.Hour),
		mutationAsOf: map[string]PolicyMutationPosition{},
		complete:     true,
		revision:     7,
	}

	type result struct {
		policy *LabelPolicy
		err    error
	}
	done := make(chan result, 1)
	go func() {
		policy, err := e.GetPolicy(context.Background(), did)
		done <- result{policy: policy, err: err}
	}()

	<-requestStarted
	if removed := e.CleanExpired(); removed != 1 {
		t.Fatalf("CleanExpired removed %d entries, want 1", removed)
	}
	if policy, known, accepted, err := e.ApplyPolicyMutation(did, "auto_suspended", true, policyMutationAt(time.Now().UTC())); err != nil || known || !accepted || !policy.Suspended {
		t.Fatalf("post-cleanup mutation projection = known:%v accepted:%v policy:%+v err:%v", known, accepted, policy, err)
	}
	close(releaseResponse)

	got := <-done
	if got.err != nil {
		t.Fatalf("GetPolicy: %v", got.err)
	}
	if got.policy == nil || !got.policy.Suspended {
		t.Fatalf("in-flight pre-cleanup response erased suspension: %+v", got.policy)
	}
	if cached := policyFromLabels(e.cache[did].activeLabels); !cached.Suspended {
		t.Fatalf("cache lost post-cleanup suspension: %+v", cached)
	}
}

func TestOspreyEnforcerInFlightSnapshotSupersedesOlderMutation(t *testing.T) {
	requestStarted := make(chan struct{})
	releaseResponse := make(chan struct{})
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 1 {
			close(requestStarted)
			<-releaseResponse
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ospreyLabelsResponse{Labels: map[string]ospreyLabelState{
			"auto_suspended": {Status: 1},
		}})
	}))
	defer srv.Close()

	did := "did:plc:inflightsnapshotnewer"
	e := NewOspreyEnforcer(srv.URL, srv.Client())
	base := time.Now().Add(-time.Hour)
	e.cache[did] = &ospreyEntry{
		activeLabels: map[string]struct{}{"auto_suspended": {}},
		fetchedAt:    base,
		mutationAsOf: map[string]PolicyMutationPosition{},
		complete:     true,
	}

	done := make(chan error, 1)
	go func() {
		policy, err := e.GetPolicy(context.Background(), did)
		if err == nil && (policy == nil || !policy.Suspended) {
			err = errors.New("newer authoritative snapshot lost its suspension")
		}
		done <- err
	}()

	<-requestStarted
	if policy, known, accepted, err := e.ApplyPolicyMutation(did, "auto_suspended", false, policyMutationAt(base.Add(time.Minute))); err != nil || !known || !accepted || policy.Suspended {
		t.Fatalf("delayed mutation projection = known:%v accepted:%v policy:%+v", known, accepted, policy)
	}
	close(releaseResponse)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if cached := policyFromLabels(e.cache[did].activeLabels); !cached.Suspended {
		t.Fatalf("cache retained mutation older than the authoritative query: %+v", cached)
	}
}

func TestOspreyEnforcerDelayedKafkaMutationForcesAuthoritativeRevalidation(t *testing.T) {
	var suspended atomic.Bool
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		labels := map[string]ospreyLabelState{}
		if suspended.Load() {
			labels["auto_suspended"] = ospreyLabelState{Status: 1}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(ospreyLabelsResponse{Labels: labels})
	}))
	defer srv.Close()

	did := "did:plc:delayedreplay"
	e := NewOspreyEnforcer(srv.URL, srv.Client())
	if policy, err := e.GetPolicy(context.Background(), did); err != nil || policy.Suspended {
		t.Fatalf("initial policy = %+v err=%v, want clear", policy, err)
	}

	// The producer timestamp predates the completed query, but the mutation
	// reaches this consumer only after Osprey has applied the suspension.
	suspended.Store(true)
	position := PolicyMutationPosition{
		ObservedAt: time.Now().Add(-time.Hour), HasKafkaOrder: true, KafkaOffset: 42, ActionID: 7,
	}
	if policy, known, accepted, err := e.ApplyPolicyMutation(did, "auto_suspended", true, position); err != nil || !accepted || !known || !policy.Suspended {
		t.Fatalf("delayed projection = known:%v accepted:%v policy:%+v", known, accepted, policy)
	}
	policy, err := e.GetPolicy(context.Background(), did)
	if err != nil || policy == nil || !policy.Suspended {
		t.Fatalf("revalidated policy = %+v err=%v, want authoritative suspension", policy, err)
	}
	if got := requests.Load(); got != 2 {
		t.Fatalf("Osprey requests = %d, want delayed event to invalidate the prior clear snapshot", got)
	}
}

func TestNilOspreyEnforcerIsDisabledInsteadOfPanicking(t *testing.T) {
	var e *OspreyEnforcer
	policy, err := e.GetPolicy(context.Background(), "did:plc:optional")
	if err != nil {
		t.Fatalf("GetPolicy on disabled enforcer: %v", err)
	}
	if policy == nil || PolicyBlocksAccount(policy, relaystore.AccountClassStandard) {
		t.Fatalf("disabled enforcer policy = %+v, want clear default", policy)
	}
}

func TestOspreyMutationWatermarkSurvivesSnapshot(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/osprey-cache.json"
	did := "did:plc:persistedwatermark"
	observedAt := time.Now().Add(-time.Minute).UTC()
	e1 := NewOspreyEnforcer("http://unused.example", nil)
	e1.SetSnapshotPath(path)
	e1.cache[did] = &ospreyEntry{
		activeLabels: map[string]struct{}{"auto_suspended": {}},
		fetchedAt:    observedAt.Add(-time.Minute),
		mutationAsOf: map[string]PolicyMutationPosition{"auto_suspended": policyMutationAt(observedAt)}, complete: true,
	}
	if err := e1.Snapshot(); err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	e2 := NewOspreyEnforcer("http://unused.example", nil)
	e2.SetSnapshotPath(path)
	if _, err := e2.LoadSnapshot(); err != nil {
		t.Fatalf("LoadSnapshot: %v", err)
	}
	policy, known, accepted, err := e2.ApplyPolicyMutation(did, "auto_suspended", false, policyMutationAt(observedAt.Add(-time.Second)))
	if err != nil {
		t.Fatalf("ApplyPolicyMutation: %v", err)
	}
	if !known || accepted || !policy.Suspended {
		t.Fatalf("known=%v accepted=%v policy=%+v, want stale clear rejected after restart", known, accepted, policy)
	}
}

func TestOspreyMutationIdentitySurvivesSnapshot(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/osprey-cache.json"
	did := "did:plc:persistedidentity"
	observedAt := time.Now().Add(-time.Minute).UTC()
	e1 := NewOspreyEnforcer("http://unused.example", nil)
	e1.SetSnapshotPath(path)
	e1.cache[did] = &ospreyEntry{
		activeLabels: map[string]struct{}{},
		fetchedAt:    observedAt.Add(-time.Minute),
		mutationAsOf: map[string]PolicyMutationPosition{
			"auto_suspended": {ObservedAt: observedAt, HasKafkaOrder: true, ActionID: 2, KafkaOffset: 20},
		},
		complete: true,
	}
	if err := e1.Snapshot(); err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	e2 := NewOspreyEnforcer("http://unused.example", nil)
	e2.SetSnapshotPath(path)
	if _, err := e2.LoadSnapshot(); err != nil {
		t.Fatalf("LoadSnapshot: %v", err)
	}
	policy, known, accepted, err := e2.ApplyPolicyMutation(did, "auto_suspended", true, PolicyMutationPosition{
		ObservedAt: observedAt, HasKafkaOrder: true, ActionID: 1, KafkaOffset: 10,
	})
	if err != nil {
		t.Fatalf("ApplyPolicyMutation: %v", err)
	}
	if !known || accepted || policy.Suspended {
		t.Fatalf("known=%v accepted=%v policy=%+v, want older same-timestamp suspension rejected after restart", known, accepted, policy)
	}
}

func TestOspreyEnforcerAcceptsDifferentLabelsAtSameEventTimestamp(t *testing.T) {
	e := NewOspreyEnforcer("http://unused.example", nil)
	did := "did:plc:sametime"
	base := time.Now().Add(-time.Minute)
	e.cache[did] = &ospreyEntry{
		activeLabels: map[string]struct{}{}, fetchedAt: base, complete: true,
	}
	observedAt := base.Add(time.Second)
	if _, _, accepted, err := e.ApplyPolicyMutation(did, "auto_suspended", true, PolicyMutationPosition{ObservedAt: observedAt, HasKafkaOrder: true, ActionID: 1, KafkaOffset: 10}); err != nil || !accepted {
		t.Fatal("first label mutation rejected")
	}
	policy, known, accepted, err := e.ApplyPolicyMutation(did, "domain_spray_suspended", true, PolicyMutationPosition{ObservedAt: observedAt, HasKafkaOrder: true, ActionID: 1, KafkaOffset: 10, MutationIndex: 1})
	if err != nil {
		t.Fatalf("ApplyPolicyMutation: %v", err)
	}
	if !known || !accepted || !policy.Suspended || !policy.DomainSpraySuspended {
		t.Fatalf("known=%v accepted=%v policy=%+v, want both same-event labels", known, accepted, policy)
	}
}

func TestOspreyEnforcerAppliesOppositeSameLabelTransitionsAtSameTimestamp(t *testing.T) {
	e := NewOspreyEnforcer("http://unused.example", nil)
	did := "did:plc:sametimetransitions"
	base := time.Now().Add(-time.Minute)
	e.cache[did] = &ospreyEntry{
		activeLabels: map[string]struct{}{}, fetchedAt: base, complete: true,
	}
	observedAt := base.Add(time.Second)
	if policy, known, accepted, err := e.ApplyPolicyMutation(did, "auto_suspended", true, PolicyMutationPosition{ObservedAt: observedAt, HasKafkaOrder: true, ActionID: 100, KafkaOffset: 10}); err != nil || !known || !accepted || !policy.Suspended {
		t.Fatalf("suspension = known:%v accepted:%v policy:%+v", known, accepted, policy)
	}
	policy, known, accepted, err := e.ApplyPolicyMutation(did, "auto_suspended", false, PolicyMutationPosition{ObservedAt: observedAt, HasKafkaOrder: true, ActionID: 1, KafkaOffset: 20})
	if err != nil {
		t.Fatalf("ApplyPolicyMutation: %v", err)
	}
	if !known || !accepted || policy.Suspended {
		t.Fatalf("same-timestamp clear = known:%v accepted:%v policy:%+v, want clear applied", known, accepted, policy)
	}
	policy, known, accepted, err = e.ApplyPolicyMutation(did, "auto_suspended", true, PolicyMutationPosition{ObservedAt: observedAt, HasKafkaOrder: true, ActionID: 100, KafkaOffset: 10})
	if err != nil {
		t.Fatalf("ApplyPolicyMutation: %v", err)
	}
	if !known || accepted || policy.Suspended {
		t.Fatalf("older same-timestamp replay = known:%v accepted:%v policy:%+v, want rejected without restoring suspension", known, accepted, policy)
	}
}

func TestOspreyEnforcerSuspended(t *testing.T) {
	srv := ospreyServer(t, map[string]int{"auto_suspended": 1, "high_bouncer": 1})
	defer srv.Close()

	e := NewOspreyEnforcer(srv.URL, srv.Client())
	suspended, err := e.CheckSuspended(context.Background(), "did:plc:bad")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !suspended {
		t.Error("expected suspended")
	}
}

func TestOspreyEnforcerSuspendedStatusZeroNotBlocked(t *testing.T) {
	// status=0 means the label is not active — should NOT block.
	srv := ospreyServer(t, map[string]int{"auto_suspended": 0})
	defer srv.Close()

	e := NewOspreyEnforcer(srv.URL, srv.Client())
	suspended, err := e.CheckSuspended(context.Background(), "did:plc:test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if suspended {
		t.Error("status=0 should not count as suspended")
	}
}

func TestOspreyEnforcerCacheHit(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		json.NewEncoder(w).Encode(ospreyLabelsResponse{
			Labels: map[string]ospreyLabelState{"auto_suspended": {Status: 1}},
		})
	}))
	defer srv.Close()

	e := NewOspreyEnforcer(srv.URL, srv.Client())

	for i := 0; i < 3; i++ {
		suspended, err := e.CheckSuspended(context.Background(), "did:plc:test")
		if err != nil {
			t.Fatalf("call %d: unexpected error: %v", i, err)
		}
		if !suspended {
			t.Errorf("call %d: expected suspended", i)
		}
	}

	if calls != 1 {
		t.Errorf("expected 1 HTTP call (cache hit), got %d", calls)
	}
}

func TestOspreyEnforcerCacheExpiry(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		json.NewEncoder(w).Encode(ospreyLabelsResponse{Labels: map[string]ospreyLabelState{}})
	}))
	defer srv.Close()

	e := NewOspreyEnforcer(srv.URL, srv.Client())
	e.ttl = 10 * time.Millisecond

	e.CheckSuspended(context.Background(), "did:plc:test")
	time.Sleep(20 * time.Millisecond)
	e.CheckSuspended(context.Background(), "did:plc:test")

	if calls != 2 {
		t.Errorf("expected 2 HTTP calls after TTL expiry, got %d", calls)
	}
}

func TestOspreyEnforcerUnreachableNoCache(t *testing.T) {
	// Opt into the legacy fail-open behavior. Default is fail-closed
	// (#215); see TestEnforcer_ColdCacheFailClosedByDefault for that
	// path. This test pins the opt-in escape hatch.
	e := NewOspreyEnforcer("http://127.0.0.1:1", &http.Client{Timeout: 50 * time.Millisecond})
	e.SetFailClosedOnColdCache(false)
	suspended, err := e.CheckSuspended(context.Background(), "did:plc:new")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if suspended {
		t.Error("fail-open expected when no cache and Osprey unreachable")
	}
}

func TestOspreyEnforcerUnreachableServesStaleCache(t *testing.T) {
	// Prime the cache with a suspended result, then take the server offline.
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		json.NewEncoder(w).Encode(ospreyLabelsResponse{
			Labels: map[string]ospreyLabelState{"auto_suspended": {Status: 1}},
		})
	}))

	e := NewOspreyEnforcer(srv.URL, srv.Client())
	e.ttl = 10 * time.Millisecond

	// Prime cache.
	suspended, _ := e.CheckSuspended(context.Background(), "did:plc:bad")
	if !suspended {
		t.Fatal("expected suspended from initial check")
	}

	// Let TTL expire, then close server.
	time.Sleep(20 * time.Millisecond)
	srv.Close()

	// Osprey is now unreachable — must serve stale (suspended) cache.
	suspended, err := e.CheckSuspended(context.Background(), "did:plc:bad")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !suspended {
		t.Error("fail-stale: expected suspended from stale cache when Osprey unreachable")
	}
}

func TestOspreyEnforcerUnreachableAllowsWhenPreviouslyClean(t *testing.T) {
	// Cache entry says "not suspended" → should keep allowing even when unreachable.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(ospreyLabelsResponse{Labels: map[string]ospreyLabelState{}})
	}))

	e := NewOspreyEnforcer(srv.URL, srv.Client())
	e.ttl = 10 * time.Millisecond

	e.CheckSuspended(context.Background(), "did:plc:good")
	time.Sleep(20 * time.Millisecond)
	srv.Close()

	suspended, err := e.CheckSuspended(context.Background(), "did:plc:good")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if suspended {
		t.Error("should remain allowed when stale cache says not suspended")
	}
}

func TestOspreyEnforcerMalformedResponseNoCacheFailsOpen(t *testing.T) {
	// Opt-in fail-open path. Default is fail-closed (#215); this
	// test pins the legacy behavior available via opt-in only.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("not json {{{"))
	}))
	defer srv.Close()

	e := NewOspreyEnforcer(srv.URL, srv.Client())
	e.SetFailClosedOnColdCache(false)
	suspended, err := e.CheckSuspended(context.Background(), "did:plc:test")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if suspended {
		t.Error("malformed response with no cache should fail-open")
	}
}

func TestOspreyEnforcerMalformedResponsePreservesStaleSuspension(t *testing.T) {
	// A previously-suspended DID must stay suspended even if Osprey sends garbage.
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			json.NewEncoder(w).Encode(ospreyLabelsResponse{
				Labels: map[string]ospreyLabelState{"auto_suspended": {Status: 1}},
			})
		} else {
			w.Write([]byte("not json {{{"))
		}
	}))
	defer srv.Close()

	e := NewOspreyEnforcer(srv.URL, srv.Client())
	e.ttl = 10 * time.Millisecond

	// Prime cache with suspended.
	suspended, _ := e.CheckSuspended(context.Background(), "did:plc:bad")
	if !suspended {
		t.Fatal("expected suspended from initial check")
	}

	// Let TTL expire, then next call gets malformed response.
	time.Sleep(20 * time.Millisecond)
	suspended, err := e.CheckSuspended(context.Background(), "did:plc:bad")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !suspended {
		t.Error("malformed response should preserve stale suspended cache, not overwrite with false")
	}
}

func TestOspreyEnforcerNotFoundFailsOpen(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer srv.Close()

	e := NewOspreyEnforcer(srv.URL, srv.Client())
	suspended, err := e.CheckSuspended(context.Background(), "did:plc:unknown")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if suspended {
		t.Error("404 from Osprey should fail-open")
	}
}

func TestOspreyEnforcerServerErrorTriggersFailStale(t *testing.T) {
	// First prime cache with suspended, then return 500.
	// Fail-stale should serve the stale "suspended" result, not fail-open.
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			json.NewEncoder(w).Encode(ospreyLabelsResponse{
				Labels: map[string]ospreyLabelState{"auto_suspended": {Status: 1}},
			})
		} else {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	e := NewOspreyEnforcer(srv.URL, srv.Client())
	e.ttl = 10 * time.Millisecond

	// Prime cache.
	suspended, _ := e.CheckSuspended(context.Background(), "did:plc:bad")
	if !suspended {
		t.Fatal("expected suspended from initial check")
	}

	// Let TTL expire, then next call gets 500.
	time.Sleep(20 * time.Millisecond)
	suspended, err := e.CheckSuspended(context.Background(), "did:plc:bad")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !suspended {
		t.Error("500 should trigger fail-stale, serving cached suspended=true")
	}
}

// TestOspreyEnforcerServerErrorNoCacheFailsOpen is the opt-in fail-
// open variant — default is fail-closed (#215). The opt-in pin is
// here so a future contributor can find it next to the security
// behavior it legacy-overrides.
func TestOspreyEnforcerServerErrorNoCacheFailsOpen(t *testing.T) {
	// 500 with no prior cache should fail-open (allow).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	e := NewOspreyEnforcer(srv.URL, srv.Client())
	e.SetFailClosedOnColdCache(false)
	suspended, err := e.CheckSuspended(context.Background(), "did:plc:new")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if suspended {
		t.Error("500 with no cache should fail-open")
	}
}

// TestOspreyEnforcerSingleflightCoalesces asserts the PR #77 contract: when
// N goroutines all query the same cold-cache DID simultaneously, the enforcer
// collapses them into exactly one upstream HTTP call. Without singleflight
// (or if a future refactor removes it) this test will see N calls and fail.
func TestOspreyEnforcerSingleflightCoalesces(t *testing.T) {
	var calls atomic.Int32
	// Hold the handler so concurrent callers pile up in the singleflight
	// slot instead of arriving serially.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		time.Sleep(50 * time.Millisecond)
		json.NewEncoder(w).Encode(ospreyLabelsResponse{Labels: map[string]ospreyLabelState{}})
	}))
	defer srv.Close()

	e := NewOspreyEnforcer(srv.URL, srv.Client())

	const N = 50
	var wg sync.WaitGroup
	wg.Add(N)
	for i := 0; i < N; i++ {
		go func() {
			defer wg.Done()
			// Ignore the result — we're asserting on the upstream call count.
			_, _ = e.CheckSuspended(context.Background(), "did:plc:same")
		}()
	}
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Errorf("expected 1 upstream HTTP call (singleflight coalesce), got %d", got)
	}
}

func TestOspreyEnforcerConcurrentSafety(t *testing.T) {
	srv := ospreyServer(t, map[string]int{"auto_suspended": 1})
	defer srv.Close()

	e := NewOspreyEnforcer(srv.URL, srv.Client())

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.CheckSuspended(context.Background(), "did:plc:concurrent")
		}()
	}
	wg.Wait()
}

func TestOspreyEnforcerCleanExpired(t *testing.T) {
	e := NewOspreyEnforcer("http://localhost", nil)
	e.ttl = 10 * time.Millisecond

	// Manually insert a stale entry.
	e.mu.Lock()
	e.cache["did:plc:stale"] = &ospreyEntry{
		activeLabels: map[string]struct{}{},
		fetchedAt:    time.Now().Add(-1 * time.Hour),
	}
	e.cache["did:plc:fresh"] = &ospreyEntry{
		activeLabels: map[string]struct{}{},
		fetchedAt:    time.Now(),
	}
	e.mu.Unlock()

	removed := e.CleanExpired()
	if removed != 1 {
		t.Errorf("expected 1 removed, got %d", removed)
	}

	e.mu.RLock()
	staleEntry := e.cache["did:plc:stale"]
	_, freshPresent := e.cache["did:plc:fresh"]
	e.mu.RUnlock()

	if staleEntry == nil || staleEntry.complete || !staleEntry.fetchedAt.IsZero() {
		t.Fatalf("stale entry = %+v, want an incomplete generation tombstone", staleEntry)
	}
	if !freshPresent {
		t.Error("fresh entry should remain")
	}
}

func TestOspreyEnforcerReachable(t *testing.T) {
	e := NewOspreyEnforcer("http://localhost", nil)

	// No cache — should be "not unreachable" (returns true for empty cache).
	if !e.Reachable() {
		t.Error("expected reachable=true when no cache entries")
	}

	// Insert a stale entry — should return false.
	e.mu.Lock()
	e.cache["did:plc:test"] = &ospreyEntry{fetchedAt: time.Now().Add(-1 * time.Hour)}
	e.mu.Unlock()

	if e.Reachable() {
		t.Error("expected reachable=false with only stale cache entry")
	}

	// Insert a fresh entry — should return true.
	e.mu.Lock()
	e.cache["did:plc:fresh"] = &ospreyEntry{fetchedAt: time.Now()}
	e.mu.Unlock()

	if !e.Reachable() {
		t.Error("expected reachable=true with fresh cache entry")
	}
}

// --- policyFromLabels: pure label→policy mapping ---

func TestPolicyFromLabels_NilReturnsDefault(t *testing.T) {
	p := policyFromLabels(nil)
	if p.Suspended {
		t.Error("default policy must not be suspended")
	}
	if p.SkipWarming {
		t.Error("default policy must not skip warming")
	}
	if p.HourlyLimitMultiplier != 1.0 {
		t.Errorf("default multiplier = %v, want 1.0", p.HourlyLimitMultiplier)
	}
}

func TestPolicyFromLabels_EmptyReturnsDefault(t *testing.T) {
	p := policyFromLabels(map[string]struct{}{})
	if p.Suspended || p.SkipWarming || p.HourlyLimitMultiplier != 1.0 {
		t.Errorf("empty labels must yield default policy, got %+v", p)
	}
}

func TestPolicyFromLabels_AutoSuspendedRejects(t *testing.T) {
	p := policyFromLabels(map[string]struct{}{"auto_suspended": {}})
	if !p.Suspended {
		t.Error("auto_suspended must set Suspended=true")
	}
	if p.SuspendReason == "" {
		t.Error("SuspendReason must be populated for operator logs")
	}
}

func TestPolicyFromLabels_DomainSpraySuspensionIsPrecise(t *testing.T) {
	p := policyFromLabels(map[string]struct{}{"domain_spray_suspended": {}})
	if p.Suspended {
		t.Error("domain_spray_suspended must not be collapsed into generic auto suspension")
	}
	if !p.DomainSpraySuspended {
		t.Error("domain_spray_suspended must set DomainSpraySuspended")
	}
	if p.SuspendReason == "" {
		t.Error("domain spray policy must provide an operator-facing reason")
	}
}

func TestPolicyFromLabels_ContentSprayOnlyExemptsEnterprise(t *testing.T) {
	for _, class := range []string{"", relaystore.AccountClassStandard, "unknown", relaystore.AccountClassEnterprise} {
		t.Run(class, func(t *testing.T) {
			p := policyFromLabels(map[string]struct{}{"content_spray_extreme": {}})
			if got, want := PolicyBlocksAccount(p, class), class != relaystore.AccountClassEnterprise; got != want {
				t.Errorf("PolicyBlocksAccount = %v, want %v; policy=%+v", got, want, p)
			}
			if p.Suspended || !p.ContentSpraySuspended || p.SuspendReason == "" {
				t.Errorf("content spray must have a distinct block and operator reason: %+v", p)
			}
		})
	}
	p := policyFromLabels(map[string]struct{}{"content_spray_extreme": {}, "auto_suspended": {}})
	if !PolicyBlocksAccount(p, relaystore.AccountClassEnterprise) {
		t.Fatal("enterprise exemption bypassed generic suspension")
	}
}

func TestPolicyFromLabels_ComplaintDoesNotBlockBuilders(t *testing.T) {
	p := policyFromLabels(map[string]struct{}{"complaint_received": {}})
	if !p.ComplaintReceived {
		t.Fatal("complaint label must be represented in the Inbox policy")
	}
	for _, class := range []string{relaystore.AccountClassStandard, relaystore.AccountClassEnterprise} {
		if PolicyBlocksAccount(p, class) {
			t.Errorf("complaint blocked Builders class %q: %+v", class, p)
		}
	}
}

func TestPolicyFromLabels_HighlyTrustedSkipsWarming(t *testing.T) {
	p := policyFromLabels(map[string]struct{}{"highly_trusted": {}})
	if !p.SkipWarming {
		t.Error("highly_trusted must set SkipWarming=true")
	}
	if p.Suspended {
		t.Error("highly_trusted on its own must not suspend")
	}
	if p.HourlyLimitMultiplier != 1.0 {
		t.Errorf("highly_trusted should not scale limit, got %v", p.HourlyLimitMultiplier)
	}
}

func TestPolicyFromLabels_BurstWarmingHalvesLimit(t *testing.T) {
	p := policyFromLabels(map[string]struct{}{"burst_warming": {}})
	if p.HourlyLimitMultiplier != 0.5 {
		t.Errorf("burst_warming should multiply by 0.5, got %v", p.HourlyLimitMultiplier)
	}
}

func TestPolicyFromLabels_BurstEstablishedIsObservational(t *testing.T) {
	// burst_established records the burst pattern for the ops UI but does
	// not currently alter sending behavior (established senders doing
	// campaigns are expected to burst).
	p := policyFromLabels(map[string]struct{}{"burst_established": {}})
	if p.Suspended || p.SkipWarming || p.HourlyLimitMultiplier != 1.0 {
		t.Errorf("burst_established should be no-op in policy, got %+v", p)
	}
}

func TestPolicyFromLabels_MultipleLabelsCompose(t *testing.T) {
	// Highly-trusted + burst_warming: the throttle still applies even
	// though the sender is otherwise trusted — a sudden burst from a
	// trusted account is more suspicious than from a new one.
	p := policyFromLabels(map[string]struct{}{
		"highly_trusted": {},
		"burst_warming":  {},
	})
	if !p.SkipWarming {
		t.Error("highly_trusted should still set SkipWarming")
	}
	if p.HourlyLimitMultiplier != 0.5 {
		t.Errorf("burst_warming should still halve limit; got %v", p.HourlyLimitMultiplier)
	}
}

func TestPolicyFromLabels_AutoSuspendedTakesPrecedence(t *testing.T) {
	// A suspended sender's other labels are moot — rejecting the session
	// is the authoritative outcome.
	p := policyFromLabels(map[string]struct{}{
		"auto_suspended": {},
		"highly_trusted": {},
	})
	if !p.Suspended {
		t.Error("auto_suspended must override other labels")
	}
}

func TestPolicyFromLabels_UnknownLabelsIgnored(t *testing.T) {
	// Defensive: Osprey rules will accrue new labels over time. Unknown
	// labels must not break policy derivation — they're just ignored.
	p := policyFromLabels(map[string]struct{}{
		"unknown_label_1":                          {},
		"another_unknown_future_label_from_osprey": {},
	})
	if p.Suspended || p.SkipWarming || p.HourlyLimitMultiplier != 1.0 {
		t.Errorf("unknown labels must not affect policy, got %+v", p)
	}
}

func TestPolicyFromLabels_ShadowLabelsDoNotAffectPolicy(t *testing.T) {
	// Rule authors can emit shadow:<label> for a bake-in period to
	// observe verdicts without changing send behavior. Those must not
	// reach policy derivation. Without this guarantee, promoting a
	// rule out of shadow would feel unsafe.
	cases := []string{
		"shadow:auto_suspended",
		"shadow:highly_trusted",
		"shadow:burst_warming",
	}
	for _, lbl := range cases {
		t.Run(lbl, func(t *testing.T) {
			p := policyFromLabels(map[string]struct{}{lbl: {}})
			if p.Suspended || p.SkipWarming || p.HourlyLimitMultiplier != 1.0 {
				t.Errorf("shadow label %q must not affect policy, got %+v", lbl, p)
			}
		})
	}
}

func TestIsShadowLabel(t *testing.T) {
	cases := []struct {
		label string
		want  bool
	}{
		{"shadow:auto_suspended", true},
		{"shadow:anything", true},
		{"auto_suspended", false},
		{"highly_trusted", false},
		{"", false},
		{"shadow", false},           // missing colon
		{"shadow_suspended", false}, // underscore, not prefix
	}
	for _, tc := range cases {
		if got := IsShadowLabel(tc.label); got != tc.want {
			t.Errorf("IsShadowLabel(%q) = %v, want %v", tc.label, got, tc.want)
		}
	}
}

// --- fail-stale max age ---------------------------------

// TestOspreyEnforcerFailStaleRespectsMaxAge pins the #434 fix: when
// Osprey is unreachable AND the cached entry is older than maxStaleAge,
// the enforcer falls through to the cold-cache path (default: fail-closed)
// rather than serving the stale cache indefinitely.
func TestOspreyEnforcerFailStaleRespectsMaxAge(t *testing.T) {
	// Prime cache with a "not suspended" result, then take server offline.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(ospreyLabelsResponse{Labels: map[string]ospreyLabelState{}})
	}))

	e := NewOspreyEnforcer(srv.URL, srv.Client())
	e.ttl = 1 * time.Millisecond            // expire fast so fail-stale path kicks in
	e.SetMaxStaleAge(20 * time.Millisecond) // tight bound so we can age out in test
	// failClosedOnColdCache defaults to true.

	// Prime: cache says "not suspended" for did:plc:cleanguy.
	if _, err := e.CheckSuspended(context.Background(), "did:plc:cleanguy"); err != nil {
		t.Fatalf("prime: %v", err)
	}

	// Let ttl + maxStaleAge expire, then close server.
	time.Sleep(50 * time.Millisecond)
	srv.Close()

	// Osprey unreachable AND cache > maxStaleAge → cold-cache path,
	// which is fail-closed by default. GetPolicy must return
	// ErrOspreyColdCache (translated by the caller to 451 SMTP).
	_, err := e.GetPolicy(context.Background(), "did:plc:cleanguy")
	if !errors.Is(err, ErrOspreyColdCache) {
		t.Fatalf("want ErrOspreyColdCache when cache exceeds maxStaleAge during outage, got err=%v", err)
	}
}

// TestOspreyEnforcerFailStaleWithinMaxAgeServesCache pins the inverse:
// while the cache age is within maxStaleAge, the existing fail-stale
// behavior is preserved (serves the cached labels).
func TestOspreyEnforcerFailStaleWithinMaxAgeServesCache(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(ospreyLabelsResponse{
			Labels: map[string]ospreyLabelState{"auto_suspended": {Status: 1}},
		})
	}))

	e := NewOspreyEnforcer(srv.URL, srv.Client())
	e.ttl = 1 * time.Millisecond
	e.SetMaxStaleAge(1 * time.Hour) // generous — cache will stay within bound

	// Prime: cache says "suspended" for did:plc:bad.
	suspended, err := e.CheckSuspended(context.Background(), "did:plc:bad")
	if err != nil || !suspended {
		t.Fatalf("prime: suspended=%v err=%v", suspended, err)
	}

	// Let ttl expire (but NOT maxStaleAge), then close server.
	time.Sleep(10 * time.Millisecond)
	srv.Close()

	// Osprey unreachable, cache age << maxStaleAge → serve stale.
	suspended, err = e.CheckSuspended(context.Background(), "did:plc:bad")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !suspended {
		t.Error("want suspended from stale cache (age < maxStaleAge)")
	}
}

// TestOspreyEnforcerMaxStaleAgeZeroPreservesLegacyBehavior pins that
// SetMaxStaleAge(0) disables the cap (legacy unlimited fail-stale).
func TestOspreyEnforcerMaxStaleAgeZeroPreservesLegacyBehavior(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(ospreyLabelsResponse{
			Labels: map[string]ospreyLabelState{"auto_suspended": {Status: 1}},
		})
	}))

	e := NewOspreyEnforcer(srv.URL, srv.Client())
	e.ttl = 1 * time.Millisecond
	e.SetMaxStaleAge(0) // disable cap

	if _, err := e.CheckSuspended(context.Background(), "did:plc:legacy"); err != nil {
		t.Fatalf("prime: %v", err)
	}

	time.Sleep(50 * time.Millisecond) // would exceed default 1h trivially but cap is off
	srv.Close()

	suspended, err := e.CheckSuspended(context.Background(), "did:plc:legacy")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !suspended {
		t.Error("legacy fail-stale (maxStaleAge=0) must serve stale forever")
	}
}
