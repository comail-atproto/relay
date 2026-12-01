// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Sentinel alert-delivery integration smoke. Exercises the production wiring
// path — JSON config → buildSentinelEngine → PersistFires → admin
// handler — that the per-package unit tests in
// internal/sentinel/webhook_test.go skip over (they construct the
// engine and dispatcher directly with a non-guarded http.Client).
//
// What this test catches that the unit tests don't:
//
//   - The SentinelConfig JSON fields (alertWebhookURL, alertMentionUser,
//     alertMaxAttempts) actually round-trip through json.Unmarshal into
//     the struct.
//   - buildSentinelEngine wires the parsed fields onto sentinel.Config
//     without dropping any.
//   - sentinel.New constructs the dispatcher with the *production*
//     ssrfguard-backed HTTP client (not the relaxed test client). The
//     test asserts the SSRF guard fires against a loopback receiver —
//     a positive proof that the security guarantee is on the path.
//   - The admin handler's response includes the new delivery fields in
//     the JSON shape operators will consume.
//
// Note: this test deliberately uses a loopback httptest receiver so
// the production ssrfguard.NewClient (which rejects 127.0.0.0/8) is
// exercised. A real Matrix bridge URL would resolve to a public or
// Tailscale CGNAT-but-explicitly-allowed address — out of scope for
// a pre-merge smoke. Post-merge verification on atmos-relay
// (`probe /admin/sentinel/alerts`) closes the loop on the
// happy-path delivery against a real bridge.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sentinel"

	"github.com/prometheus/client_golang/prometheus"
)

func TestPhase2PRB_ConfigToWebhookToAdminEndpoint(t *testing.T) {
	// 1. Stand up a capture receiver on loopback. The production
	//    ssrfguard client MUST refuse to dial here — if a hit lands,
	//    the wiring lost ssrfguard somewhere upstream of the
	//    dispatcher (CRITICAL regression).
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// 2. Parse a JSON config blob that exercises every new field. This
	//    is the same json.Unmarshal path loadConfig() runs against the
	//    on-disk config — so a typo on a JSON tag in cmd/relay/config.go
	//    surfaces here.
	rawConfig := []byte(`{
		"enabled": true,
		"tickIntervalSeconds": 60,
		"tickBudgetSeconds": 30,
		"alertWebhookURL": "` + srv.URL + `",
		"alertMentionUser": "@user:matrix.example.com",
		"alertMaxAttempts": 3
	}`)
	var scfg SentinelConfig
	if err := json.Unmarshal(rawConfig, &scfg); err != nil {
		t.Fatalf("unmarshal SentinelConfig: %v", err)
	}
	if scfg.AlertWebhookURL != srv.URL {
		t.Fatalf("alertWebhookURL round-trip lost: %q", scfg.AlertWebhookURL)
	}
	if scfg.AlertMentionUser != "@user:matrix.example.com" {
		t.Fatalf("alertMentionUser round-trip lost: %q", scfg.AlertMentionUser)
	}
	if scfg.AlertMaxAttempts != 3 {
		t.Fatalf("alertMaxAttempts round-trip lost: %d", scfg.AlertMaxAttempts)
	}

	// 3. Stand up an in-memory store and call the same builder
	//    main.go calls. This is the production construction path —
	//    if it doesn't return an engine, the wiring is broken.
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatalf("relaystore.New: %v", err)
	}
	defer store.Close()
	reg := prometheus.NewRegistry()
	engine := buildSentinelEngine(scfg, store, reg, "", "", "")
	if engine == nil {
		t.Fatal("buildSentinelEngine returned nil with Enabled=true")
	}

	// 4. Drive PersistFires directly — bypasses the 60s tick scheduler
	//    so the test runs in <1s. The webhook delivery still routes
	//    through the production FireAndForget code path because the
	//    engine's dispatcher was constructed by New() with the URL.
	did := "did:plc:phase2prbsmokeaaaa"
	if err := relaystoretest.InsertMember(context.Background(), store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive,
		HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: time.Now().UTC().Add(-30 * 24 * time.Hour),
		UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}

	now := time.Now().UTC()
	if _, err := engine.PersistFires(context.Background(), did, []sentinel.RuleResult{
		{RuleName: "bounce_surge", Tier: sentinel.TierRed, Summary: "bounce rate exceeded threshold"},
	}, now); err != nil {
		t.Fatalf("PersistFires: %v", err)
	}

	// 5. Wait for the FireAndForget goroutine to record the delivery
	//    attempt against the row. We assert two things in one shot:
	//
	//    (a) attempts incremented to 1 → the dispatcher was constructed
	//        and the attempt actually fired (wiring proof).
	//    (b) last_delivery_error mentions ssrf → the production
	//        ssrfguard.NewClient is on the path (security proof). A
	//        regression that bypasses ssrfguard would deliver
	//        successfully and the row would flip to 'delivered' — that
	//        failure mode is asserted-against below.
	deadline := time.Now().Add(3 * time.Second)
	var observed relaystore.SentinelAlert
	for time.Now().Before(deadline) {
		alerts, _ := store.ListSentinelAlerts(context.Background(), relaystore.SentinelAlertFilter{Limit: 10})
		if len(alerts) == 1 && alerts[0].DeliveryAttempts >= 1 {
			observed = alerts[0]
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if observed.ID == 0 {
		t.Fatal("dispatcher never recorded a delivery attempt — wiring broken")
	}
	if hits.Load() > 0 {
		t.Errorf("CRITICAL: ssrfguard bypass — loopback receiver got %d POST(s); production wiring lost the SSRF guard", hits.Load())
	}
	if observed.DeliveryStatus == relaystore.SentinelDeliveryDelivered {
		t.Error("CRITICAL: alert delivered to loopback; ssrfguard is not on the production path")
	}
	if !strings.Contains(observed.LastDeliveryError, "ssrf") {
		t.Errorf("expected last_delivery_error to mention ssrf (proving the guard fired), got %q", observed.LastDeliveryError)
	}

	req := httptest.NewRequest(http.MethodGet, "/admin/sentinel/alerts", nil)
	w := httptest.NewRecorder()
	sentinelAlertsAdminHandler(store).ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("admin handler status = %d, want 200", w.Code)
	}
	var resp sentinelAlertsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("admin response not valid JSON: %v", err)
	}
	if resp.Total != 1 || len(resp.Alerts) != 1 {
		t.Fatalf("admin response total=%d alerts=%d, want 1/1", resp.Total, len(resp.Alerts))
	}
	a := resp.Alerts[0]
	// Loopback receiver was correctly blocked by ssrfguard, so the
	// row stays at status='pending' with attempts=1 and a populated
	// error. The point of these assertions is that the *new fields*
	// flow through the JSON shape operators consume — value
	// correctness of the delivery itself is covered by the unit
	// tests against a non-guarded http.Client.
	if a.DeliveryStatus != relaystore.SentinelDeliveryPending {
		t.Errorf("admin response deliveryStatus = %q, want pending (ssrfguard blocks loopback)", a.DeliveryStatus)
	}
	if a.DeliveryAttempts != 1 {
		t.Errorf("admin response deliveryAttempts = %d, want 1", a.DeliveryAttempts)
	}
	if !strings.Contains(a.LastDeliveryError, "ssrf") {
		t.Errorf("admin response lastDeliveryError = %q, want ssrf-related", a.LastDeliveryError)
	}

	// 7. Confirm the new metrics ended up registered against the
	//    prometheus registry the relay would expose at /metrics.
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("registry.Gather: %v", err)
	}
	var sawDelivery, sawDuration bool
	for _, mf := range mfs {
		switch mf.GetName() {
		case "atmosphere_sentinel_webhook_delivery_total":
			sawDelivery = true
		case "atmosphere_sentinel_webhook_duration_seconds":
			sawDuration = true
		}
	}
	if !sawDelivery {
		t.Error("atmosphere_sentinel_webhook_delivery_total not registered")
	}
	if !sawDuration {
		t.Error("atmosphere_sentinel_webhook_duration_seconds not registered")
	}
}
