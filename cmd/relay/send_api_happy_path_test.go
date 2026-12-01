// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Happy-path acceptance contract for POST /v1/send.
//
// Companion to send_api_state_contract_test.go (#488/#489 — auth and
// validation rejection branches). Those tests pin every "no" path; this
// one pins the "yes" path: a fully-authenticated, well-formed request
// from an active member must produce a 200 JSON response, persist the
// message to the store, and enqueue a delivery entry per recipient.
//
// The full submission pipeline — rateLimiter, labelChecker, queue,
// metrics, ospreyEmitter, DKIM signer — runs end-to-end. The labeler
// is stubbed via verifiedLabelsClient() so the test doesn't need
// a fake labeler HTTP server. Osprey is wired with osprey.Noop() so
// Emit calls are no-ops. The queue runs without workers (no Run call)
// so messages stay in the in-memory list and tests can inspect depth.
//
// What's pinned here:
//
//   1. Single-recipient happy path → 200, accepted=1, rejected=0,
//      messages row inserted with MsgQueued, queue depth=1.
//   2. Multi-recipient happy path → 200, accepted=N, queue depth=N.
//   3. Send-count increments after successful enqueue (the warming-tier
//      ratchet that drives WarmingLimitsForPolicy).
//   4. Hourly rate limit hit → 429 RATE_LIMITED, no message inserted,
//      no queue entry. Pre-fills the rate counter to the seeded limit
//      via CheckAndIncrementRate so the next request trips Check().
//   5. Queue full (MaxSize=1, slot pre-filled) → 503 QUEUE_FULL, no
//      message inserted (HasCapacity guards before InsertMessage).
//   6. LABEL_DENIED — labeler reports no labels → 403 LABEL_DENIED,
//      no queue entry.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/comail-atproto/comail-relay/pkg/osprey"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

// withPipeline extends a state-contract rig with the full submission
// pipeline so /v1/send acceptance can run end-to-end. After this call
// the handler can run Lookup → Check → AcceptWithOutcomes without
// nil-pointer panics.
//
// The labeler is stubbed via verifiedLabelsClient() so Check returns ok
// without a real HTTP round-trip to a labeler. The queue has no spool
// and no workers — Enqueue appends to the in-memory list and tests
// inspect Depth() to assert per-recipient enqueueing.
func (rig *sendAPITestRig) withPipeline(t *testing.T) *sendAPITestRig {
	t.Helper()

	metrics := relay.NewMetrics(prometheus.NewRegistry())

	queue := relay.NewQueue(func(_ relay.DeliveryResult) {}, relay.QueueConfig{
		MaxSize: 100,
		Workers: 0, // never call Run — Enqueue is enough for the test
	})
	queue.SetMetrics(metrics)

	rateLimiter := relay.NewRateLimiter(rig.store, relay.RateLimiterConfig{
		DefaultHourlyLimit: 100,
		DefaultDailyLimit:  1000,
		GlobalPerMinute:    10000,
	})

	// LabelChecker with a stub transport that returns both required
	// labels (verified-mail-operator + relay-member) so CheckLabels
	// resolves to ok=true without a real labeler HTTP server.
	labelChecker := relay.NewLabelChecker("http://labeler.invalid", verifiedLabelsClient())

	rig.h.queue = queue
	rig.h.metrics = metrics
	rig.h.rateLimiter = rateLimiter
	rig.h.labelChecker = labelChecker
	rig.h.ospreyEmitter = osprey.Noop()
	rig.h.domainControlVerifier = &stubSenderDomainControlVerifier{ok: true, method: "atmos-control"}
	rig.h.cfg.Domain = "atmos.test"

	// Provision operator DKIM keys so the production submission path signs the
	// full four-signature (member + operator) message. The strict signer
	// (#1340 M16) refuses to silently degrade to member-only, mirroring prod
	// where operator keys are always loaded fail-fast at boot.
	operatorKeys, err := relay.GenerateDKIMKeys("atmos20260101")
	if err != nil {
		t.Fatalf("GenerateDKIMKeys (operator): %v", err)
	}
	rig.h.operatorKeys = operatorKeys
	rig.h.cfg.OperatorDKIMDomain = "atmos.test"

	return rig
}

// TestSendAPI_HappyPath_SingleRecipient pins the load-bearing
// success-path contract: an authenticated, well-formed POST from an
// active member returns 200 with accepted=1 and rejected=0, and the
// store + queue side effects fire.
func TestSendAPI_HappyPath_SingleRecipient(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)

	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, body))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%q", rec.Code, rec.Body.String())
	}
	var resp sendResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("response not JSON: %v; body=%q", err, rec.Body.String())
	}
	if len(resp.Accepted) != 1 {
		t.Fatalf("accepted = %d, want 1", len(resp.Accepted))
	}
	if len(resp.Rejected) != 0 {
		t.Errorf("rejected = %d, want 0", len(resp.Rejected))
	}
	if resp.Accepted[0].Recipient != "bob@example.test" {
		t.Errorf("accepted[0].Recipient = %q, want bob@example.test", resp.Accepted[0].Recipient)
	}
	if resp.Accepted[0].MessageID == 0 {
		t.Error("accepted[0].MessageID = 0, want non-zero")
	}

	// Side effect 1: messages row inserted with MsgQueued.
	msg, err := rig.store.GetMessage(t.Context(), resp.Accepted[0].MessageID)
	if err != nil {
		t.Fatalf("GetMessage(%d): %v", resp.Accepted[0].MessageID, err)
	}
	if msg == nil {
		t.Fatal("messages row missing for accepted MessageID")
	}
	if msg.Status != relaystore.MsgQueued {
		t.Errorf("messages.Status = %q, want %q", msg.Status, relaystore.MsgQueued)
	}
	if msg.ToAddr != "bob@example.test" {
		t.Errorf("messages.ToAddr = %q, want bob@example.test", msg.ToAddr)
	}

	// Side effect 2: queue entry enqueued.
	if depth := rig.h.queue.Depth(); depth != 1 {
		t.Errorf("queue depth = %d, want 1", depth)
	}
}

// A domain ceiling configured in the admin portal must survive the complete
// store → lookup → AuthMember → shared HTTP submission path. The account is
// raised to 500/2500, while this domain is capped at 1/10; pre-filling its
// hourly counter to 1 makes the next API send reject at the domain boundary.
func TestSendAPI_DomainLimitOverrideEnforcedEndToEnd(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)
	if err := relaystoretest.SetMemberLimits(t.Context(), rig.store, rig.did, 500, 2500); err != nil {
		t.Fatalf("SetMemberLimits: %v", err)
	}
	if err := relaystoretest.SetDomainLimits(t.Context(), rig.store, rig.did, rig.domain, 1, 10); err != nil {
		t.Fatalf("SetDomainLimits: %v", err)
	}
	hourStart := time.Now().UTC().Truncate(time.Hour)
	if _, err := rig.store.CheckAndIncrementDomainRate(t.Context(), rig.did, rig.domain, relaystore.WindowHourly, hourStart, 1, 1); err != nil {
		t.Fatalf("seed domain hourly counter: %v", err)
	}

	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, validBody(rig)))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429 from domain ceiling; body=%q", rec.Code, rec.Body.String())
	}
	if got := decodeError(rec.Body.Bytes()); got.Code != "RATE_LIMITED" {
		t.Fatalf("error code = %q, want RATE_LIMITED", got.Code)
	}
	accountCount, err := rig.store.GetRateCount(t.Context(), rig.did, relaystore.WindowHourly, hourStart)
	if err != nil {
		t.Fatalf("GetRateCount: %v", err)
	}
	if accountCount != 0 {
		t.Fatalf("account counter = %d, want 0: domain rejection must not debit the account", accountCount)
	}
}

// TestSendAPI_HappyPath_MultiRecipient pins the per-recipient fan-out:
// 3 recipients in one request → 3 messages rows, 3 queue entries, all
// in a single 200 response.
func TestSendAPI_HappyPath_MultiRecipient(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)

	body := `{"from":"alice@` + rig.domain + `","to":["bob@a.test","carol@b.test","dave@c.test"],"subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, body))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%q", rec.Code, rec.Body.String())
	}
	var resp sendResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("response not JSON: %v", err)
	}
	if len(resp.Accepted) != 3 {
		t.Errorf("accepted = %d, want 3", len(resp.Accepted))
	}
	if len(resp.Rejected) != 0 {
		t.Errorf("rejected = %d, want 0; got=%v", len(resp.Rejected), resp.Rejected)
	}
	// Order preservation: the per-recipient loop iterates in input order
	// so callers can correlate by index.
	wantOrder := []string{"bob@a.test", "carol@b.test", "dave@c.test"}
	for i, want := range wantOrder {
		if i >= len(resp.Accepted) {
			break
		}
		if resp.Accepted[i].Recipient != want {
			t.Errorf("accepted[%d].Recipient = %q, want %q", i, resp.Accepted[i].Recipient, want)
		}
	}

	if depth := rig.h.queue.Depth(); depth != 3 {
		t.Errorf("queue depth = %d, want 3 (one entry per recipient)", depth)
	}

	// One messages row per recipient, all queued. Verify by fetching
	// each accepted MessageID — GetMessageCounts only counts terminal
	// states (sent/bounced), so it can't observe MsgQueued rows.
	for i, ar := range resp.Accepted {
		if ar.MessageID == 0 {
			t.Errorf("accepted[%d].MessageID = 0", i)
			continue
		}
		m, err := rig.store.GetMessage(t.Context(), ar.MessageID)
		if err != nil {
			t.Errorf("GetMessage(%d): %v", ar.MessageID, err)
			continue
		}
		if m == nil {
			t.Errorf("messages row missing for accepted[%d].MessageID=%d", i, ar.MessageID)
			continue
		}
		if m.Status != relaystore.MsgQueued {
			t.Errorf("messages[%d].Status = %q, want %q", i, m.Status, relaystore.MsgQueued)
		}
	}
}

// TestSendAPI_HappyPath_IncrementsSendCount pins the warming-tier
// ratchet: after a successful single-recipient send the member's
// SendCount must be 1. WarmingLimitsForPolicy reads SendCount via
// the LabelChecker's graduated cache TTL — a regression that drops
// IncrementSendCount would freeze the tier transition forever.
func TestSendAPI_HappyPath_IncrementsSendCount(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)

	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, body))
	if rec.Code != http.StatusOK {
		t.Fatalf("preflight: status = %d, want 200; body=%q", rec.Code, rec.Body.String())
	}

	m, err := rig.store.GetMember(t.Context(), rig.did)
	if err != nil {
		t.Fatalf("GetMember: %v", err)
	}
	if m == nil {
		t.Fatal("member missing post-send")
	}
	if m.SendCount != 1 {
		t.Errorf("SendCount = %d after one successful send, want 1", m.SendCount)
	}
}

// TestSendAPI_RateLimit_HourlyExhausted pins the rate-limit rejection
// branch: when the member's hourly counter is already at the cap, the
// next request returns 429 with code=RATE_LIMITED, no message row is
// inserted, and the queue stays empty.
//
// The seed sets HourlyLimit=100; we pre-fill the counter to 100 via a
// single CheckAndIncrementRate call so the next request trips Check().
func TestSendAPI_RateLimit_HourlyExhausted(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)

	// Pre-fill the hourly rate counter to the seeded HourlyLimit (100).
	// CheckAndIncrementRate(count=100, limit=100) → 0+100 ≤ 100 → allowed,
	// counter ends at 100. Next request's Check() reads 100 ≥ 100 → fail.
	hourlyWindow := time.Now().UTC().Truncate(time.Hour)
	if _, err := rig.store.CheckAndIncrementRate(t.Context(), rig.did, relaystore.WindowHourly, hourlyWindow, 100, 100); err != nil {
		t.Fatalf("seed rate counter: %v", err)
	}

	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, body))

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429; body=%q", rec.Code, rec.Body.String())
	}
	got := decodeError(rec.Body.Bytes())
	if got.Code != "RATE_LIMITED" {
		t.Errorf("code = %q, want RATE_LIMITED", got.Code)
	}

	// Rate-limit rejection happens in Check, before AcceptWithOutcomes —
	// so no messages row, no queue entry.
	total, _, err := rig.store.GetMessageCounts(t.Context(), rig.did, time.Time{})
	if err != nil {
		t.Fatalf("GetMessageCounts: %v", err)
	}
	if total != 0 {
		t.Errorf("messages count = %d, want 0 (rate-limit reject must not insert)", total)
	}
	if depth := rig.h.queue.Depth(); depth != 0 {
		t.Errorf("queue depth = %d, want 0", depth)
	}
}

// TestSendAPI_QueueFull pins the capacity-reservation branch: when
// the queue is at MaxSize, the per-batch HasCapacity check fails BEFORE
// InsertMessage runs, so no orphan message rows accumulate.
func TestSendAPI_QueueFull(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)

	// Replace the default 100-slot queue with a 1-slot queue and fill
	// the slot with a synthetic entry. HasCapacity now returns false on
	// the next /v1/send request.
	tinyQueue := relay.NewQueue(func(_ relay.DeliveryResult) {}, relay.QueueConfig{
		MaxSize: 1,
		Workers: 0,
	})
	tinyQueue.SetMetrics(rig.h.metrics)
	if err := tinyQueue.Enqueue(&relay.QueueEntry{
		ID: 99999, From: "x@x.test", To: relay.NewRecipientFromEmail("y@y.test"), Data: []byte("..."), MemberDID: "preseed",
	}); err != nil {
		t.Fatalf("seed enqueue: %v", err)
	}
	rig.h.queue = tinyQueue

	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, body))

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%q", rec.Code, rec.Body.String())
	}
	got := decodeError(rec.Body.Bytes())
	if got.Code != "QUEUE_FULL" {
		t.Errorf("code = %q, want QUEUE_FULL", got.Code)
	}

	// HasCapacity short-circuit means no messages row was inserted.
	total, _, err := rig.store.GetMessageCounts(t.Context(), rig.did, time.Time{})
	if err != nil {
		t.Fatalf("GetMessageCounts: %v", err)
	}
	if total != 0 {
		t.Errorf("messages count = %d, want 0 (queue-full reject must not insert)", total)
	}
}

// TestSendAPI_LabelDenied pins the LABEL_DENIED branch: when the
// labeler is reachable but reports no labels for the member, Check()
// returns the "550 sending not authorized — required labels missing"
// error, classifySendError maps it to {403, LABEL_DENIED}, and no
// message is enqueued.
func TestSendAPI_LabelDenied(t *testing.T) {
	rig := newSendAPITestRig(t).withPipeline(t)

	// Replace the verified-labels checker with one whose backing client returns
	// {labels:[]} for every request — required labels missing →
	// CheckLabels returns ok=false → Check returns the label-denied error.
	rig.h.labelChecker = relay.NewLabelChecker("http://labeler.invalid", emptyLabelsClient())

	body := `{"from":"alice@` + rig.domain + `","to":"bob@example.test","subject":"hi","text":"hello"}`
	rec := httptest.NewRecorder()
	rig.h.HandleSendAPI(rec, authedRequest(rig, body))

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body=%q", rec.Code, rec.Body.String())
	}
	got := decodeError(rec.Body.Bytes())
	if got.Code != "LABEL_DENIED" {
		t.Errorf("code = %q, want LABEL_DENIED", got.Code)
	}

	if depth := rig.h.queue.Depth(); depth != 0 {
		t.Errorf("queue depth = %d, want 0 (label-denied reject must not enqueue)", depth)
	}
}

// stubRoundTripper is a fake http.RoundTripper backed by a function.
// Used to give LabelChecker a deterministic response without a fake
// HTTP server.
type stubRoundTripper struct {
	fn func(*http.Request) *http.Response
}

func (s stubRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return s.fn(req), nil
}

// verifiedLabelsClient returns an http.Client whose RoundTripper answers
// every labeler XRPC request with the two required labels
// (verified-mail-operator + relay-member, both non-negated) so
// CheckLabels resolves to ok=true without a real HTTP server.
func verifiedLabelsClient() *http.Client {
	return &http.Client{Transport: stubRoundTripper{
		fn: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: 200,
				Body:       io.NopCloser(bytes.NewReader([]byte(`{"labels":[{"val":"verified-mail-operator","neg":false},{"val":"relay-member","neg":false}]}`))),
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Request:    req,
			}
		},
	}}
}

// emptyLabelsClient returns an http.Client whose RoundTripper answers
// every labeler XRPC request with `{"labels":[]}` — the active-labels
// list is empty, so RequiredLabels (verified-mail-operator,
// relay-member) are both missing → CheckLabels resolves to false.
func emptyLabelsClient() *http.Client {
	return &http.Client{Transport: stubRoundTripper{
		fn: func(req *http.Request) *http.Response {
			return &http.Response{
				StatusCode: 200,
				Body:       io.NopCloser(bytes.NewReader([]byte(`{"labels":[]}`))),
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Request:    req,
			}
		},
	}}
}
