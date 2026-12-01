// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

// Phase 2 PR-B webhook + delivery tests. Cover the delivery contract
// the decision doc § Alerting calls out:
//
//   - Pending alerts persist regardless of webhook reachability.
//   - Delivery is best-effort from PersistFires' caller's perspective —
//     a hung receiver MUST NOT block the alert insert or the tick.
//   - The retry loop attempts each pending row up to MaxAttempts (3
//     per decision doc) before marking the row delivery_failed.
//   - Red tier carries the @-mention in the formatted matrixBody;
//     yellow/orange do not.
//   - ssrfguard is the production HTTP client, so internal IPs are
//     rejected before the kernel dial.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/ssrfguard"
)

// captureHandler is an httptest handler that records the JSON payload
// of the most recent POST it received.
type captureHandler struct {
	count   atomic.Int64
	last    atomic.Pointer[WebhookPayload]
	status  int
	failFor int64 // first N requests return status; subsequent return 200
}

func (h *captureHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n := h.count.Add(1)
	body, _ := io.ReadAll(r.Body)
	var p WebhookPayload
	_ = json.Unmarshal(body, &p)
	h.last.Store(&p)
	if h.status != 0 && n <= h.failFor {
		http.Error(w, "boom", h.status)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func TestWebhookSender_HappyPath_FormatsAndDelivers(t *testing.T) {
	h := &captureHandler{}
	srv := httptest.NewServer(h)
	defer srv.Close()

	sender := NewWebhookSender(srv.URL, "@scott:matrix.example", http.DefaultClient, "")
	alert := relaystore.SentinelAlert{
		ID: 1, MemberDID: "did:plc:abc", AlertTier: TierRed,
		RuleName: "bounce_surge", Summary: "bounce rate 25%",
		MetricsJSON: `{"rate":0.25}`, CreatedAt: time.Now().UTC(),
	}
	if err := sender.Send(context.Background(), alert); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if got := h.count.Load(); got != 1 {
		t.Fatalf("receiver hits = %d, want 1", got)
	}
	p := h.last.Load()
	if p == nil {
		t.Fatal("no payload captured")
	}
	if p.Tier != TierRed || p.RuleName != "bounce_surge" || p.MemberDID != "did:plc:abc" {
		t.Errorf("payload fields wrong: %+v", p)
	}
	if !strings.Contains(p.MatrixBody, "@scott:matrix.example") {
		t.Errorf("red tier body should @-mention, got %q", p.MatrixBody)
	}
	if p.Mention != "@scott:matrix.example" {
		t.Errorf("mention field = %q, want @scott:matrix.example", p.Mention)
	}
}

func TestWebhookSender_NoMentionOnNonRedTier(t *testing.T) {
	for _, tier := range []string{TierYellow, TierOrange} {
		t.Run(tier, func(t *testing.T) {
			h := &captureHandler{}
			srv := httptest.NewServer(h)
			defer srv.Close()
			sender := NewWebhookSender(srv.URL, "@scott:matrix.example", http.DefaultClient, "")
			alert := relaystore.SentinelAlert{
				ID: 2, MemberDID: "did:plc:abc", AlertTier: tier,
				RuleName: "volume_spike", Summary: "x3", CreatedAt: time.Now().UTC(),
			}
			if err := sender.Send(context.Background(), alert); err != nil {
				t.Fatalf("Send: %v", err)
			}
			p := h.last.Load()
			if p == nil {
				t.Fatal("no payload captured")
			}
			if p.Mention != "" {
				t.Errorf("non-red tier %s should not mention, got %q", tier, p.Mention)
			}
			if strings.Contains(p.MatrixBody, "@scott:matrix.example") {
				t.Errorf("non-red tier %s body should not @-mention, got %q", tier, p.MatrixBody)
			}
		})
	}
}

func TestWebhookSender_TransportErrorBubblesUp(t *testing.T) {
	// Closed server -> connection refused.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()
	sender := NewWebhookSender(url, "", http.DefaultClient, "")
	err := sender.Send(context.Background(), relaystore.SentinelAlert{
		ID: 3, MemberDID: "did:plc:abc", AlertTier: TierYellow, RuleName: "x",
	})
	if err == nil {
		t.Fatal("expected delivery error against closed server")
	}
}

func TestWebhookSender_SSRFGuardRejectsLoopback(t *testing.T) {
	// httptest binds to 127.0.0.1; ssrfguard MUST reject. This locks
	// the production HTTP client to the same guard used elsewhere in
	// the relay (DID resolver, Marque PDS resolver) so the alerter
	// can't be coerced into probing the relay's own admin endpoints.
	h := &captureHandler{}
	srv := httptest.NewServer(h)
	defer srv.Close()

	guarded := ssrfguard.NewClient(2 * time.Second)
	sender := NewWebhookSender(srv.URL, "", guarded, "")
	err := sender.Send(context.Background(), relaystore.SentinelAlert{
		ID: 4, MemberDID: "did:plc:abc", AlertTier: TierRed, RuleName: "bounce_surge",
	})
	if err == nil {
		t.Fatal("ssrfguard should have rejected loopback")
	}
	if h.count.Load() != 0 {
		t.Errorf("receiver got %d hits, want 0 (guard should fire pre-dial)", h.count.Load())
	}
}

func TestWebhookSender_NilURLDisablesDelivery(t *testing.T) {
	sender := NewWebhookSender("", "@scott:matrix.example", http.DefaultClient, "")
	if sender != nil {
		t.Errorf("empty url should return nil sender (disabled), got %+v", sender)
	}
}

func TestNtfySender_AuthenticatedAlert(t *testing.T) {
	var gotAuth, gotTitle, gotPriority, gotTags, gotClick, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, password, ok := r.BasicAuth()
		if ok {
			gotAuth = user + ":" + password
		}
		gotTitle = r.Header.Get("Title")
		gotPriority = r.Header.Get("Priority")
		gotTags = r.Header.Get("Tags")
		gotClick = r.Header.Get("Click")
		body, _ := io.ReadAll(r.Body)
		gotBody = string(body)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sender := NewNtfySender(srv.URL, "secret-token", http.DefaultClient, "https://ops.example")
	err := sender.Send(context.Background(), relaystore.SentinelAlert{
		ID: 44, MemberDID: "did:plc:forum", AlertTier: TierRed,
		RuleName: "off_hours_burst", Summary: "50 sends after hours",
		CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if gotAuth != "comail-deploy-bot:secret-token" {
		t.Fatalf("basic auth = %q", gotAuth)
	}
	if gotPriority != "high" || !strings.Contains(gotTitle, "RED") || !strings.Contains(gotTags, "comail") {
		t.Fatalf("headers title=%q priority=%q tags=%q", gotTitle, gotPriority, gotTags)
	}
	if gotClick != "https://ops.example/ui/member/did%3Aplc%3Aforum" {
		t.Fatalf("Click = %q", gotClick)
	}
	if !strings.Contains(gotBody, "off_hours_burst") || !strings.Contains(gotBody, "50 sends after hours") {
		t.Fatalf("body = %q", gotBody)
	}
}

func TestNtfySenderRequiresURLAndToken(t *testing.T) {
	if got := NewNtfySender("https://ntfy.example/topic", "", http.DefaultClient, ""); got != nil {
		t.Fatal("sender enabled without token")
	}
	if got := NewNtfySender("", "token", http.DefaultClient, ""); got != nil {
		t.Fatal("sender enabled without URL")
	}
}

// Delivery loop tests — exercise the durable retry queue.

func TestDispatcher_RetryPass_DeliversAndMarksDelivered(t *testing.T) {
	h := &captureHandler{}
	srv := httptest.NewServer(h)
	defer srv.Close()

	s := setupStore(t)
	did := "did:plc:dispatch-aaaaaaaaaaaa"
	insertMember(t, s, did, "dispatch.example")
	now := time.Now().UTC()
	id, err := s.InsertSentinelAlert(context.Background(), &relaystore.SentinelAlert{
		MemberDID: did, AlertTier: TierYellow, RuleName: "volume_spike",
		Summary: "x3", MetricsJSON: `{}`, ActionTaken: "logged", CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("insert: %v", err)
	}

	sender := NewWebhookSender(srv.URL, "", http.DefaultClient, "")
	d := NewDispatcher(s, sender, 3, nil)
	d.RetryPass(context.Background())

	if h.count.Load() != 1 {
		t.Errorf("delivery attempts = %d, want 1", h.count.Load())
	}
	got := getAlertByID(t, s, id)
	if got.DeliveryStatus != relaystore.SentinelDeliveryDelivered {
		t.Errorf("status = %q, want delivered", got.DeliveryStatus)
	}
	if got.DeliveryAttempts != 1 {
		t.Errorf("attempts = %d, want 1", got.DeliveryAttempts)
	}
	if got.LastDeliveryError != "" {
		t.Errorf("lastError = %q, want empty after success", got.LastDeliveryError)
	}
}

func TestDispatcher_RetryPass_TransientFailureKeepsPending(t *testing.T) {
	h := &captureHandler{status: http.StatusServiceUnavailable, failFor: 1}
	srv := httptest.NewServer(h)
	defer srv.Close()

	s := setupStore(t)
	did := "did:plc:dispatch-bbbbbbbbbbbb"
	insertMember(t, s, did, "dispatch2.example")
	id, err := s.InsertSentinelAlert(context.Background(), &relaystore.SentinelAlert{
		MemberDID: did, AlertTier: TierOrange, RuleName: "content_dupe",
		Summary: "dupes", MetricsJSON: `{}`, ActionTaken: "logged",
	})
	if err != nil {
		t.Fatalf("insert: %v", err)
	}

	sender := NewWebhookSender(srv.URL, "", http.DefaultClient, "")
	d := NewDispatcher(s, sender, 3, nil)

	// First pass — 503, row stays pending with attempts=1.
	d.RetryPass(context.Background())
	got := getAlertByID(t, s, id)
	if got.DeliveryStatus != relaystore.SentinelDeliveryPending {
		t.Errorf("after transient failure, status = %q, want pending", got.DeliveryStatus)
	}
	if got.DeliveryAttempts != 1 {
		t.Errorf("after transient failure, attempts = %d, want 1", got.DeliveryAttempts)
	}
	if got.LastDeliveryError == "" {
		t.Errorf("lastError should be populated after failure")
	}

	// Second pass — handler now returns 200, row flips to delivered.
	d.RetryPass(context.Background())
	got = getAlertByID(t, s, id)
	if got.DeliveryStatus != relaystore.SentinelDeliveryDelivered {
		t.Errorf("after recovery, status = %q, want delivered", got.DeliveryStatus)
	}
	if got.DeliveryAttempts != 2 {
		t.Errorf("after recovery, attempts = %d, want 2", got.DeliveryAttempts)
	}
}

func TestDispatcher_RetryPass_ExhaustsAtMaxAttempts(t *testing.T) {
	// Receiver always 503 — three passes, then row marked failed.
	h := &captureHandler{status: http.StatusServiceUnavailable, failFor: 999}
	srv := httptest.NewServer(h)
	defer srv.Close()

	s := setupStore(t)
	did := "did:plc:dispatch-cccccccccccc"
	insertMember(t, s, did, "dispatch3.example")
	id, err := s.InsertSentinelAlert(context.Background(), &relaystore.SentinelAlert{
		MemberDID: did, AlertTier: TierRed, RuleName: "bounce_surge",
		Summary: "broken", MetricsJSON: `{}`, ActionTaken: "logged",
	})
	if err != nil {
		t.Fatalf("insert: %v", err)
	}

	sender := NewWebhookSender(srv.URL, "@scott:matrix.example", http.DefaultClient, "")
	d := NewDispatcher(s, sender, 3, nil)
	for i := 0; i < 5; i++ { // run extra passes; failed rows must not be retried
		d.RetryPass(context.Background())
	}
	if h.count.Load() != 3 {
		t.Errorf("total HTTP attempts = %d, want 3 (MaxAttempts)", h.count.Load())
	}
	got := getAlertByID(t, s, id)
	if got.DeliveryStatus != relaystore.SentinelDeliveryFailed {
		t.Errorf("status = %q, want failed after exhausting attempts", got.DeliveryStatus)
	}
	if got.DeliveryAttempts != 3 {
		t.Errorf("attempts = %d, want 3", got.DeliveryAttempts)
	}
}

func TestDispatcher_NilSender_IsNoOp(t *testing.T) {
	// Operators who haven't configured a webhook URL get a nil sender;
	// the dispatcher must silently leave rows in 'pending' rather than
	// flap them through attempts. The doc explicitly calls out:
	// "The admin UI always shows all alerts regardless of webhook
	// delivery status."
	s := setupStore(t)
	did := "did:plc:dispatch-dddddddddddd"
	insertMember(t, s, did, "dispatch4.example")
	id, err := s.InsertSentinelAlert(context.Background(), &relaystore.SentinelAlert{
		MemberDID: did, AlertTier: TierYellow, RuleName: "x", ActionTaken: "logged",
	})
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	d := NewDispatcher(s, nil, 3, nil)
	d.RetryPass(context.Background()) // must not panic, must not touch the row
	got := getAlertByID(t, s, id)
	if got.DeliveryStatus != relaystore.SentinelDeliveryPending {
		t.Errorf("nil sender mutated row to %q, want pending", got.DeliveryStatus)
	}
	if got.DeliveryAttempts != 0 {
		t.Errorf("nil sender bumped attempts to %d, want 0", got.DeliveryAttempts)
	}
}

func TestWebhookSender_AttemptTimeoutCapsHungReceiver(t *testing.T) {
	// A receiver that never responds must trip AttemptTimeout — not
	// the caller's context deadline. Guarantees a hung Matrix bridge
	// can't consume the entire tick budget on a single attempt.
	//
	// Cleanup closes `block` before srv.Close so the handler unblocks
	// and srv.Close's graceful-shutdown wait completes.
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-block
	}))
	t.Cleanup(func() {
		close(block)
		srv.Close()
	})

	sender := NewWebhookSender(srv.URL, "", http.DefaultClient, "")
	start := time.Now()
	err := sender.Send(context.Background(), relaystore.SentinelAlert{
		ID: 99, MemberDID: "did:plc:x", AlertTier: TierYellow, RuleName: "x",
	})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("hung receiver should produce a timeout error")
	}
	// Allow some slack for slow CI but assert the per-attempt cap is
	// honoured (≤ AttemptTimeout + 2s).
	if elapsed > AttemptTimeout+2*time.Second {
		t.Errorf("Send took %s, expected ≤ %s (AttemptTimeout=%s)", elapsed, AttemptTimeout+2*time.Second, AttemptTimeout)
	}
}

func TestDispatcher_FireAndForget_DoesNotBlock(t *testing.T) {
	// A hung receiver must not stall PersistFires' caller. The
	// dispatcher posts in a background goroutine with a bounded
	// per-attempt timeout — FireAndForget itself returns immediately.
	//
	// Cleanup closes `block` before srv.Close so the handler unblocks
	// and srv.Close's graceful-shutdown wait completes.
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-block
	}))
	t.Cleanup(func() {
		close(block)
		srv.Close()
	})

	s := setupStore(t)
	did := "did:plc:dispatch-eeeeeeeeeeee"
	insertMember(t, s, did, "dispatch5.example")
	id, err := s.InsertSentinelAlert(context.Background(), &relaystore.SentinelAlert{
		MemberDID: did, AlertTier: TierRed, RuleName: "bounce_surge", ActionTaken: "logged",
	})
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	sender := NewWebhookSender(srv.URL, "@scott:matrix.example", http.DefaultClient, "")
	d := NewDispatcher(s, sender, 3, nil)

	done := make(chan struct{})
	go func() {
		d.FireAndForget(context.Background(), relaystore.SentinelAlert{
			ID: id, MemberDID: did, AlertTier: TierRed, RuleName: "bounce_surge",
		})
		close(done)
	}()
	select {
	case <-done:
		// good — returned promptly even though the receiver is hung
	case <-time.After(500 * time.Millisecond):
		t.Fatal("FireAndForget blocked the caller against a hung receiver")
	}
}

// getAlertByID is a test helper that reaches into the store via the
// list query (filtered to one DID) and returns the row matching id.
func getAlertByID(t *testing.T, s *relaystore.Store, id int64) relaystore.SentinelAlert {
	t.Helper()
	all, err := s.ListSentinelAlerts(context.Background(), relaystore.SentinelAlertFilter{Limit: 500})
	if err != nil {
		t.Fatalf("ListSentinelAlerts: %v", err)
	}
	for _, a := range all {
		if a.ID == id {
			return a
		}
	}
	t.Fatalf("alert id=%d not found among %d rows", id, len(all))
	return relaystore.SentinelAlert{}
}
