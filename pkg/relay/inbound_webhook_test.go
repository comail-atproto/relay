// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// E2E tests for the webhook-targeted alias enqueue path (chainlink #1528
// P3). When an alias resolves to a webhook target (target_type='webhook'),
// the relay ACCEPTS the SMTP transaction and ENQUEUES the raw message to
// the inbound_webhook_deliveries table via the P1 accessor instead of
// forwarding through the SMTP pipeline. The P2 delivery worker that drains
// the queue is a parallel lane the relay never touches.
//
// Acceptance criteria mirrored from the task spec:
//   - webhook alias + flag on → enqueued with correct payload/envelope/auth
//     fields + SMTP 250;
//   - flag off → behaves like a disabled alias (byte-identical miss, no oracle);
//   - email alias regression untouched (forwards, never enqueued);
//   - catch-all→webhook combo routes an arbitrary localpart to the queue;
//   - oversize rejected (552 5.3.4, same code go-smtp uses);
//   - db-failure tempfails (451, never 250-then-drop);
//   - miss responses byte-identical (existence oracle pinned).

import (
	"context"
	"errors"
	"net"
	gosmtp "net/smtp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
)

// enqueueCall captures one WebhookEnqueuer invocation for assertions.
type enqueueCall struct {
	endpointID   int64
	aliasID      int64
	payload      []byte
	envelopeFrom string
	envelopeTo   string
	authResults  string
}

// recordingEnqueuer captures enqueue calls so tests can assert behavior.
// err, when non-nil, is returned by Enqueue to simulate a db failure.
type recordingEnqueuer struct {
	mu    sync.Mutex
	calls []enqueueCall
	err   error
}

func (r *recordingEnqueuer) Enqueue(_ context.Context, endpointID, aliasID int64, payload []byte, envelopeFrom, envelopeTo, authResults string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, enqueueCall{
		endpointID:   endpointID,
		aliasID:      aliasID,
		payload:      payload,
		envelopeFrom: envelopeFrom,
		envelopeTo:   envelopeTo,
		authResults:  authResults,
	})
	return r.err
}

func (r *recordingEnqueuer) calls_() []enqueueCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]enqueueCall, len(r.calls))
	copy(out, r.calls)
	return out
}

func (r *recordingEnqueuer) setErr(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.err = err
}

// webhookTestEnv bundles the observable side effects of one test server.
type webhookTestEnv struct {
	addr      string
	fwd       *recordingForwarder
	enq       *recordingEnqueuer
	log       *captureLogger
	touched   []int64
	touchMu   sync.Mutex
	resolveN  int
	resolveMu sync.Mutex
}

func (e *webhookTestEnv) touchedIDs() []int64 {
	e.touchMu.Lock()
	defer e.touchMu.Unlock()
	out := make([]int64, len(e.touched))
	copy(out, e.touched)
	return out
}

// webhookAliases is the shared fixture set: one email alias (regression)
// and one webhook alias at the relay's own domain + one at a foreign domain.
func webhookAliases() map[string]aliasFixture {
	return map[string]aliasFixture{
		"vanity@atmos.email":   {target: "real@inbox.example", id: 42, did: "did:plc:alice"},
		"shop@atmos.email":     {id: 50, did: "did:plc:bob", targetType: "webhook", webhookEndpointID: 500},
		"forum@vanity.example": {id: 51, did: "did:plc:bob", targetType: "webhook", webhookEndpointID: 501},
	}
}

// newWebhookTestServer starts an InboundServer with reply forwarding,
// alias forwarding (gate returning `enabled`), and a webhook enqueuer
// wired to a recordingEnqueuer. aliases is keyed "localpart@domain"
// (lowercase); fixtures with targetType="webhook" route to the enqueue
// path, others to the forward path. wireEnqueuer=false leaves the
// enqueuer nil so webhook aliases fail closed (no oracle).
func newWebhookTestServer(
	t *testing.T,
	enabled, wireEnqueuer bool,
	aliases map[string]aliasFixture,
) (*webhookTestEnv, func()) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()

	env := &webhookTestEnv{
		addr: addr,
		fwd:  &recordingForwarder{},
		enq:  &recordingEnqueuer{},
		log:  &captureLogger{},
	}

	srv := NewInboundServer(InboundConfig{
		ListenAddr: addr,
		Domain:     "atmos.email",
	}, nil, func(ctx context.Context, h string) (string, bool) { return "", false })

	srs := NewSRSRewriter([]byte("test-srs-key-32-bytes-long-00000"), "atmos.email")
	srv.SetReplyForwarding(func(context.Context, string) (string, bool) { return "", false }, env.fwd, srs)
	srv.SetInboundLogger(env.log)

	resolver := func(ctx context.Context, localpart, domain string) (string, int64, string, string, int64, bool) {
		env.resolveMu.Lock()
		env.resolveN++
		env.resolveMu.Unlock()
		key := strings.ToLower(localpart) + "@" + strings.ToLower(domain)
		fx, ok := aliases[key]
		if !ok {
			// Catch-all fallback (mirrors store.ResolveAlias).
			fx, ok = aliases["*@"+strings.ToLower(domain)]
		}
		if !ok {
			return "", 0, "", "", 0, false
		}
		tt := fx.targetType
		if tt == "" {
			tt = "email"
		}
		return fx.target, fx.id, fx.did, tt, fx.webhookEndpointID, true
	}
	onForwarded := func(ctx context.Context, aliasID int64) {
		env.touchMu.Lock()
		env.touched = append(env.touched, aliasID)
		env.touchMu.Unlock()
	}
	srv.SetAliasForwarding(func(context.Context) bool { return enabled }, resolver, onForwarded)

	if wireEnqueuer {
		srv.SetWebhookEnqueuer(env.enq.Enqueue)
	}

	go srv.ListenAndServe()
	for i := 0; i < 50; i++ {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return env, func() { srv.Close() }
}

// TestInboundWebhook_FlagOn_EnqueuesWithCorrectFields: a webhook-targeted
// alias with the flag on enqueues the raw RFC 5322 payload with the correct
// endpoint ID, alias ID, envelope from/to, and empty auth results (the
// relay's inbound path produces no Authentication-Results header today —
// reuse, do NOT recompute). The SMTP transaction returns 250 (accept-then-
// queue), and the forwarder is NEVER called. The audit log row is
// classified "webhook-enqueue" with disposition "enqueued".
func TestInboundWebhook_FlagOn_EnqueuesWithCorrectFields(t *testing.T) {
	env, closer := newWebhookTestServer(t, true, true, webhookAliases())
	defer closer()

	msg := []byte("Subject: webhook test\r\n\r\nbody of the message\r\n")
	if err := gosmtp.SendMail(env.addr, nil, "person@gmail.com",
		[]string{"shop@atmos.email"}, msg); err != nil {
		t.Fatalf("SendMail to webhook alias: %v", err)
	}

	calls := env.enq.calls_()
	if len(calls) != 1 {
		t.Fatalf("enqueue calls: got %d want 1", len(calls))
	}
	c := calls[0]
	if c.endpointID != 500 {
		t.Errorf("endpointID: got %d want 500", c.endpointID)
	}
	if c.aliasID != 50 {
		t.Errorf("aliasID: got %d want 50", c.aliasID)
	}
	if string(c.payload) != string(msg) {
		t.Errorf("payload: got %q want %q (raw RFC 5322 as received)", string(c.payload), string(msg))
	}
	if c.envelopeFrom != "person@gmail.com" {
		t.Errorf("envelopeFrom: got %q want person@gmail.com", c.envelopeFrom)
	}
	if c.envelopeTo != "shop@atmos.email" {
		t.Errorf("envelopeTo: got %q want shop@atmos.email", c.envelopeTo)
	}
	if c.authResults != "" {
		t.Errorf("authResults: got %q want empty (relay inbound path produces no AR header today)", c.authResults)
	}

	// Forwarder must NOT be called for a webhook alias.
	if call := env.fwd.lastCall(); call != nil {
		t.Errorf("forwarder called for webhook alias (should enqueue, not forward): forwarded to %q", call.to)
	}

	// Touch callback must NOT fire for a webhook alias (no forward happened).
	if got := env.touchedIDs(); len(got) != 0 {
		t.Errorf("TouchAliasForwarded must not fire for webhook enqueue: %v", got)
	}

	// Audit log: classification=webhook-enqueue, disposition=enqueued.
	entries := env.log.get()
	if len(entries) != 1 {
		t.Fatalf("audit rows: got %d want 1", len(entries))
	}
	if entries[0].Classification != "webhook-enqueue" {
		t.Errorf("classification: got %q want webhook-enqueue", entries[0].Classification)
	}
	if entries[0].Disposition != "enqueued" {
		t.Errorf("disposition: got %q want enqueued", entries[0].Disposition)
	}
	if entries[0].MemberDID != "did:plc:bob" {
		t.Errorf("memberDID: got %q want did:plc:bob", entries[0].MemberDID)
	}
}

// TestInboundWebhook_FlagOff_BehavesLikeDisabledAlias: with the
// alias_forwarding gate off, a webhook alias must produce the exact same
// SMTP error as a server with no alias support at all — byte-identical,
// no existence oracle (chainlink #1081). The resolver is never consulted.
func TestInboundWebhook_FlagOff_BehavesLikeDisabledAlias(t *testing.T) {
	baseline, closeBaseline := newWebhookTestServer(t, true, false, nil) // no aliases, no enqueuer
	defer closeBaseline()
	gated, closeGated := newWebhookTestServer(t, false, true, webhookAliases())
	defer closeGated()

	probes := []string{
		"shop@atmos.email",     // would-match webhook alias at relay domain
		"forum@vanity.example", // would-match webhook alias at foreign domain
	}
	for _, to := range probes {
		errBase := sendAliasTestMail(baseline.addr, to)
		errGated := sendAliasTestMail(gated.addr, to)
		if errBase == nil {
			t.Fatalf("probe %s: baseline unexpectedly accepted", to)
		}
		if errGated == nil {
			t.Fatalf("probe %s: gate-off server unexpectedly accepted (flag off must change nothing)", to)
		}
		if errBase.Error() != errGated.Error() {
			t.Errorf("probe %s: flag-off behaviour diverged from baseline:\n  baseline: %v\n  gated:    %v",
				to, errBase, errGated)
		}
	}
	if calls := gated.enq.calls_(); len(calls) != 0 {
		t.Errorf("enqueuer called %d times with flag off; want 0", len(calls))
	}
}

// TestInboundWebhook_EmailAliasRegressionUntouched: an email-target alias
// still forwards through the SMTP pipeline (not enqueued) even when the
// webhook enqueuer is wired. The forwarder is called, the enqueuer is NOT.
func TestInboundWebhook_EmailAliasRegressionUntouched(t *testing.T) {
	env, closer := newWebhookTestServer(t, true, true, webhookAliases())
	defer closer()

	if err := sendAliasTestMail(env.addr, "vanity@atmos.email"); err != nil {
		t.Fatalf("SendMail to email alias: %v", err)
	}

	// Forwarder MUST be called (email alias forwards).
	call := env.fwd.lastCall()
	if call == nil {
		t.Fatal("expected a forward call for email alias")
	}
	if call.to != "real@inbox.example" {
		t.Errorf("forward target: got %q want real@inbox.example", call.to)
	}

	// Enqueuer must NOT be called (email alias, not webhook).
	if calls := env.enq.calls_(); len(calls) != 0 {
		t.Errorf("enqueuer called %d times for email alias; want 0 (email aliases forward, not enqueue)", len(calls))
	}

	// Touch callback fires for the email alias forward.
	if got := env.touchedIDs(); len(got) != 1 || got[0] != 42 {
		t.Errorf("TouchAliasForwarded ids: got %v want [42]", got)
	}

	// Audit log: classification=alias-forward (NOT webhook-enqueue).
	entries := env.log.get()
	if len(entries) != 1 {
		t.Fatalf("audit rows: got %d want 1", len(entries))
	}
	if entries[0].Classification != "alias-forward" {
		t.Errorf("classification: got %q want alias-forward", entries[0].Classification)
	}
}

// TestInboundWebhook_CatchAllToWebhook: a catch-all alias targeting a
// webhook endpoint routes an ARBITRARY localpart to the queue (the
// Discourse reply-by-email shape that motivated #1527, now webhook-targeted).
// The enqueuer receives the correct endpoint ID and alias ID from the
// catch-all row.
func TestInboundWebhook_CatchAllToWebhook(t *testing.T) {
	aliases := map[string]aliasFixture{
		"*@forum.example": {id: 77, did: "did:plc:carol", targetType: "webhook", webhookEndpointID: 700},
	}
	env, closer := newWebhookTestServer(t, true, true, aliases)
	defer closer()

	// Arbitrary localpart on the catch-all domain.
	if err := sendAliasTestMail(env.addr, "replies+abc123def456@forum.example"); err != nil {
		t.Fatalf("SendMail to catch-all webhook: %v", err)
	}

	calls := env.enq.calls_()
	if len(calls) != 1 {
		t.Fatalf("enqueue calls: got %d want 1", len(calls))
	}
	c := calls[0]
	if c.endpointID != 700 {
		t.Errorf("endpointID: got %d want 700 (from catch-all row)", c.endpointID)
	}
	if c.aliasID != 77 {
		t.Errorf("aliasID: got %d want 77 (from catch-all row)", c.aliasID)
	}
	if c.envelopeTo != "replies+abc123def456@forum.example" {
		t.Errorf("envelopeTo: got %q want the arbitrary localpart verbatim", c.envelopeTo)
	}

	// Forwarder must NOT be called.
	if call := env.fwd.lastCall(); call != nil {
		t.Errorf("forwarder called for catch-all webhook (should enqueue): %q", call.to)
	}
}

// TestInboundWebhook_Oversized_Rejected: a payload exceeding
// WebhookPayloadSizeCap is rejected at SMTP with 552 5.3.4 (the same code
// go-smtp uses for oversized inbound — consistency beats invention). The
// enqueuer is never called. Tested at the method level to avoid the TCP
// broken-pipe that a 10 MiB+ SMTP transfer triggers when the server
// rejects mid-DATA (the error class is the same; the method test is
// deterministic and fast).
func TestInboundWebhook_Oversized_Rejected(t *testing.T) {
	srv := &InboundServer{domain: "atmos.email"}
	sess := &inboundSession{server: srv, from: "person@gmail.com"}
	rcpt := inboundRcpt{addr: "shop@atmos.email", class: rcptWebhookEnqueue, webhookEndpointID: 600, aliasID: 60}

	oversized := make([]byte, WebhookPayloadSizeCap+1)
	err := sess.enqueueWebhookDelivery(rcpt, oversized)
	if err == nil {
		t.Fatal("expected SMTP error for oversized webhook payload")
	}
	smtpErr, ok := err.(*smtp.SMTPError)
	if !ok {
		t.Fatalf("expected *smtp.SMTPError, got %T: %v", err, err)
	}
	if smtpErr.Code != 552 {
		t.Errorf("SMTP code: got %d want 552", smtpErr.Code)
	}
	want := smtp.EnhancedCode{5, 3, 4}
	if smtpErr.EnhancedCode != want {
		t.Errorf("enhanced code: got %v want 5.3.4", smtpErr.EnhancedCode)
	}
}

// TestInboundWebhook_EnqueueFailure_Tempfails: when the enqueue INSERT
// fails (db error), the SMTP transaction tempfails (451) — never
// 250-then-drop (failure honesty: the sending MTA owns the retry/bounce
// so no backscatter from the warmed pool).
func TestInboundWebhook_EnqueueFailure_Tempfails(t *testing.T) {
	env, closer := newWebhookTestServer(t, true, true, webhookAliases())
	defer closer()
	env.enq.setErr(errors.New("db connection refused"))

	err := sendAliasTestMail(env.addr, "shop@atmos.email")
	if err == nil {
		t.Fatal("expected SMTP tempfail when enqueue fails (never 250-then-drop)")
	}
	if !strings.Contains(err.Error(), "451") {
		t.Errorf("tempfail error should contain 451, got: %v", err)
	}

	// The enqueuer WAS called (the guards passed) but returned an error.
	calls := env.enq.calls_()
	if len(calls) != 1 {
		t.Fatalf("enqueue calls: got %d want 1 (called, but failed)", len(calls))
	}
}

// TestInboundWebhook_MissByteIdenticalToBaseline: a miss (no alias at all)
// must produce the exact same SMTP error as a server with no alias support
// — the existence oracle posture (#1081) is preserved even with webhook
// enqueue enabled.
func TestInboundWebhook_MissByteIdenticalToBaseline(t *testing.T) {
	baseline, closeBaseline := newWebhookTestServer(t, true, false, nil)
	defer closeBaseline()
	webhook, closeWebhook := newWebhookTestServer(t, true, true, webhookAliases())
	defer closeWebhook()

	for _, to := range []string{"ghost@atmos.email", "x@unserved.example"} {
		errBase := sendAliasTestMail(baseline.addr, to)
		errWh := sendAliasTestMail(webhook.addr, to)
		if errBase == nil || errWh == nil {
			t.Fatalf("probe %s: expected rejection from both servers (baseline=%v webhook=%v)", to, errBase, errWh)
		}
		if errBase.Error() != errWh.Error() {
			t.Errorf("probe %s: miss error diverged from baseline (existence oracle):\n  baseline: %v\n  webhook:  %v",
				to, errBase, errWh)
		}
	}
	if calls := webhook.enq.calls_(); len(calls) != 0 {
		t.Errorf("enqueuer called %d times for miss probes; want 0", len(calls))
	}
}

// TestInboundWebhook_EnqueuerNil_FailsClosed: when SetWebhookEnqueuer was
// never called (nil enqueuer), a webhook-targeted alias is byte-identical
// to a miss — fail closed, no oracle (the aliasFallback guard returns
// false before classifying).
func TestInboundWebhook_EnqueuerNil_FailsClosed(t *testing.T) {
	env, closer := newWebhookTestServer(t, true, false, webhookAliases()) // wireEnqueuer=false
	defer closer()

	baseline, closeBaseline := newWebhookTestServer(t, true, false, nil)
	defer closeBaseline()

	for _, to := range []string{"shop@atmos.email", "forum@vanity.example"} {
		errNil := sendAliasTestMail(env.addr, to)
		errBase := sendAliasTestMail(baseline.addr, to)
		if errNil == nil {
			t.Fatalf("probe %s: nil-enqueuer server unexpectedly accepted (must fail closed)", to)
		}
		if errBase == nil {
			t.Fatalf("probe %s: baseline unexpectedly accepted", to)
		}
		if errNil.Error() != errBase.Error() {
			t.Errorf("probe %s: nil-enqueuer miss diverged from baseline (oracle):\n  nil:      %v\n  baseline: %v",
				to, errNil, errBase)
		}
	}
}

// newMemberDomainWebhookServer starts an InboundServer whose reply-forward
// domainLookup treats `memberDomain` as a REGISTERED member domain with an
// EMPTY forward_to (ok=true, ""), the exact prod posture for a domain
// enrolled for outbound that configured no inbound reply mailbox. A
// catch-all webhook alias is registered on that domain. Used to pin
// chainlink #1546: the member branch must fall through to the alias
// resolver instead of 550ing before aliases are consulted.
func newMemberDomainWebhookServer(t *testing.T, memberDomain string, aliases map[string]aliasFixture) (*webhookTestEnv, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()

	env := &webhookTestEnv{addr: addr, fwd: &recordingForwarder{}, enq: &recordingEnqueuer{}, log: &captureLogger{}}
	srv := NewInboundServer(InboundConfig{ListenAddr: addr, Domain: "atmos.email"}, nil,
		func(ctx context.Context, h string) (string, bool) { return "", false })
	srs := NewSRSRewriter([]byte("test-srs-key-32-bytes-long-00000"), "atmos.email")
	// memberDomain is a registered member domain with NO forward_to.
	srv.SetReplyForwarding(func(_ context.Context, d string) (string, bool) {
		if strings.EqualFold(d, memberDomain) {
			return "", true
		}
		return "", false
	}, env.fwd, srs)
	srv.SetInboundLogger(env.log)

	resolver := func(ctx context.Context, localpart, domain string) (string, int64, string, string, int64, bool) {
		key := strings.ToLower(localpart) + "@" + strings.ToLower(domain)
		fx, ok := aliases[key]
		if !ok {
			fx, ok = aliases["*@"+strings.ToLower(domain)]
		}
		if !ok {
			return "", 0, "", "", 0, false
		}
		tt := fx.targetType
		if tt == "" {
			tt = "email"
		}
		return fx.target, fx.id, fx.did, tt, fx.webhookEndpointID, true
	}
	srv.SetAliasForwarding(func(context.Context) bool { return true }, resolver,
		func(context.Context, int64) {})
	srv.SetWebhookEnqueuer(env.enq.Enqueue)

	go srv.ListenAndServe()
	for i := 0; i < 50; i++ {
		if c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond); err == nil {
			c.Close()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return env, func() { srv.Close() }
}

// TestInboundWebhook_MemberDomainEmptyForward_RoutesCatchAllWebhook pins
// chainlink #1546: a member domain with no forward_to must consult the
// alias resolver, so a catch-all webhook alias on that domain routes an
// arbitrary localpart to the enqueue path (SMTP 250) instead of 550ing.
func TestInboundWebhook_MemberDomainEmptyForward_RoutesCatchAllWebhook(t *testing.T) {
	aliases := map[string]aliasFixture{
		"*@member.example": {id: 77, did: "did:plc:bob", targetType: "webhook", webhookEndpointID: 777},
	}
	env, closer := newMemberDomainWebhookServer(t, "member.example", aliases)
	defer closer()

	msg := []byte("Subject: member catch-all webhook\r\n\r\nbody\r\n")
	if err := gosmtp.SendMail(env.addr, nil, "person@gmail.com",
		[]string{"anything@member.example"}, msg); err != nil {
		t.Fatalf("SendMail to member-domain catch-all webhook: %v", err)
	}
	calls := env.enq.calls_()
	if len(calls) != 1 {
		t.Fatalf("enqueue calls: got %d want 1 (member-domain catch-all must route to webhook)", len(calls))
	}
	if calls[0].endpointID != 777 {
		t.Errorf("endpointID: got %d want 777", calls[0].endpointID)
	}
	if calls[0].envelopeTo != "anything@member.example" {
		t.Errorf("envelopeTo: got %q want anything@member.example", calls[0].envelopeTo)
	}
	if env.fwd.lastCall() != nil {
		t.Error("forwarder must NOT be called for a webhook alias")
	}
}

// TestInboundWebhook_MemberDomainEmptyForward_NoAliasStill550 pins the
// no-oracle guard: a member domain with no forward_to and NO matching
// alias still rejects (the fall-through must not change the miss response).
func TestInboundWebhook_MemberDomainEmptyForward_NoAliasStill550(t *testing.T) {
	// No alias on the member domain at all.
	env, closer := newMemberDomainWebhookServer(t, "member.example", map[string]aliasFixture{})
	defer closer()

	msg := []byte("Subject: no alias\r\n\r\nbody\r\n")
	err := gosmtp.SendMail(env.addr, nil, "person@gmail.com",
		[]string{"nobody@member.example"}, msg)
	if err == nil {
		t.Fatal("expected 550 for member domain with no forward_to and no alias, got nil")
	}
	if !strings.Contains(err.Error(), "550") {
		t.Errorf("expected 550 rejection, got %v", err)
	}
	if n := len(env.enq.calls_()); n != 0 {
		t.Errorf("no enqueue expected on a miss; got %d", n)
	}
}
