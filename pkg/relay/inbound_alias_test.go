// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// Tests for the flag-gated alias-forwarding fallback in the inbound
// path (chainlink #1100 part 2/5, gitea #1426). The alias resolver is
// consulted ONLY when (a) the recipient matched no existing route and
// (b) the gate closure reports the alias_forwarding flag is on. The
// security guardrails under test (chainlink #1081):
//
//   - gate off  => byte-identical SMTP behaviour vs. a server that has
//     never heard of aliases, including for addresses that WOULD match
//     an alias, and the resolver is never invoked;
//   - no existence oracle: a resolver miss returns the exact same SMTP
//     error the pre-alias server returns (the store already collapses
//     unknown/disabled/revoked into one miss — see ResolveAlias);
//   - system localparts (postmaster/abuse/fbl/smoke-sink/bounces+/SRS)
//     are classified BEFORE the alias fallback, so an alias can never
//     shadow them;
//   - alias targets ride the SAME forwarder pipeline as member-reply
//     forwarding (SRS, HMAC loop marker, smuggling guard).

import (
	"context"
	"errors"
	gosmtp "net/smtp"
	"strings"
	"sync"
	"testing"
)

// setErr swaps the recordingForwarder's returned error under its lock so
// tests can arm a failure after the server goroutine is already running
// without racing Forward's read.
func (r *recordingForwarder) setErr(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.err = err
}

func (r *recordingForwarder) setErrForTarget(target string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.errorsByTarget == nil {
		r.errorsByTarget = make(map[string]error)
	}
	r.errorsByTarget[target] = err
}

// aliasFixture is one resolvable alias for the test resolver.
type aliasFixture struct {
	target string
	id     int64
	did    string
	// targetType is "email" (default — forward to target) or "webhook"
	// (chainlink #1528 P3 — enqueue to webhookEndpointID instead of
	// forwarding). When "", the resolver defaults to "email".
	targetType string
	// webhookEndpointID is the inbound_webhook_endpoints.id when
	// targetType is "webhook". 0 when targetType is "email".
	webhookEndpointID int64
}

// aliasTestEnv bundles the observable side effects of one test server.
type aliasTestEnv struct {
	addr string
	fwd  *recordingForwarder
	log  *captureLogger

	mu           sync.Mutex
	resolveCalls int
	touched      []int64
}

func (e *aliasTestEnv) resolverCallCount() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.resolveCalls
}

func (e *aliasTestEnv) touchedIDs() []int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]int64, len(e.touched))
	copy(out, e.touched)
	return out
}

// newAliasTestServer starts an InboundServer with reply forwarding wired
// to a recordingForwarder. When wireAlias is true, SetAliasForwarding is
// installed with a gate returning `enabled` and a resolver backed by the
// aliases map (keyed "localpart@domain", lowercase). wireAlias=false is
// the pre-alias baseline used for byte-identical comparisons.
func newAliasTestServer(
	t *testing.T,
	wireAlias, enabled bool,
	memberDomains map[string]string,
	aliases map[string]aliasFixture,
) (*aliasTestEnv, func()) {
	t.Helper()

	ln := bindTestListener(t)
	addr := ln.Addr().String()

	env := &aliasTestEnv{
		addr: addr,
		fwd:  &recordingForwarder{},
		log:  &captureLogger{},
	}

	srv := NewInboundServer(InboundConfig{
		ListenAddr: addr,
		Domain:     "atmos.email",
	}, nil, func(ctx context.Context, h string) (string, bool) { return "", false })

	srs := NewSRSRewriter([]byte("test-srs-key-32-bytes-long-00000"), "atmos.email")
	domainLookup := func(ctx context.Context, domain string) (string, bool) {
		ft, ok := memberDomains[domain]
		return ft, ok
	}
	srv.SetReplyForwarding(domainLookup, env.fwd, srs)
	srv.SetInboundLogger(env.log)

	if wireAlias {
		gate := func(context.Context) bool { return enabled }
		resolver := func(ctx context.Context, localpart, domain string) (string, int64, string, string, int64, bool) {
			env.mu.Lock()
			env.resolveCalls++
			env.mu.Unlock()
			fx, ok := aliases[strings.ToLower(localpart)+"@"+strings.ToLower(domain)]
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
			env.mu.Lock()
			env.touched = append(env.touched, aliasID)
			env.mu.Unlock()
		}
		srv.SetAliasForwarding(gate, resolver, onForwarded)
	}

	_, stop := startInboundTestServer(t, srv, ln)
	return env, stop
}

func sendAliasTestMail(addr, to string) error {
	return gosmtp.SendMail(addr, nil, "person@gmail.com",
		[]string{to},
		[]byte("Subject: hi\r\n\r\nbody"))
}

// testAliases is the shared fixture set: one alias at the relay's own
// domain and one at a foreign (non-member) domain.
func testAliases() map[string]aliasFixture {
	return map[string]aliasFixture{
		"vanity@atmos.email":  {target: "real@inbox.example", id: 42, did: "did:plc:alice"},
		"team@vanity.example": {target: "real@inbox.example", id: 43, did: "did:plc:alice"},
	}
}

// TestInboundAlias_FlagOff_ByteIdentical proves the flag-off acceptance
// criterion: with the gate returning false, every probe address —
// including ones that WOULD match an alias — gets byte-identical SMTP
// errors to a server with no alias support compiled in at all, and the
// resolver is never consulted.
func TestInboundAlias_FlagOff_ByteIdentical(t *testing.T) {
	baseline, closeBaseline := newAliasTestServer(t, false, false, nil, nil)
	defer closeBaseline()
	gated, closeGated := newAliasTestServer(t, true, false, nil, testAliases())
	defer closeGated()

	probes := []string{
		"vanity@atmos.email",  // would-match alias at relay domain
		"team@vanity.example", // would-match alias at foreign domain
		"ghost@atmos.email",   // never-an-alias at relay domain
		"x@unserved.example",  // never-an-alias at foreign domain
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
	if n := gated.resolverCallCount(); n != 0 {
		t.Errorf("resolver consulted %d times with flag off; want 0 (no DB lookups, no timing signal)", n)
	}
	if gated.fwd.lastCall() != nil {
		t.Error("no forward may happen with flag off")
	}
	if got := gated.touchedIDs(); len(got) != 0 {
		t.Errorf("TouchAliasForwarded fired with flag off: %v", got)
	}
}

// TestInboundAlias_FlagOn_RelayDomainAliasForwards: an enabled alias at
// the relay's own domain forwards to its target through the existing
// forwarder, preserves the original envelope sender (for SRS rewriting
// downstream), fires the touch callback with the alias ID, and audits
// the row attributed to the alias owner's DID.
func TestInboundAlias_FlagOn_RelayDomainAliasForwards(t *testing.T) {
	env, closer := newAliasTestServer(t, true, true, nil, testAliases())
	defer closer()

	if err := sendAliasTestMail(env.addr, "vanity@atmos.email"); err != nil {
		t.Fatalf("SendMail to enabled alias: %v", err)
	}
	call := env.fwd.lastCall()
	if call == nil {
		t.Fatal("expected a forward call for enabled alias")
	}
	if call.to != "real@inbox.example" {
		t.Errorf("forward target: got %q want real@inbox.example", call.to)
	}
	if call.origFrom != "person@gmail.com" {
		t.Errorf("orig from: got %q want person@gmail.com", call.origFrom)
	}
	if got := env.touchedIDs(); len(got) != 1 || got[0] != 42 {
		t.Errorf("TouchAliasForwarded ids: got %v want [42]", got)
	}

	entries := env.log.get()
	if len(entries) != 1 {
		t.Fatalf("audit rows: got %d want 1", len(entries))
	}
	if entries[0].Classification != "alias-forward" {
		t.Errorf("classification: got %q want alias-forward", entries[0].Classification)
	}
	if entries[0].MemberDID != "did:plc:alice" {
		t.Errorf("memberDID: got %q want did:plc:alice (alias owner)", entries[0].MemberDID)
	}
	if entries[0].Disposition != "forwarded" {
		t.Errorf("disposition: got %q want forwarded", entries[0].Disposition)
	}
}

// TestInboundAlias_FlagOn_ForeignDomainAliasForwards: alias resolution
// also applies to recipients at domains that aren't registered member
// domains ("domain not served" today).
func TestInboundAlias_FlagOn_ForeignDomainAliasForwards(t *testing.T) {
	env, closer := newAliasTestServer(t, true, true, nil, testAliases())
	defer closer()

	if err := sendAliasTestMail(env.addr, "team@vanity.example"); err != nil {
		t.Fatalf("SendMail to enabled alias at foreign domain: %v", err)
	}
	call := env.fwd.lastCall()
	if call == nil {
		t.Fatal("expected a forward call")
	}
	if call.to != "real@inbox.example" {
		t.Errorf("forward target: got %q want real@inbox.example", call.to)
	}
	if got := env.touchedIDs(); len(got) != 1 || got[0] != 43 {
		t.Errorf("TouchAliasForwarded ids: got %v want [43]", got)
	}
}

func TestInboundAlias_MultipleTargetsFanOut(t *testing.T) {
	aliases := testAliases()
	aliases["circle@atmos.email"] = aliasFixture{
		target: "alice@example.com,bob@example.net",
		id:     44,
		did:    "did:plc:circle",
	}
	env, closer := newAliasTestServer(t, true, true, nil, aliases)
	defer closer()

	if err := sendAliasTestMail(env.addr, "circle@atmos.email"); err != nil {
		t.Fatalf("SendMail to circle alias: %v", err)
	}
	calls := env.fwd.callsSnapshot()
	if len(calls) != 2 {
		t.Fatalf("forward calls = %d, want 2: %#v", len(calls), calls)
	}
	if calls[0].to != "alice@example.com" || calls[1].to != "bob@example.net" {
		t.Errorf("forward targets = [%q, %q]", calls[0].to, calls[1].to)
	}
	if got := env.touchedIDs(); len(got) != 1 || got[0] != 44 {
		t.Errorf("TouchAliasForwarded ids = %v, want [44]", got)
	}
}

func TestInboundAlias_MultipleTargetsAttemptAllBeforeRetry(t *testing.T) {
	aliases := testAliases()
	aliases["circle@atmos.email"] = aliasFixture{
		target: "alice@example.com,bob@example.net",
		id:     44,
		did:    "did:plc:circle",
	}
	env, closer := newAliasTestServer(t, true, true, nil, aliases)
	defer closer()
	env.fwd.setErrForTarget("alice@example.com", errors.New("temporary alice failure"))

	if err := sendAliasTestMail(env.addr, "circle@atmos.email"); err == nil {
		t.Fatal("SendMail must return a retryable error when one circle handoff fails")
	}
	calls := env.fwd.callsSnapshot()
	if len(calls) != 2 {
		t.Fatalf("forward calls = %d, want both targets attempted: %#v", len(calls), calls)
	}
	if calls[0].to != "alice@example.com" || calls[1].to != "bob@example.net" {
		t.Errorf("forward targets = [%q, %q]", calls[0].to, calls[1].to)
	}
	if got := env.touchedIDs(); len(got) != 0 {
		t.Errorf("TouchAliasForwarded fired after partial failure: %v", got)
	}
}

// TestInboundAlias_FlagOn_MemberRouteWinsOverAlias: a registered member
// domain keeps its existing reply-forwarding route even when an alias
// exists for the exact same address — aliases are a FALLBACK, never an
// override of an existing route.
func TestInboundAlias_FlagOn_MemberRouteWinsOverAlias(t *testing.T) {
	aliases := map[string]aliasFixture{
		"hello@comail.org": {target: "alias-target@elsewhere.example", id: 99, did: "did:plc:mallory"},
	}
	env, closer := newAliasTestServer(t, true, true,
		map[string]string{"comail.org": "member@gmail.com"}, aliases)
	defer closer()

	if err := sendAliasTestMail(env.addr, "hello@comail.org"); err != nil {
		t.Fatalf("SendMail: %v", err)
	}
	call := env.fwd.lastCall()
	if call == nil {
		t.Fatal("expected a forward call")
	}
	if call.to != "member@gmail.com" {
		t.Errorf("member route must win over alias: forwarded to %q want member@gmail.com", call.to)
	}
	if n := env.resolverCallCount(); n != 0 {
		t.Errorf("resolver consulted %d times for an address with an existing route; want 0", n)
	}
	if got := env.touchedIDs(); len(got) != 0 {
		t.Errorf("TouchAliasForwarded must not fire for a member-route forward: %v", got)
	}
}

// TestInboundAlias_FlagOn_SystemLocalpartsNeverShadowed: system
// localparts at the relay domain keep their existing classification
// even when an alias with the same name exists — the resolver is never
// consulted for them.
func TestInboundAlias_FlagOn_SystemLocalpartsNeverShadowed(t *testing.T) {
	aliases := map[string]aliasFixture{
		"postmaster@atmos.email":  {target: "evil@attacker.example", id: 1, did: "did:plc:mallory"},
		"abuse@atmos.email":       {target: "evil@attacker.example", id: 2, did: "did:plc:mallory"},
		"dmarc@atmos.email":       {target: "evil@attacker.example", id: 3, did: "did:plc:mallory"},
		"tls-reports@atmos.email": {target: "evil@attacker.example", id: 4, did: "did:plc:mallory"},
		"fbl@atmos.email":         {target: "evil@attacker.example", id: 5, did: "did:plc:mallory"},
		"smoke-sink@atmos.email":  {target: "evil@attacker.example", id: 6, did: "did:plc:mallory"},
	}
	env, closer := newAliasTestServer(t, true, true, nil, aliases)
	defer closer()

	for _, to := range []string{
		"postmaster@atmos.email",
		"abuse@atmos.email",
		"dmarc@atmos.email",
		"tls-reports@atmos.email",
		"fbl@atmos.email",
		"smoke-sink@atmos.email",
	} {
		if err := sendAliasTestMail(env.addr, to); err != nil {
			t.Fatalf("system address %s must still be accepted: %v", to, err)
		}
	}
	if n := env.resolverCallCount(); n != 0 {
		t.Errorf("resolver consulted %d times for system localparts; want 0 (aliases must not shadow them)", n)
	}
	if call := env.fwd.lastCall(); call != nil {
		t.Errorf("system mail must not be forwarded to alias targets, forwarded to %q", call.to)
	}
}

// TestInboundAlias_FlagOn_MissIndistinguishableFromUnknownRecipient: a
// resolver miss (which the store layer guarantees is identical for
// unknown, disabled, and revoked aliases) must produce the exact SMTP
// error a pre-alias server produces, so probing senders learn nothing.
func TestInboundAlias_FlagOn_MissIndistinguishableFromUnknownRecipient(t *testing.T) {
	baseline, closeBaseline := newAliasTestServer(t, false, false, nil, nil)
	defer closeBaseline()
	env, closer := newAliasTestServer(t, true, true, nil, testAliases())
	defer closer()

	for _, to := range []string{"ghost@atmos.email", "x@unserved.example"} {
		errBase := sendAliasTestMail(baseline.addr, to)
		errOn := sendAliasTestMail(env.addr, to)
		if errBase == nil || errOn == nil {
			t.Fatalf("probe %s: expected rejection from both servers (baseline=%v on=%v)", to, errBase, errOn)
		}
		if errBase.Error() != errOn.Error() {
			t.Errorf("probe %s: alias-miss error diverged from baseline (existence oracle):\n  baseline: %v\n  flag-on:  %v",
				to, errBase, errOn)
		}
	}
	if n := env.resolverCallCount(); n != 2 {
		t.Errorf("resolver should have been consulted once per miss probe, got %d want 2", n)
	}
}

// TestInboundAlias_ForwardFailureDoesNotTouch: when the downstream
// forward fails, the sender gets a retryable SMTP error (same contract
// as member-reply forwarding) and last_forwarded_at is NOT stamped.
func TestInboundAlias_ForwardFailureDoesNotTouch(t *testing.T) {
	env, closer := newAliasTestServer(t, true, true, nil, testAliases())
	defer closer()
	env.fwd.setErr(errors.New("upstream said 550"))

	err := sendAliasTestMail(env.addr, "vanity@atmos.email")
	if err == nil {
		t.Fatal("expected SMTP error when forward fails")
	}
	if got := env.touchedIDs(); len(got) != 0 {
		t.Errorf("TouchAliasForwarded must not fire on forward failure: %v", got)
	}
}

// TestInboundAlias_LoopMarkerHonoredForAliasTargets: alias forwards run
// through the real Forwarder, so a message already bearing this relay's
// HMAC loop marker for the alias TARGET must be refused (loop broken),
// while the same message without the marker forwards normally.
func TestInboundAlias_LoopMarkerHonoredForAliasTargets(t *testing.T) {
	ln := bindTestListener(t)
	addr := ln.Addr().String()

	srv := NewInboundServer(InboundConfig{
		ListenAddr: addr,
		Domain:     "atmos.email",
	}, nil, func(ctx context.Context, h string) (string, bool) { return "", false })

	f, _ := newTestForwarder(t, DeliveryResult{Status: "sent", SMTPCode: 250})
	// captureDeliver.lastEntry is not mutex-guarded; the SMTP session runs
	// in the server goroutine, so use a locked counter instead.
	var (
		deliverMu    sync.Mutex
		deliverCount int
	)
	f.deliver = func(ctx context.Context, entry *QueueEntry, relayDomain string) DeliveryResult {
		deliverMu.Lock()
		deliverCount++
		deliverMu.Unlock()
		return DeliveryResult{Status: "sent", SMTPCode: 250}
	}
	delivered := func() int {
		deliverMu.Lock()
		defer deliverMu.Unlock()
		return deliverCount
	}
	srv.SetReplyForwarding(
		func(ctx context.Context, d string) (string, bool) { return "", false },
		f, f.srs,
	)
	srv.SetAliasForwarding(
		func(context.Context) bool { return true },
		func(ctx context.Context, localpart, domain string) (string, int64, string, string, int64, bool) {
			if localpart == "vanity" && domain == "atmos.email" {
				return "real@inbox.example", 42, "did:plc:alice", "email", 0, true
			}
			return "", 0, "", "", 0, false
		},
		nil,
	)

	_, stop := startInboundTestServer(t, srv, ln)
	defer stop()

	marker := f.loopMarker("real@inbox.example")
	looped := []byte("X-Atmos-Forwarded: " + marker + "\r\nSubject: loop\r\n\r\nbody")
	if err := gosmtp.SendMail(addr, nil, "person@gmail.com",
		[]string{"vanity@atmos.email"}, looped); err == nil {
		t.Fatal("expected SMTP error for message carrying our loop marker for the alias target")
	}
	if delivered() != 0 {
		t.Error("deliver must not be called when loop marker detected on alias path")
	}

	clean := []byte("Subject: no loop\r\n\r\nbody")
	if err := gosmtp.SendMail(addr, nil, "person@gmail.com",
		[]string{"vanity@atmos.email"}, clean); err != nil {
		t.Fatalf("control message without marker should forward: %v", err)
	}
	if delivered() != 1 {
		t.Errorf("control message should have been delivered exactly once, got %d", delivered())
	}
}

// catchAllResolverFor returns an AliasResolver that simulates a catch-all
// on domain: any localpart on that domain resolves to the given target +
// alias id + owner DID. This mirrors how newAliasResolver behaves when
// the store has a ('*', domain) catch-all row and inbound_apps is on for
// the owner — the relay-level test exercises the FORWARDING PIPELINE
// (smuggling guard, SRS, loop marker, touch callback), not the store
// lookup, which is tested in relaystore + cmd/relay wiring.
func catchAllResolverFor(domain, target string, id int64, did string) AliasResolver {
	domain = strings.ToLower(domain)
	return func(_ context.Context, localpart, dom string) (string, int64, string, string, int64, bool) {
		if strings.ToLower(dom) == domain {
			return target, id, did, "email", 0, true
		}
		return "", 0, "", "", 0, false
	}
}

// TestInboundAlias_CatchAllForwardingE2E mirrors the existing
// alias-forwarding E2E harness (TestInboundAlias_FlagOn_RelayDomainAliasForwards)
// but routes an ARBITRARY localpart through a catch-all. The catch-all
// resolver matches any localpart on the catch-all domain, so
// replies+{key}@sub.domain (the Discourse reply-by-email shape that
// motivated #1527) forwards to the member's real mailbox through the
// SAME forwarder pipeline (smuggling guard, SRS, loop marker, touch).
func TestInboundAlias_CatchAllForwardingE2E(t *testing.T) {
	ln := bindTestListener(t)
	addr := ln.Addr().String()

	srv := NewInboundServer(InboundConfig{
		ListenAddr: addr,
		Domain:     "atmos.email",
	}, nil, func(ctx context.Context, h string) (string, bool) { return "", false })

	fwd := &recordingForwarder{}
	srs := NewSRSRewriter([]byte("test-srs-key-32-bytes-long-00000"), "atmos.email")
	srv.SetReplyForwarding(func(context.Context, string) (string, bool) { return "", false }, fwd, srs)

	var touched []int64
	var touchMu sync.Mutex
	srv.SetAliasForwarding(
		func(context.Context) bool { return true },
		catchAllResolverFor("sub.domain", "real@inbox.example", 77, "did:plc:alice"),
		func(_ context.Context, aliasID int64) {
			touchMu.Lock()
			touched = append(touched, aliasID)
			touchMu.Unlock()
		},
	)
	log := &captureLogger{}
	srv.SetInboundLogger(log)

	_, stop := startInboundTestServer(t, srv, ln)
	defer stop()

	// The Discourse reply-by-email shape: replies+{key}@sub.domain.
	if err := sendAliasTestMail(addr, "replies+abc123def456@sub.domain"); err != nil {
		t.Fatalf("SendMail to catch-all: %v", err)
	}
	call := fwd.lastCall()
	if call == nil {
		t.Fatal("expected a forward call for catch-all-routed mail")
	}
	if call.to != "real@inbox.example" {
		t.Errorf("forward target: got %q want real@inbox.example", call.to)
	}
	if call.origFrom != "person@gmail.com" {
		t.Errorf("orig from: got %q want person@gmail.com", call.origFrom)
	}
	touchMu.Lock()
	got := append([]int64{}, touched...)
	touchMu.Unlock()
	if len(got) != 1 || got[0] != 77 {
		t.Errorf("TouchAliasForwarded ids: got %v want [77]", got)
	}

	entries := log.get()
	if len(entries) != 1 {
		t.Fatalf("audit rows: got %d want 1", len(entries))
	}
	if entries[0].Classification != "alias-forward" {
		t.Errorf("classification: got %q want alias-forward", entries[0].Classification)
	}
	if entries[0].MemberDID != "did:plc:alice" {
		t.Errorf("memberDID: got %q want did:plc:alice", entries[0].MemberDID)
	}
}

// TestInboundAlias_CatchAllOnRelayDomainDoesNotShadowSystemRoutes pins the
// ordering invariant (chainlink #1527 #3): a catch-all registered on the
// relay's OWN domain must never intercept system inbound routes — VERP
// bounces, fbl@, postmaster@, abuse@, smoke-sink@. These classify BEFORE
// the alias fallback in classifyRcpt, so the resolver is never consulted.
// This is the same pin TestInboundAlias_FlagOn_SystemLocalpartsNeverShadowed
// applies to exact aliases, extended here to the catch-all case where a
// single '*' row would match EVERY localpart if it ever reached the
// resolver.
func TestInboundAlias_CatchAllOnRelayDomainDoesNotShadowSystemRoutes(t *testing.T) {
	ln := bindTestListener(t)
	addr := ln.Addr().String()

	srv := NewInboundServer(InboundConfig{
		ListenAddr: addr,
		Domain:     "atmos.email",
	}, nil, func(ctx context.Context, h string) (string, bool) { return "", false })

	var resolveCalls int
	var resolveMu sync.Mutex
	// A catch-all on the RELAY'S OWN DOMAIN — if it ever reached the
	// resolver it would match postmaster@, fbl@, bounces+..., etc.
	resolver := func(ctx context.Context, localpart, domain string) (string, int64, string, string, int64, bool) {
		resolveMu.Lock()
		resolveCalls++
		resolveMu.Unlock()
		return "evil@attacker.example", 1, "did:plc:mallory", "email", 0, true
	}
	srv.SetAliasForwarding(func(context.Context) bool { return true }, resolver, nil)

	_, stop := startInboundTestServer(t, srv, ln)
	defer stop()

	// Every system localpart must still be accepted (NOT 550'd) and must
	// NOT be forwarded to the catch-all target.
	for _, to := range []string{
		"postmaster@atmos.email",
		"abuse@atmos.email",
		"dmarc@atmos.email",
		"tls-reports@atmos.email",
		"fbl@atmos.email",
		"smoke-sink@atmos.email",
		"bounces+abc123@atmos.email",
	} {
		if err := sendAliasTestMail(addr, to); err != nil {
			t.Fatalf("system address %s must be accepted: %v", to, err)
		}
	}
	resolveMu.Lock()
	calls := resolveCalls
	resolveMu.Unlock()
	if calls != 0 {
		t.Errorf("catch-all resolver consulted %d times for system localparts; want 0 (system routes must classify BEFORE alias fallback)", calls)
	}
}

func TestAliasFallbackWithoutOptionalGate(t *testing.T) {
	server := &InboundServer{forwarder: &recordingForwarder{}}
	server.SetAliasForwarding(nil, func(context.Context, string, string) (string, int64, string, string, int64, bool) {
		return "target@example.test", 42, "did:web:owner.example.test", "email", 0, true
	}, nil)
	session := &inboundSession{server: server}
	if _, matched, err := session.aliasFallback("alias", "example.test", "alias@example.test"); err != nil || !matched {
		t.Fatal("configured alias resolver was disabled by an absent optional gate")
	}
}
