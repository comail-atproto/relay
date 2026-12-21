// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

// Catch-all alias tests at the relay/inbound level:
// verifies that a catch-all alias (localpart='*') routes arbitrary
// localparts through the forwarding pipeline, and that system inbound
// routes (VERP, postmaster, fbl, smoke-sink) are NOT shadowed by a
// catch-all registered on the relay's own domain.

import (
	"context"
	gosmtp "net/smtp"
	"slices"
	"testing"
)

// catchAllAliases is a fixture set with a catch-all at the relay's own
// domain and one at a foreign domain.
func catchAllAliases() map[string]aliasFixture {
	return map[string]aliasFixture{
		"*@atmos.email":    {target: "catch-all-relay@inbox.example", id: 100, did: "did:plc:catch"},
		"*@vanity.example": {target: "catch-all-foreign@inbox.example", id: 101, did: "did:plc:catch"},
	}
}

// catchAllResolver wraps the standard alias resolver map with catch-all
// fallback: exact match first; on miss, try *@domain. This mirrors the
// store-level ResolveAlias catch-all logic so the relay tests exercise
// the same two-step resolution.
func catchAllResolver(aliases map[string]aliasFixture, callCount *int) func(context.Context, string, string) (string, int64, string, string, int64, bool) {
	return func(ctx context.Context, localpart, domain string) (string, int64, string, string, int64, bool) {
		if callCount != nil {
			*callCount++
		}
		key := localpart + "@" + domain
		if fx, ok := aliases[key]; ok {
			tt := fx.targetType
			if tt == "" {
				tt = "email"
			}
			return fx.target, fx.id, fx.did, tt, fx.webhookEndpointID, true
		}
		// Catch-all fallback
		if fx, ok := aliases["*@"+domain]; ok {
			tt := fx.targetType
			if tt == "" {
				tt = "email"
			}
			return fx.target, fx.id, fx.did, tt, fx.webhookEndpointID, true
		}
		return "", 0, "", "", 0, false
	}
}

// newCatchAllTestServer starts an InboundServer with reply forwarding and
// a catch-all-aware alias resolver. aliases is keyed "localpart@domain"
// (lowercase); a "*@domain" key is the catch-all.
func newCatchAllTestServer(
	t *testing.T,
	enabled bool,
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

	gate := func(context.Context) bool { return enabled }
	resolver := catchAllResolver(aliases, nil)
	onForwarded := func(ctx context.Context, aliasID int64) {
		env.mu.Lock()
		env.touched = append(env.touched, aliasID)
		env.mu.Unlock()
	}
	srv.SetAliasForwarding(gate, resolver, onForwarded)

	_, stop := startInboundTestServer(t, srv, ln)
	return env, stop
}

// TestInboundCatchAll_ForwardsArbitraryLocalpart: a catch-all alias at
// a foreign domain forwards an arbitrary localpart through the same
// forwarder pipeline as exact aliases (envelope-from preserved, touch
// callback fired, audit row attributed to the catch-all owner's DID).
func TestInboundCatchAll_ForwardsArbitraryLocalpart(t *testing.T) {
	env, closer := newCatchAllTestServer(t, true, nil, catchAllAliases())
	defer closer()

	if err := sendAliasTestMail(env.addr, "discourse+reply-key-abc123@vanity.example"); err != nil {
		t.Fatalf("SendMail to catch-all: %v", err)
	}
	call := env.fwd.lastCall()
	if call == nil {
		t.Fatal("expected a forward call for catch-all alias")
	}
	if call.to != "catch-all-foreign@inbox.example" {
		t.Errorf("forward target: got %q want catch-all-foreign@inbox.example", call.to)
	}
	if call.origFrom != "person@gmail.com" {
		t.Errorf("orig from: got %q want person@gmail.com", call.origFrom)
	}
	if got := env.touchedIDs(); len(got) != 1 || got[0] != 101 {
		t.Errorf("TouchAliasForwarded ids: got %v want [101]", got)
	}
	entries := env.log.get()
	if len(entries) != 1 {
		t.Fatalf("audit rows: got %d want 1", len(entries))
	}
	if entries[0].Classification != "alias-forward" {
		t.Errorf("classification: got %q want alias-forward", entries[0].Classification)
	}
	if entries[0].MemberDID != "did:plc:catch" {
		t.Errorf("memberDID: got %q want did:plc:catch", entries[0].MemberDID)
	}
}

// TestInboundCatchAll_ExactBeatsCatchAll: when both an exact alias and
// a catch-all exist at the same domain, the exact match wins and the
// catch-all is never consulted for that address.
func TestInboundCatchAll_ExactBeatsCatchAll(t *testing.T) {
	aliases := map[string]aliasFixture{
		"shop@vanity.example": {target: "sales@inbox.example,orders@inbox.example", id: 200, did: "did:plc:owner"},
		"*@vanity.example":    {target: "owner@inbox.example,office@inbox.example", id: 201, did: "did:plc:owner"},
	}
	env, closer := newCatchAllTestServer(t, true, map[string]string{"vanity.example": ""}, aliases)
	defer closer()

	for _, address := range []string{"shop@vanity.example", "other@vanity.example"} {
		if err := sendAliasTestMail(env.addr, address); err != nil {
			t.Fatal(err)
		}
	}
	var recipients []string
	for _, call := range env.fwd.callsSnapshot() {
		recipients = append(recipients, call.to)
	}
	if want := []string{"sales@inbox.example", "orders@inbox.example", "owner@inbox.example", "office@inbox.example"}; !slices.Equal(recipients, want) {
		t.Errorf("forwarded to %v, want %v", recipients, want)
	}
	if got := env.touchedIDs(); !slices.Equal(got, []int64{200, 201}) {
		t.Errorf("touch ids: got %v want [200 201]", got)
	}
}

// TestInboundCatchAll_DoesNotShadowSystemRoutes: a catch-all
// registered on the relay's OWN domain must not intercept system
// routes — VERP bounces, SRS bounces, postmaster/abuse, fbl, and
// smoke-sink must all resolve BEFORE the alias fallback. The resolver
// is never consulted for these system localparts.
func TestInboundCatchAll_DoesNotShadowSystemRoutes(t *testing.T) {
	var resolverCalls int
	aliases := map[string]aliasFixture{
		"*@atmos.email": {target: "evil-catchall@attacker.example", id: 666, did: "did:plc:mallory"},
	}

	ln := bindTestListener(t)
	addr := ln.Addr().String()

	srv := NewInboundServer(InboundConfig{
		ListenAddr: addr,
		Domain:     "atmos.email",
	}, nil, func(ctx context.Context, h string) (string, bool) { return "", false })

	srs := NewSRSRewriter([]byte("test-srs-key-32-bytes-long-00000"), "atmos.email")
	fwd := &recordingForwarder{}
	srv.SetReplyForwarding(
		func(ctx context.Context, d string) (string, bool) { return "", false },
		fwd, srs,
	)
	srv.SetAliasForwarding(
		func(context.Context) bool { return true },
		catchAllResolver(aliases, &resolverCalls),
		nil,
	)

	_, stop := startInboundTestServer(t, srv, ln)
	defer stop()

	// System localparts must be accepted (not forwarded to the
	// catch-all target). The catch-all resolver must never be called.
	systemAddrs := []string{
		"postmaster@atmos.email",
		"abuse@atmos.email",
		"dmarc@atmos.email",
		"tls-reports@atmos.email",
		"fbl@atmos.email",
		"smoke-sink@atmos.email",
		"bounces+abc123@atmos.email",
	}
	for _, to := range systemAddrs {
		err := gosmtp.SendMail(addr, nil, "person@gmail.com",
			[]string{to}, []byte("Subject: system\r\n\r\nbody"))
		if err != nil {
			// Some system addresses return errors from the Data handler
			// (e.g., FBL processing). That's fine — the point is they
			// must NOT be forwarded to the catch-all target.
			_ = err
		}
	}
	if resolverCalls != 0 {
		t.Errorf("catch-all resolver called %d times for system localparts; want 0 (system routes must resolve BEFORE alias layer)", resolverCalls)
	}
	if call := fwd.lastCall(); call != nil {
		t.Errorf("system mail must not be forwarded to catch-all target, forwarded to %q", call.to)
	}
}

// TestInboundCatchAll_MissByteIdenticalToBaseline: a miss (no exact,
// no catch-all) must produce the exact same SMTP error as a server
// with no alias support — the existence oracle posture (#1081) is
// preserved even with catch-all resolution enabled.
func TestInboundCatchAll_MissByteIdenticalToBaseline(t *testing.T) {
	baseline, closeBaseline := newAliasTestServer(t, false, false, nil, nil)
	defer closeBaseline()

	// Catch-all server with a catch-all on one domain but not on the
	// probe domain.
	aliases := map[string]aliasFixture{
		"*@vanity.example": {target: "catch@inbox.example", id: 300, did: "did:plc:c"},
	}
	catchall, closeCatchall := newCatchAllTestServer(t, true, nil, aliases)
	defer closeCatchall()

	// Probe a domain with NO catch-all and no exact alias.
	probe := "ghost@unserved.example"
	errBase := sendAliasTestMail(baseline.addr, probe)
	errCatch := sendAliasTestMail(catchall.addr, probe)
	if errBase == nil {
		t.Fatalf("baseline unexpectedly accepted %s", probe)
	}
	if errCatch == nil {
		t.Fatalf("catch-all server unexpectedly accepted %s", probe)
	}
	if errBase.Error() != errCatch.Error() {
		t.Errorf("miss error diverged from baseline (existence oracle):\n  baseline: %v\n  catch-all: %v",
			errBase, errCatch)
	}
}
