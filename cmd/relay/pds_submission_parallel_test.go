// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

// fakeMXFleet answers SMTP for every recipient domain over net.Pipe. Each
// domain's MX is "mx.<domain>". It records the order of RCPT commands per
// domain and the peak number of sessions open at once.
type fakeMXFleet struct {
	t *testing.T
	// rcptReply gives the reply to RCPT TO for a recipient; "" means 250.
	rcptReply func(recipient string) string
	// hold, when set, is called after RCPT is accepted and before DATA. It can
	// block to keep the session open.
	hold func(domain string)

	mu             sync.Mutex
	open           int
	peak           int
	rcpts          map[string][]string
	messages       map[string]int
	lookups, dials map[string]int
}

func newFakeMXFleet(t *testing.T) *fakeMXFleet {
	return &fakeMXFleet{t: t, rcpts: map[string][]string{}, messages: map[string]int{}, lookups: map[string]int{}, dials: map[string]int{}}
}

// countedConn counts a session as open until the relay closes its side, so
// the open and peak counts follow the relay's own connections and do not
// depend on when the fake server's goroutine gets to run.
type countedConn struct {
	net.Conn
	fleet *fakeMXFleet
	once  sync.Once
}

func (c *countedConn) Close() error {
	c.once.Do(func() {
		c.fleet.mu.Lock()
		c.fleet.open--
		c.fleet.mu.Unlock()
	})
	return c.Conn.Close()
}

func (f *fakeMXFleet) lookup(_ context.Context, domain string) ([]*net.MX, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookups[domain]++
	return []*net.MX{{Host: "mx." + domain}}, nil
}

func (f *fakeMXFleet) dial(_ context.Context, address string) (net.Conn, error) {
	host := address
	if h, _, err := net.SplitHostPort(address); err == nil {
		host = h
	}
	domain := strings.TrimPrefix(host, "mx.")
	client, server := net.Pipe()
	f.mu.Lock()
	f.dials[domain]++
	f.open++
	f.peak = max(f.peak, f.open)
	f.mu.Unlock()
	go func() {
		defer server.Close()
		r := bufio.NewReader(server)
		fmt.Fprintf(server, "220 %s ESMTP\r\n", host)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO "):
				fmt.Fprintf(server, "250-%s\r\n250 DSN\r\n", host)
			case strings.HasPrefix(line, "MAIL FROM:"):
				fmt.Fprint(server, "250 ok\r\n")
			case strings.HasPrefix(line, "RCPT TO:"):
				recipient := strings.TrimSuffix(strings.TrimPrefix(strings.Fields(line)[1], "TO:<"), ">")
				f.mu.Lock()
				f.rcpts[domain] = append(f.rcpts[domain], recipient)
				f.mu.Unlock()
				reply := ""
				if f.rcptReply != nil {
					reply = f.rcptReply(recipient)
				}
				if reply != "" {
					fmt.Fprint(server, reply+"\r\n")
					continue
				}
				if f.hold != nil {
					f.hold(domain)
				}
				fmt.Fprint(server, "250 ok\r\n")
			case line == "DATA\r\n":
				fmt.Fprint(server, "354 go\r\n")
				for {
					line, err = r.ReadString('\n')
					if err != nil {
						return
					}
					if line == ".\r\n" {
						break
					}
				}
				f.mu.Lock()
				f.messages[domain]++
				f.mu.Unlock()
				fmt.Fprint(server, "250 ok\r\n")
			case strings.HasPrefix(line, "QUIT"), strings.HasPrefix(line, "RSET"):
				fmt.Fprint(server, "221 bye\r\n")
				return
			default:
				return
			}
		}
	}()
	return &countedConn{Conn: client, fleet: f}, nil
}

// pdsParallelRig wires a real delivery queue with fake MX servers behind the
// /internal/pds-submission handler.
type pdsParallelRig struct {
	*rfc8058TestRig
	host  *fakePDSAttemptHost
	fleet *fakeMXFleet
	key   atcrypto.PrivateKey
}

func newPDSParallelRig(t *testing.T) *pdsParallelRig {
	t.Helper()
	store := relaystoretest.NewWithPIIKey(t, relaystore.PIIKey(bytes.Repeat([]byte{7}, 32)))
	rig := &rfc8058TestRig{sendAPITestRig: newSendAPITestRigWithStore(t, store).withPipeline(t), spool: relay.NewSpool(t.TempDir())}
	key := rig.withServiceAuth(t)
	rig.h.pdsInboxIssuer = xrpcTestAppDID
	fleet := newFakeMXFleet(t)
	host := &fakePDSAttemptHost{state: pdsState{Intent: pdsIntent{OperationID: "op", Sender: "alice@" + rig.domain}}, raw: []byte(minimalRFC5322(rig.domain))}
	rig.h.pdsHost = host
	q := relay.NewQueue(nil, relay.QueueConfig{
		RelayDomain: "relay.example.test",
		ReleaseAuthorizer: rig.h.releaseAuthorizer(authoritativeMemberSafetyPolicyCheck(rig.h.accounts, rig.h.ospreyEnforcer, memberSafetyPolicyDeps{
			labels: rig.h.labelChecker, domainControlCheck: rig.h.senderDomainControlErr,
		})),
		LookupMX: fleet.lookup,
		DialMX:   fleet.dial,
	})
	q.SetSpool(rig.spool)
	rig.h.queue = q
	return &pdsParallelRig{rfc8058TestRig: rig, host: host, fleet: fleet, key: key}
}

// submit posts one PDS send for recipients and returns the outcomes Relay
// answered with, in answer order.
func (r *pdsParallelRig) submit(t *testing.T, ctx context.Context, operation string, recipients []string) (int, []pdsOutcome) {
	t.Helper()
	r.host.state.Intent.OperationID = operation
	claims := xrpcClaims("pds-" + operation)
	claims["lxm"] = pdsSubmissionMethod
	list, _ := json.Marshal(recipients)
	body := fmt.Sprintf(`{"actorDid":%q,"operationId":%q,"requestDigest":"digest","targetDigest":%q,"attempt":1,"recipients":%s}`, r.did, operation, pdsTargetDigest(pdsTarget{RepoDID: r.did}), list)
	req := httptest.NewRequest(http.MethodPost, "/internal/pds-submission", strings.NewReader(body)).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, r.key, claims))
	rec := httptest.NewRecorder()
	r.h.HandlePDSSubmission(rec, req)
	var answer struct {
		Outcomes []pdsOutcome `json:"outcomes"`
	}
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
			t.Fatalf("decode answer: %v; body=%s", err, rec.Body.String())
		}
	}
	return rec.Code, answer.Outcomes
}

// waitForOverlap blocks until at least two MX sessions are open at once, so a
// test proves overlap without a fixed sleep. It gives up after 5 s, and the
// test then fails on the peak check.
func (f *fakeMXFleet) waitForOverlap() {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		f.mu.Lock()
		peak := f.peak
		f.mu.Unlock()
		if peak >= 2 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (f *fakeMXFleet) snapshot() (peak, open int, rcpts map[string][]string, messages map[string]int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rcpts = map[string][]string{}
	for domain, list := range f.rcpts {
		rcpts[domain] = append([]string(nil), list...)
	}
	messages = map[string]int{}
	for domain, n := range f.messages {
		messages[domain] = n
	}
	return f.peak, f.open, rcpts, messages
}

// A PDS send to several domains goes through the real delivery queue and real
// SMTP sessions. Each recipient gets its own answer in request order, one
// domain is delivered in recipient order, and other domains overlap.
func TestPDSSubmissionDeliversDomainsInParallelAndAnswersEachRecipient(t *testing.T) {
	rig := newPDSParallelRig(t)
	rig.fleet.rcptReply = func(recipient string) string {
		switch recipient {
		case "gone@bounce.example":
			return "550 5.1.1 no such user"
		case "later@busy.example":
			return "451 4.2.0 try again later"
		}
		return ""
	}
	rig.fleet.hold = func(string) { rig.fleet.waitForOverlap() }
	recipients := []string{
		"ok@a.example",
		"gone@bounce.example",
		"later@busy.example",
		"first@same.example",
		"second@same.example",
		"third@same.example",
		"ok@f.example",
	}
	code, outcomes := rig.submit(t, t.Context(), "parallel", recipients)
	if code != http.StatusOK || len(outcomes) != len(recipients) {
		t.Fatalf("status=%d outcomes=%+v", code, outcomes)
	}
	want := []struct {
		status string
		code   int
	}{{"accepted", 250}, {"rejected", 550}, {"retry", 451}, {"accepted", 250}, {"accepted", 250}, {"accepted", 250}, {"accepted", 250}}
	for i, outcome := range outcomes {
		if outcome.Recipient != recipients[i] || outcome.Status != want[i].status || outcome.SMTPCode != want[i].code {
			t.Errorf("outcome %d = %+v, want %s %s %d", i, outcome, recipients[i], want[i].status, want[i].code)
		}
	}
	if len(rig.host.last) != len(recipients) {
		t.Fatalf("Inbox got %d outcomes, want %d", len(rig.host.last), len(recipients))
	}
	peak, open, rcpts, messages := rig.fleet.snapshot()
	if peak < 2 || peak > pdsDeliveryConcurrency {
		t.Errorf("peak open SMTP sessions = %d, want 2..%d", peak, pdsDeliveryConcurrency)
	}
	if open != 0 {
		t.Errorf("%d SMTP sessions still open after the answer", open)
	}
	if got := strings.Join(rcpts["same.example"], ","); got != "first@same.example,second@same.example,third@same.example" {
		t.Errorf("same.example deliveries ran in order %s", got)
	}
	for domain, n := range map[string]int{"a.example": 1, "bounce.example": 0, "busy.example": 0, "same.example": 3, "f.example": 1} {
		if messages[domain] != n {
			t.Errorf("%s got %d messages, want %d", domain, messages[domain], n)
		}
	}
	if entries := rig.spooledEntries(t); len(entries) != 0 {
		t.Errorf("PDS send was spooled: %d entries", len(entries))
	}
}

// A slow MX with enough queued recipients to fill every worker slot must
// not stop later recipients at independent domains.
func TestPDSSubmissionSlowDomainDoesNotHoldOthers(t *testing.T) {
	rig := newPDSParallelRig(t)
	release := make(chan struct{})
	var releaseOnce sync.Once
	stopHolding := func() { releaseOnce.Do(func() { close(release) }) }
	finishedOthers := make(chan struct{})
	accepted := make(chan struct{})
	// If the test fails early, still free the held session and wait for the
	// send to end, so nothing outlives the test.
	t.Cleanup(func() { stopHolding(); <-accepted })
	rig.fleet.hold = func(domain string) {
		if domain == "slow.example" {
			select {
			case <-finishedOthers:
			case <-time.After(10 * time.Second):
			}
			<-release
		}
	}
	member := lookupAuthMember(t, rig.sendAPITestRig)
	recipients := []string{
		"stuck@slow.example", "second@slow.example", "third@slow.example", "fourth@slow.example",
		"one@b.example", "two@c.example", "three@d.example",
	}
	var mu sync.Mutex
	done := map[string]bool{}
	resultCh := make(chan []relay.DeliveryResult, 1)
	go func() {
		defer close(accepted)
		results, err := rig.h.acceptPDSWithOutcomes(context.Background(), member, "alice@"+rig.domain, recipients, []byte(minimalRFC5322(rig.domain)), func(ctx context.Context, entry *relay.QueueEntry) relay.DeliveryResult {
			result := rig.h.queue.DeliverPDS(ctx, entry)
			mu.Lock()
			done[entry.To.Email] = true
			if done["one@b.example"] && done["two@c.example"] && done["three@d.example"] {
				select {
				case <-finishedOthers:
				default:
					close(finishedOthers)
				}
			}
			mu.Unlock()
			return result
		})
		if err != nil {
			t.Errorf("accept: %v", err)
		}
		resultCh <- results
	}()
	select {
	case <-finishedOthers:
	case <-time.After(10 * time.Second):
		t.Fatal("other domains waited for the slow one")
	}
	stopHolding()
	results := <-resultCh
	if len(results) != len(recipients) {
		t.Fatalf("results=%+v", results)
	}
	for i, result := range results {
		if result.Recipient != recipients[i] || result.Status != "sent" {
			t.Errorf("result %d = %+v", i, result)
		}
	}
}

// When Inbox gives up on the request, open deliveries are cut off, every
// recipient still gets an answer, and no SMTP session is left open.
func TestPDSSubmissionCancelledRequestEndsEveryDelivery(t *testing.T) {
	rig := newPDSParallelRig(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	held := make(chan struct{}, 8)
	// Held MX sessions stay silent until after the send has answered, so
	// nothing can be delivered once the request is cancelled.
	release := make(chan struct{})
	var releaseOnce sync.Once
	stopHolding := func() { releaseOnce.Do(func() { close(release) }) }
	defer stopHolding()
	rig.fleet.hold = func(string) {
		held <- struct{}{}
		<-release
	}
	member := lookupAuthMember(t, rig.sendAPITestRig)
	recipients := []string{"a@one.example", "b@two.example", "c@three.example", "d@same.example", "e@same.example"}
	resultCh := make(chan []relay.DeliveryResult, 1)
	go func() {
		results, _ := rig.h.acceptPDSWithOutcomes(ctx, member, "alice@"+rig.domain, recipients, []byte(minimalRFC5322(rig.domain)), rig.h.queue.DeliverPDS)
		resultCh <- results
	}()
	for range 2 {
		select {
		case <-held:
		case <-time.After(10 * time.Second):
			t.Fatal("deliveries never reached the MX")
		}
	}
	cancel()
	var results []relay.DeliveryResult
	select {
	case results = <-resultCh:
	case <-time.After(10 * time.Second):
		t.Fatal("send did not end after the request was cancelled")
	}
	if len(results) != len(recipients) {
		t.Fatalf("results=%+v", results)
	}
	for i, result := range results {
		if result.Recipient != recipients[i] || result.Status == "sent" {
			t.Errorf("result %d = %+v, want an unsent answer for %s", i, result, recipients[i])
		}
	}
	stopHolding()
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, open, _, messages := rig.fleet.snapshot()
		if open == 0 {
			for domain, n := range messages {
				if n != 0 {
					t.Errorf("%s got a message after the request was cancelled", domain)
				}
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d SMTP sessions still open after cancel", open)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestPDSSubmissionSharesReleaseAndSMTPWithinOneSend(t *testing.T) {
	rig := newPDSParallelRig(t)
	var checks atomic.Int32
	check := authoritativeMemberSafetyPolicyCheck(rig.h.accounts, rig.h.ospreyEnforcer, memberSafetyPolicyDeps{labels: rig.h.labelChecker, domainControlCheck: rig.h.senderDomainControlErr})
	rig.h.queue.SetReleaseAuthorizer(rig.h.releaseAuthorizer(func(ctx context.Context, did, domain string) error {
		checks.Add(1)
		return check(ctx, did, domain)
	}))
	recipients := []string{"held@one.example"}
	if err := rig.store.InsertSuppression(t.Context(), rig.did, recipients[0], relaystore.SuppressionSourceBounce); err != nil {
		t.Fatal(err)
	}
	for i := range 9 {
		recipients = append(recipients, fmt.Sprintf("user%d@d%d.example", i, i%2))
	}
	for send := 1; send <= 2; send++ {
		code, outcomes := rig.submit(t, t.Context(), fmt.Sprintf("reuse-%d", send), recipients)
		if code != 200 || len(outcomes) != len(recipients) {
			t.Fatalf("status %d, outcomes %+v", code, outcomes)
		}
		for i, o := range outcomes {
			want := "accepted"
			if i == 0 {
				want = "failed"
			}
			if o.Status != want || o.Recipient != recipients[i] {
				t.Fatalf("outcome %d = %+v", i, o)
			}
		}
		if got := int(checks.Load()); got != send {
			t.Errorf("release checks = %d, want %d", got, send)
		}
		for _, domain := range []string{"d0.example", "d1.example"} {
			if rig.fleet.lookups[domain] != send || rig.fleet.dials[domain] != send {
				t.Errorf("%s lookups=%d dials=%d, want %d each", domain, rig.fleet.lookups[domain], rig.fleet.dials[domain], send)
			}
		}
		if rig.fleet.dials["one.example"] != 0 || rig.fleet.open != 0 {
			t.Fatal("suppressed domain contacted or SMTP connection left open")
		}
	}
}
