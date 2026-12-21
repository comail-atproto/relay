// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-smtp"

	"github.com/comail-atproto/comail-relay/pkg/appcontrol"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

const (
	aliasTestToken  = "synthetic-inbox-alias-sender-token-000000"
	aliasTestActor  = "did:plc:cccccccccccccccccccccccc"
	aliasTestDomain = "alias.example.test"
)

// startInboxAliasAuthority serves the Inbox side of the alias-sender contract.
func startInboxAliasAuthority(t *testing.T, decide func(context.Context, inboxAliasSenderRequest) (inboxAliasSenderResponse, error)) (*appcontrol.Client, *atomic.Int32) {
	t.Helper()
	calls := &atomic.Int32{}
	server, err := appcontrol.NewServer("inbox-alias-sender", aliasTestToken, nil)
	if err != nil {
		t.Fatal(err)
	}
	appcontrol.Register(server, "AuthorizeAliasSender", func(ctx context.Context, in inboxAliasSenderRequest) (inboxAliasSenderResponse, error) {
		calls.Add(1)
		return decide(ctx, in)
	})
	dir, err := os.MkdirTemp("/tmp", "ias-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "authority.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	httpServer := &http.Server{Handler: server}
	go httpServer.Serve(l)
	t.Cleanup(func() { _ = httpServer.Close() })
	wire, err := appcontrol.NewClient(path, "inbox-alias-sender", aliasTestToken, 300*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(wire.Close)
	return wire, calls
}

func decideAlias(decision string) func(context.Context, inboxAliasSenderRequest) (inboxAliasSenderResponse, error) {
	return func(context.Context, inboxAliasSenderRequest) (inboxAliasSenderResponse, error) {
		return inboxAliasSenderResponse{Decision: decision, Reason: "synthetic"}, nil
	}
}

func failAlias(context.Context, inboxAliasSenderRequest) (inboxAliasSenderResponse, error) {
	return inboxAliasSenderResponse{}, errors.New("synthetic store failure")
}

func slowAlias(ctx context.Context, _ inboxAliasSenderRequest) (inboxAliasSenderResponse, error) {
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
	}
	return inboxAliasSenderResponse{Decision: "allow"}, nil
}

func smtpCode(err error) int {
	var response *smtp.SMTPError
	if errors.As(err, &response) {
		return response.Code
	}
	return 0
}

func TestInboxAliasSenderClientMapsDecisions(t *testing.T) {
	var seen inboxAliasSenderRequest
	var mu sync.Mutex
	for _, tc := range []struct {
		name   string
		decide func(context.Context, inboxAliasSenderRequest) (inboxAliasSenderResponse, error)
		code   int
	}{
		{"allow", decideAlias("allow"), 0},
		{"refuse", decideAlias("refuse"), 553},
		{"unknown decision", decideAlias("maybe"), 451},
		{"empty decision", decideAlias(""), 451},
		{"authority error", failAlias, 451},
		{"authority timeout", slowAlias, 451},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire, calls := startInboxAliasAuthority(t, func(ctx context.Context, in inboxAliasSenderRequest) (inboxAliasSenderResponse, error) {
				mu.Lock()
				seen = in
				mu.Unlock()
				return tc.decide(ctx, in)
			})
			err := authorizeInboxAliasSender(t.Context(), wire, aliasTestActor, "member@"+aliasTestDomain)
			if smtpCode(err) != tc.code || (tc.code == 0) != (err == nil) || calls.Load() != 1 {
				t.Fatalf("err=%v calls=%d, want code %d", err, calls.Load(), tc.code)
			}
			var response *smtp.SMTPError
			if tc.code == 553 && (!errors.As(err, &response) || response.EnhancedCode != (smtp.EnhancedCode{5, 7, 1}) || !pdsPermanentError(err)) {
				t.Fatalf("refusal is not a permanent 5.7.1: %v", err)
			}
			if tc.code == 451 && pdsPermanentError(err) {
				t.Fatalf("authority failure was permanent: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if seen.DID != aliasTestActor || seen.Sender != "member@"+aliasTestDomain {
				t.Fatalf("authority saw %+v", seen)
			}
		})
	}
}

func TestInboxAliasSenderConfigurationIsOptIn(t *testing.T) {
	directory := t.TempDir()
	tokenFile := filepath.Join(directory, "token")
	if err := os.WriteFile(tokenFile, []byte(aliasTestToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(directory, "alias.sock")
	const owner = "did:plc:aaaaaaaaaaaaaaaatodnsbsg"
	for _, tc := range []struct {
		name string
		cfg  RelayConfig
		ok   bool
		on   bool
	}{
		{"unset", RelayConfig{}, true, false},
		{"unset with hosted signer", RelayConfig{PDSHostedDomainOwner: owner}, true, false},
		{"socket only", RelayConfig{InboxAliasSenderSocket: socket, PDSHostedDomainOwner: owner}, false, false},
		{"token only", RelayConfig{InboxAliasSenderTokenFile: tokenFile, PDSHostedDomainOwner: owner}, false, false},
		{"no hosted signer", RelayConfig{InboxAliasSenderSocket: socket, InboxAliasSenderTokenFile: tokenFile}, false, false},
		{"missing token file", RelayConfig{InboxAliasSenderSocket: socket, InboxAliasSenderTokenFile: filepath.Join(directory, "missing"), PDSHostedDomainOwner: owner}, false, false},
		{"relative socket", RelayConfig{InboxAliasSenderSocket: "alias.sock", InboxAliasSenderTokenFile: tokenFile, PDSHostedDomainOwner: owner}, false, false},
		{"complete", RelayConfig{InboxAliasSenderSocket: socket, InboxAliasSenderTokenFile: tokenFile, PDSHostedDomainOwner: owner}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &submissionHandler{}
			err := h.configureInboxAliasSender(&tc.cfg)
			if (err == nil) != tc.ok || (h.inboxAliasSenders != nil) != tc.on {
				t.Fatalf("err=%v configured=%v", err, h.inboxAliasSenders != nil)
			}
			if h.inboxAliasSenders != nil {
				h.inboxAliasSenders.Close()
			}
		})
	}
}

func pdsCapabilitiesResponse(t *testing.T, rig *sendAPITestRig, actor, mailbox string) *httptest.ResponseRecorder {
	t.Helper()
	key := rig.withServiceAuth(t)
	rig.h.pdsInboxIssuer = xrpcTestAppDID
	rig.h.pdsHost = &fakePDSAttemptHost{}
	rig.h.queue = relay.NewQueue(nil, relay.QueueConfig{ReleaseAuthorizer: func(context.Context, *relay.QueueEntry) error { return nil }})
	claims := xrpcClaims("pds-capability-" + actor + mailbox)
	claims["lxm"] = pdsCapabilitiesMethod
	body := fmt.Sprintf(`{"actorDid":%q,"targetDigest":%q}`, actor, pdsTargetDigest(pdsTarget{RepoDID: actor}))
	req := httptest.NewRequest(http.MethodPost, "/internal/pds-submission/capabilities", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
	if mailbox != "" {
		req.Header.Set("X-Comail-Inbox-Mailbox", mailbox)
	}
	rec := httptest.NewRecorder()
	rig.h.HandlePDSCapabilities(rec, req)
	return rec
}

func TestPDSCapabilitiesReportAliasSendersOnlyWhenConfigured(t *testing.T) {
	const unchanged = `{"version":1,"nativeSubmission":true}` + "\n"
	const withAliases = `{"version":1,"nativeSubmission":true,"aliasSenders":true}` + "\n"
	for _, tc := range []struct {
		name       string
		configured bool
		mailbox    string
		want       string
	}{
		{"unset hosted mailbox", false, "carol@comail.at", unchanged},
		{"unset member", false, "", unchanged},
		{"configured hosted mailbox", true, "carol@comail.at", withAliases},
		// Alias senders exist only beside an Inbox mailbox.
		{"configured member", true, "", unchanged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newInboxWarmingTestRig(t)
			actor := rig.did
			if tc.mailbox != "" {
				actor = aliasTestActor
			}
			calls := &atomic.Int32{}
			if tc.configured {
				rig.h.inboxAliasSenders, calls = startInboxAliasAuthority(t, decideAlias("refuse"))
			}
			rec := pdsCapabilitiesResponse(t, rig, actor, tc.mailbox)
			if rec.Code != http.StatusOK || rec.Body.String() != tc.want {
				t.Fatalf("status=%d body=%q, want %q", rec.Code, rec.Body.String(), tc.want)
			}
			if calls.Load() != 0 {
				t.Fatal("capabilities asked Inbox about a sender")
			}
		})
	}
}

// newInboxAliasRig adds a second member who owns aliasTestDomain and has an
// Inbox mailbox. The first member owns rig.domain and signs comail.at.
func newInboxAliasRig(t *testing.T) *sendAPITestRig {
	t.Helper()
	rig := newInboxWarmingTestRig(t)
	signing, err := rig.store.GetMemberDomain(t.Context(), rig.domain)
	if err != nil {
		t.Fatal(err)
	}
	if err := relaystoretest.InsertMember(t.Context(), rig.store, &relaystore.Member{DID: aliasTestActor, Status: relaystore.StatusActive, HourlyLimit: 100, DailyLimit: 1000}); err != nil {
		t.Fatal(err)
	}
	signing.DID = aliasTestActor
	signing.Domain = aliasTestDomain
	signing.APIKeyHash = nil
	if err := relaystoretest.InsertMemberDomain(t.Context(), rig.store, signing); err != nil {
		t.Fatal(err)
	}
	return rig
}

type pdsSMTPCapture struct {
	mu   sync.Mutex
	data strings.Builder
}

func (c *pdsSMTPCapture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.data.String()
}

func (c *pdsSMTPCapture) dial(context.Context, string) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		r := bufio.NewReader(server)
		fmt.Fprint(server, "220 mx.example.test ESMTP\r\n")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO "):
				fmt.Fprint(server, "250-mx.example.test\r\n250 DSN\r\n")
			case strings.HasPrefix(line, "MAIL FROM:"), strings.HasPrefix(line, "RCPT TO:"):
				fmt.Fprint(server, "250 ok\r\n")
			case line == "DATA\r\n":
				fmt.Fprint(server, "354 go\r\n")
				for {
					line, err = r.ReadString('\n')
					if err != nil || line == ".\r\n" {
						break
					}
					c.mu.Lock()
					c.data.WriteString(line)
					c.mu.Unlock()
				}
				fmt.Fprint(server, "250 ok\r\n")
				return
			default:
				return
			}
		}
	}()
	return client, nil
}

// sendInboxPDS submits one Inbox message from mailbox's owner and returns the
// PDS outcome status and the bytes that reached SMTP.
func sendInboxPDS(t *testing.T, rig *sendAPITestRig, actor, mailbox, sender string) (string, string) {
	t.Helper()
	return sendInboxPDSAttempt(t, rig, actor, mailbox, sender, 1)
}

func sendInboxPDSAttempt(t *testing.T, rig *sendAPITestRig, actor, mailbox, sender string, attempt uint32) (string, string) {
	t.Helper()
	rec, host, sent := submitInboxPDSAttempt(t, rig, actor, mailbox, sender, attempt)
	if rec.Code != http.StatusOK || host.writes != 1 || len(host.last) != 1 {
		t.Fatalf("status=%d body=%s host=%+v", rec.Code, rec.Body.String(), host)
	}
	return host.last[0].Status, sent
}

func submitInboxPDSAttempt(t *testing.T, rig *sendAPITestRig, actor, mailbox, sender string, attempt uint32) (*httptest.ResponseRecorder, *fakePDSAttemptHost, string) {
	t.Helper()
	key := rig.withServiceAuth(t)
	rig.h.pdsInboxIssuer = xrpcTestAppDID
	operation := "op-" + strings.NewReplacer("@", "-", ".", "-").Replace(sender)
	host := &fakePDSAttemptHost{
		state: pdsState{Intent: pdsIntent{OperationID: operation, Sender: sender}},
		raw:   []byte("Message-ID: <" + operation + "@example.test>\r\n" + strings.Replace(minimalRFC5322("x"), "alice@x", sender, 1)),
	}
	rig.h.pdsHost = host
	capture := &pdsSMTPCapture{}
	rig.h.queue = relay.NewQueue(nil, relay.QueueConfig{
		RelayDomain:       "relay.example.test",
		ReleaseAuthorizer: rig.h.releaseAuthorizer(authoritativeMemberSafetyPolicyCheck(rig.h.accounts, rig.h.ospreyEnforcer, memberSafetyPolicyDeps{labels: rig.h.labelChecker, domainControlCheck: rig.h.senderDomainControlErr})),
		LookupMX:          func(context.Context, string) ([]*net.MX, error) { return []*net.MX{{Host: "mx.example.test"}}, nil },
		DialMX:            capture.dial,
	})
	claims := xrpcClaims(fmt.Sprintf("pds-%s-%d", operation, attempt))
	claims["lxm"] = pdsSubmissionMethod
	body := fmt.Sprintf(`{"actorDid":%q,"operationId":%q,"requestDigest":"digest","targetDigest":%q,"attempt":%d,"recipients":["bob@example.test"]}`, actor, operation, pdsTargetDigest(pdsTarget{RepoDID: actor}), attempt)
	req := httptest.NewRequest(http.MethodPost, "/internal/pds-submission", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
	req.Header.Set("X-Comail-Inbox-Mailbox", mailbox)
	rec := httptest.NewRecorder()
	rig.h.HandlePDSSubmission(rec, req)
	return rec, host, capture.String()
}

func TestPDSInboxAliasSenders(t *testing.T) {
	alias := "member@" + aliasTestDomain
	for _, tc := range []struct {
		name      string
		decide    func(context.Context, inboxAliasSenderRequest) (inboxAliasSenderResponse, error)
		sender    func(rig *sendAPITestRig) string
		want      string
		wantCalls int32
	}{
		// With no configuration, Relay must behave exactly as before.
		{name: "unset hosted mailbox", sender: func(*sendAPITestRig) string { return "carol@comail.at" }, want: "accepted"},
		{name: "unset alias", sender: func(*sendAPITestRig) string { return alias }, want: "failed"},
		{name: "unset other member domain", sender: func(r *sendAPITestRig) string { return "member@" + r.domain }, want: "failed"},
		// The hosted mailbox never asks Inbox about aliases.
		{name: "configured hosted mailbox", decide: decideAlias("refuse"), sender: func(*sendAPITestRig) string { return "carol@comail.at" }, want: "accepted"},
		{name: "configured other hosted mailbox", decide: decideAlias("allow"), sender: func(*sendAPITestRig) string { return "dave@comail.at" }, want: "failed"},
		{name: "allow", decide: decideAlias("allow"), sender: func(*sendAPITestRig) string { return alias }, want: "accepted", wantCalls: 1},
		// A domain the DID does not own is refused before Inbox is asked.
		{name: "allow other member domain", decide: decideAlias("allow"), sender: func(r *sendAPITestRig) string { return "member@" + r.domain }, want: "failed"},
		{name: "allow domain without member row", decide: decideAlias("allow"), sender: func(*sendAPITestRig) string { return "member@unknown.example.test" }, want: "failed"},
		{name: "authority down other member domain", decide: failAlias, sender: func(r *sendAPITestRig) string { return "member@" + r.domain }, want: "failed"},
		{name: "refuse", decide: decideAlias("refuse"), sender: func(*sendAPITestRig) string { return alias }, want: "failed", wantCalls: 1},
		{name: "unknown decision", decide: decideAlias("later"), sender: func(*sendAPITestRig) string { return alias }, want: "retry", wantCalls: 1},
		{name: "authority error", decide: failAlias, sender: func(*sendAPITestRig) string { return alias }, want: "retry", wantCalls: 1},
		{name: "authority timeout", decide: slowAlias, sender: func(*sendAPITestRig) string { return alias }, want: "retry", wantCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newInboxAliasRig(t)
			calls := &atomic.Int32{}
			if tc.decide != nil {
				rig.h.inboxAliasSenders, calls = startInboxAliasAuthority(t, tc.decide)
			}
			sender := tc.sender(rig)
			status, data := sendInboxPDS(t, rig, aliasTestActor, "carol@comail.at", sender)
			if status != tc.want || calls.Load() != tc.wantCalls {
				t.Fatalf("status=%s calls=%d, want %s and %d calls", status, calls.Load(), tc.want, tc.wantCalls)
			}
			if tc.want != "accepted" {
				if data != "" {
					t.Fatal("refused message reached SMTP")
				}
				return
			}
			domain := sender[strings.LastIndexByte(sender, '@')+1:]
			if !strings.Contains(data, "From: "+sender) || !strings.Contains(data, "d="+domain+";") {
				t.Fatalf("message not signed for %s:\n%s", domain, data)
			}
			if domain == aliasTestDomain && strings.Contains(data, "d=comail.at;") {
				t.Fatal("alias message was signed with the shared Inbox domain")
			}
		})
	}
}

func TestInboxAliasMemberRequiresOwnDomainRow(t *testing.T) {
	rig := newInboxAliasRig(t)
	rig.h.inboxAliasSenders, _ = startInboxAliasAuthority(t, decideAlias("allow"))
	member, err := rig.h.inboxAliasMember(t.Context(), aliasTestActor, "member@ALIAS.example.test")
	if err != nil || member == nil || member.DID != aliasTestActor {
		t.Fatalf("own alias domain: member=%+v err=%v", member, err)
	}
	// While Inbox is down, a domain the DID does not own is still a lasting
	// refusal, and Inbox is not asked.
	for name, decide := range map[string]func(context.Context, inboxAliasSenderRequest) (inboxAliasSenderResponse, error){"error": failAlias, "timeout": slowAlias} {
		var calls *atomic.Int32
		rig.h.inboxAliasSenders, calls = startInboxAliasAuthority(t, decide)
		senders := map[string]string{
			"member@" + rig.domain:        aliasTestActor,
			"member@comail.at":            aliasTestActor,
			"member@unknown.example.test": aliasTestActor,
			"member@" + aliasTestDomain:   "did:plc:dddddddddddddddddddddddd", // no Relay membership
		}
		for sender, actor := range senders {
			var logs strings.Builder
			log.SetOutput(&logs)
			_, err := rig.h.inboxAliasMember(t.Context(), actor, sender)
			log.SetOutput(os.Stderr)
			if smtpCode(err) != 553 {
				t.Errorf("authority %s, %s: err=%v, want 553", name, sender, err)
			}
			if !strings.Contains(logs.String(), "pds.alias_sender: did=") || !strings.Contains(logs.String(), "result=refused reason=domain_not_owned") ||
				strings.Contains(logs.String(), actor) || strings.Contains(logs.String(), sender) {
				t.Errorf("refusal log: %q", logs.String())
			}
		}
		if calls.Load() != 0 {
			t.Errorf("authority %s asked about domains the DID does not own: %d calls", name, calls.Load())
		}
	}
	rig.h.inboxAliasSenders, _ = startInboxAliasAuthority(t, decideAlias("refuse"))
	var logs strings.Builder
	log.SetOutput(&logs)
	_, err = rig.h.inboxAliasMember(t.Context(), aliasTestActor, "member@"+aliasTestDomain)
	log.SetOutput(os.Stderr)
	if smtpCode(err) != 553 || !strings.Contains(logs.String(), "result=refused reason=authority") || strings.Contains(logs.String(), aliasTestActor) || strings.Contains(logs.String(), aliasTestDomain) {
		t.Fatalf("authority refusal: err=%v log=%q", err, logs.String())
	}
}

// The final release check accepts a non-comail.at Inbox send only when the
// submission marked it as an alias that Inbox authorized for the domain owner.
func TestInboxReleaseAllowsOnlyAuthorizedAliasDomains(t *testing.T) {
	rig := newInboxAliasRig(t)
	capture := &pdsSMTPCapture{}
	q := relay.NewQueue(nil, relay.QueueConfig{
		RelayDomain:       "relay.example.test",
		ReleaseAuthorizer: rig.h.releaseAuthorizer(authoritativeMemberSafetyPolicyCheck(rig.h.accounts, rig.h.ospreyEnforcer, memberSafetyPolicyDeps{labels: rig.h.labelChecker, domainControlCheck: rig.h.senderDomainControlErr})),
		LookupMX:          func(context.Context, string) ([]*net.MX, error) { return []*net.MX{{Host: "mx.example.test"}}, nil },
		DialMX:            capture.dial,
	})
	entry := func(domain string) *relay.QueueEntry {
		return &relay.QueueEntry{MemberDID: aliasTestActor, SenderDomain: domain, To: relay.NewRecipientFromEmail("bob@example.test"), Data: []byte(minimalRFC5322(domain))}
	}
	for name, result := range map[string]relay.DeliveryResult{
		"mailbox send from alias domain": q.DeliverInboxPDS(t.Context(), entry(aliasTestDomain)),
		"alias send from comail.at":      q.DeliverInboxAliasPDS(t.Context(), entry("comail.at")),
		"alias send from other domain":   q.DeliverInboxAliasPDS(t.Context(), entry(rig.domain)),
	} {
		if result.Status != relay.DeliveryStatusAuthorizationBlocked {
			t.Errorf("%s: status %s", name, result.Status)
		}
	}
	if capture.String() != "" {
		t.Fatal("blocked release reached SMTP")
	}
	// A comail.at pause stops mailbox sends but not mail signed with the
	// member's own domain.
	if err := rig.store.PauseDomain(t.Context(), "comail.at", "test"); err != nil {
		t.Fatal(err)
	}
	if result := q.DeliverInboxPDS(t.Context(), entry("comail.at")); result.Status != relay.DeliveryStatusAuthorizationBlocked {
		t.Fatalf("paused comail.at released a mailbox send: %s", result.Status)
	}
	if result := q.DeliverInboxAliasPDS(t.Context(), entry(aliasTestDomain)); result.Status != "sent" || capture.String() == "" {
		t.Fatalf("comail.at pause blocked an alias send: %s", result.Status)
	}
	if err := rig.store.SetMemberMailHold(t.Context(), aliasTestActor, relaystore.MailHoldSentinel, "test"); err != nil {
		t.Fatal(err)
	}
	if result := q.DeliverInboxAliasPDS(t.Context(), entry(aliasTestDomain)); result.Status != relay.DeliveryStatusAuthorizationBlocked {
		t.Fatalf("suspended Inbox sender released an alias: %s", result.Status)
	}
}

type pdsResolveHook struct {
	*fakePDSAttemptHost
	onResolve func()
}

func (h pdsResolveHook) resolve(ctx context.Context, did string) (pdsTarget, error) {
	h.onResolve()
	return h.fakePDSAttemptHost.resolve(ctx, did)
}

func TestInboxSendingPauseStopsBeforeThePDSClaim(t *testing.T) {
	const mailbox = "carol@comail.at"
	const alias = "member@" + aliasTestDomain
	for _, tc := range []struct {
		name, holdDID, sender, declared string
		wantStatus                      int
		wantClaims                      int
		holdAtResolve, wantSMTP         bool
	}{
		{"shared mailbox", "", mailbox, mailbox, http.StatusServiceUnavailable, 0, false, false},
		{"older Inbox with unknown sender", "", mailbox, "", http.StatusServiceUnavailable, 0, false, false},
		{"hold during target resolution", "", mailbox, mailbox, http.StatusServiceUnavailable, 0, true, false},
		{"custom alias stays available", "", alias, alias, http.StatusOK, 1, false, true},
		{"header cannot override the durable sender", "", mailbox, alias, http.StatusOK, 1, false, false},
		{"paused account cannot send through alias", aliasTestActor, alias, alias, http.StatusServiceUnavailable, 0, false, false},
		{"other account can still send", "did:plc:dddddddddddddddddddddddd", mailbox, mailbox, http.StatusOK, 1, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rig := newInboxAliasRig(t)
			rig.h.inboxAliasSenders, _ = startInboxAliasAuthority(t, decideAlias("allow"))
			ctx := t.Context()
			hold := func() {
				if _, err := rig.store.SetInboxSendingPause(ctx, tc.holdDID, true, "synthetic operation", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"); err != nil {
					t.Fatal(err)
				}
			}
			const operation = "pause-test"
			host := &fakePDSAttemptHost{
				state: pdsState{Intent: pdsIntent{OperationID: operation, Sender: tc.sender}},
				raw:   []byte("Message-ID: <pause-test@example.test>\r\n" + strings.Replace(minimalRFC5322("x"), "alice@x", tc.sender, 1)),
			}
			if tc.holdAtResolve {
				rig.h.pdsHost = pdsResolveHook{fakePDSAttemptHost: host, onResolve: hold}
			} else {
				hold()
				rig.h.pdsHost = host
			}
			capture := &pdsSMTPCapture{}
			rig.h.queue = relay.NewQueue(nil, relay.QueueConfig{
				RelayDomain:       "relay.example.test",
				ReleaseAuthorizer: rig.h.releaseAuthorizer(authoritativeMemberSafetyPolicyCheck(rig.h.accounts, rig.h.ospreyEnforcer)),
				LookupMX:          func(context.Context, string) ([]*net.MX, error) { return []*net.MX{{Host: "mx.example.test"}}, nil },
				DialMX:            capture.dial,
			})
			key := rig.withServiceAuth(t)
			rig.h.pdsInboxIssuer = xrpcTestAppDID
			claims := xrpcClaims("pds-pause")
			claims["lxm"] = pdsSubmissionMethod
			attempt := 5
			if tc.wantClaims != 0 {
				attempt = 1
			}
			body := fmt.Sprintf(`{"actorDid":%q,"operationId":%q,"requestDigest":"digest","targetDigest":%q,"attempt":%d,"recipients":["bob@example.test"]}`, aliasTestActor, operation, pdsTargetDigest(pdsTarget{RepoDID: aliasTestActor}), attempt)
			req := httptest.NewRequest(http.MethodPost, "/internal/pds-submission", strings.NewReader(body)).WithContext(ctx)
			req.Header.Set("Authorization", "Bearer "+mintXRPCToken(t, key, claims))
			req.Header.Set("X-Comail-Inbox-Mailbox", mailbox)
			if tc.declared != "" {
				req.Header.Set("X-Comail-Inbox-Sender", tc.declared)
			}
			rec := httptest.NewRecorder()
			rig.h.HandlePDSSubmission(rec, req)
			if rec.Code != tc.wantStatus || host.claims != tc.wantClaims || host.writes != tc.wantClaims {
				t.Fatalf("status=%d claims=%d writes=%d body=%s", rec.Code, host.claims, host.writes, rec.Body.String())
			}
			if sent := capture.String() != ""; sent != tc.wantSMTP {
				t.Fatalf("SMTP was called=%t, status=%d", sent, rec.Code)
			}
			if tc.wantStatus == http.StatusServiceUnavailable && rec.Header().Get("X-Comail-Inbox-Sending-Paused") != "true" {
				t.Fatal("Inbox could not distinguish the planned hold")
			}
		})
	}
}
