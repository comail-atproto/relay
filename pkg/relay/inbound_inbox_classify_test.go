// SPDX-License-Identifier: AGPL-3.0-or-later
package relay

import (
	"context"
	"errors"
	"fmt"
	"net"
	gosmtp "net/smtp"
	"net/textproto"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestInboxRecipientLookupMetrics(t *testing.T) {
	for _, tc := range []struct {
		name, outcome string
		state         InboxRecipientState
		err           error
	}{
		{"eligible", "routed", InboxRecipientEligible, nil},
		{"ineligible", "not_inbox", InboxRecipientIneligible, nil},
		{"unenrolled", "not_inbox", InboxRecipientUnenrolled, nil},
		{"unavailable", "error", "", errors.New("unavailable")},
		{"invalid state", "error", "invalid", nil},
		{"timeout", "timeout", "", fmt.Errorf("lookup: %w", context.DeadlineExceeded)},
		{"session limit", "session_limit", "", nil},
		{"concurrency limit", "concurrency_limit", "", nil},
		{"existing route", "", "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := prometheus.NewRegistry()
			server := NewInboundServer(InboundConfig{Domain: "atmos.email"}, nil, nil)
			server.SetMetrics(NewMetrics(reg))
			route := DownstreamSMTPRoute{Domain: "comail.at", Address: "127.0.0.1:2525", TLSServerName: "inbox.comail.at"}
			calls := 0
			if err := server.SetInboxRecipientLookup(route, []string{"*"}, func(context.Context, string) (InboxRecipientState, error) {
				calls++
				return tc.state, tc.err
			}); err != nil {
				t.Fatal(err)
			}
			session := &inboundSession{server: server}
			if tc.outcome == "session_limit" {
				session.inboxLookupAttempts = maxInboxLookupsPerSession
			}
			if tc.outcome == "concurrency_limit" {
				for range cap(server.inboxRecipientSlots) {
					server.inboxRecipientSlots <- struct{}{}
				}
			}
			if tc.name == "existing route" {
				server.downstreamRoutes = map[string]DownstreamSMTPRoute{"private.example.test": route}
			}
			_, _ = session.classifyRcpt("Private@Private.Example.Test")
			wantCalls := 1
			if tc.outcome == "session_limit" || tc.outcome == "concurrency_limit" || tc.name == "existing route" {
				wantCalls = 0
			}
			if calls != wantCalls {
				t.Fatalf("lookup calls = %d, want %d", calls, wantCalls)
			}
			var expected strings.Builder
			expected.WriteString("# HELP atmosphere_relay_inbox_recipient_lookups_total Inbox recipient classifications, by outcome.\n# TYPE atmosphere_relay_inbox_recipient_lookups_total counter\n")
			for _, outcome := range []string{"routed", "not_inbox", "error", "timeout", "session_limit", "concurrency_limit"} {
				value := 0
				if outcome == tc.outcome {
					value = 1
				}
				fmt.Fprintf(&expected, "atmosphere_relay_inbox_recipient_lookups_total{outcome=%q} %d\n", outcome, value)
			}
			if err := testutil.GatherAndCompare(reg, strings.NewReader(expected.String()), "atmosphere_relay_inbox_recipient_lookups_total"); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestInboxLookupSessionLimitOverSMTP(t *testing.T) {
	for _, state := range []InboxRecipientState{InboxRecipientUnenrolled, InboxRecipientIneligible} {
		t.Run(string(state), func(t *testing.T) {
			server := NewInboundServer(InboundConfig{Domain: "atmos.email"}, nil, nil)
			route := DownstreamSMTPRoute{Domain: "comail.at", Address: "127.0.0.1:2525", TLSServerName: "inbox.comail.at"}
			var calls atomic.Int32
			if err := server.SetInboxRecipientLookup(route, []string{"*"}, func(context.Context, string) (InboxRecipientState, error) {
				calls.Add(1)
				return state, nil
			}); err != nil {
				t.Fatal(err)
			}
			addr, _ := startInboundTestServer(t, server, bindTestListener(t))
			connect := func() *gosmtp.Client {
				t.Helper()
				conn, err := net.DialTimeout("tcp", addr, testServerReadyTimeout)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = conn.Close() })
				if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
					t.Fatal(err)
				}
				client, err := gosmtp.NewClient(conn, "localhost")
				if err != nil {
					t.Fatal(err)
				}
				if err := client.Mail("sender@example.net"); err != nil {
					t.Fatal(err)
				}
				return client
			}
			checkRcpt := func(client *gosmtp.Client, want int) {
				t.Helper()
				err := client.Rcpt("unknown@unowned.test")
				var reply *textproto.Error
				if !errors.As(err, &reply) || reply.Code != want {
					t.Fatalf("RCPT returned %v, want %d", err, want)
				}
			}
			client := connect()
			for range 100 {
				checkRcpt(client, 550)
			}
			for range 3 {
				checkRcpt(client, 451)
			}
			if err := client.Reset(); err != nil {
				t.Fatal(err)
			}
			if err := client.Mail("sender@example.net"); err != nil {
				t.Fatal(err)
			}
			checkRcpt(client, 451)
			if got := calls.Load(); got != 100 {
				t.Fatalf("Inbox calls = %d, want 100", got)
			}
			checkRcpt(connect(), 550)
			if got := calls.Load(); got != 101 {
				t.Fatalf("Inbox calls after a new session = %d, want 101", got)
			}
		})
	}
}

func TestInboxLookupConcurrentLimit(t *testing.T) {
	server := NewInboundServer(InboundConfig{Domain: "atmos.email"}, nil, nil)
	route := DownstreamSMTPRoute{Domain: "comail.at", Address: "127.0.0.1:2525", TLSServerName: "inbox.comail.at"}
	started := make(chan struct{}, 17)
	release := make(chan struct{})
	var calls atomic.Int32
	if err := server.SetInboxRecipientLookup(route, []string{"*"}, func(ctx context.Context, _ string) (InboxRecipientState, error) {
		calls.Add(1)
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
		}
		return "", errors.New("unavailable")
	}); err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	defer workers.Wait()
	defer close(release)
	for range 16 {
		workers.Go(func() {
			_, _ = (&inboundSession{server: server}).classifyRcpt("user@unowned.test")
		})
	}
	for range 16 {
		select {
		case <-started:
		case <-time.After(testServerReadyTimeout):
			t.Fatal("Inbox calls did not start")
		}
	}
	_, err := (&inboundSession{server: server}).classifyRcpt("user@unowned.test")
	var reply *smtp.SMTPError
	if !errors.As(err, &reply) || reply.Code != 451 {
		t.Fatalf("saturated classifier returned %v, want 451", err)
	}
	if got := calls.Load(); got != 16 {
		t.Fatalf("Inbox calls while saturated = %d, want 16", got)
	}
	for range 16 {
		release <- struct{}{}
	}
	workers.Wait()
	// Lookup failures must release capacity for other sessions.
	workers.Go(func() {
		_, _ = (&inboundSession{server: server}).classifyRcpt("user@unowned.test")
	})
	select {
	case <-started:
	case <-time.After(testServerReadyTimeout):
		t.Fatal("Inbox capacity was not released")
	}
}

func TestInboxClassificationDoesNotFallThrough(t *testing.T) {
	route := DownstreamSMTPRoute{Domain: "comail.at", Address: "127.0.0.1:2525", TLSServerName: "inbox.comail.at"}
	for _, tc := range []struct {
		name    string
		state   InboxRecipientState
		failure bool
		code    int
		routed  bool
	}{
		{"eligible", InboxRecipientEligible, false, 0, true},
		{"ineligible", InboxRecipientIneligible, false, 550, false},
		{"unavailable", InboxRecipientUnenrolled, true, 451, false},
		{"unenrolled", InboxRecipientUnenrolled, false, 550, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := NewInboundServer(InboundConfig{Domain: "atmos.email"}, nil, nil)
			if err := server.SetInboxRecipientLookup(route, []string{"example.test"}, func(_ context.Context, address string) (InboxRecipientState, error) {
				if address != "user@example.test" {
					t.Errorf("address %q", address)
				}
				if tc.failure {
					return InboxRecipientUnenrolled, errors.New("unavailable")
				}
				return tc.state, nil
			}); err != nil {
				t.Fatal(err)
			}
			got, err := (&inboundSession{server: server}).classifyRcpt("User@Example.Test")
			if tc.routed {
				if err != nil || got.class != rcptDownstreamSMTP || got.downstream.Address != route.Address {
					t.Fatalf("route=%+v err=%v", got, err)
				}
				return
			}
			var e *smtp.SMTPError
			if !errors.As(err, &e) || int(e.Code) != tc.code {
				t.Fatalf("got %v, want %d", err, tc.code)
			}
		})
	}
}

func TestInboxClassificationPreservesUnenrolledRoutes(t *testing.T) {
	server := NewInboundServer(InboundConfig{Domain: "atmos.email"}, nil, nil)
	route := DownstreamSMTPRoute{Domain: "comail.at", Address: "127.0.0.1:2525", TLSServerName: "inbox.comail.at"}
	state := InboxRecipientUnenrolled
	if err := server.SetInboxRecipientLookup(route, []string{"example.test"}, func(context.Context, string) (InboxRecipientState, error) { return state, nil }); err != nil {
		t.Fatal(err)
	}
	calls := 0
	server.SetReplyForwarding(func(context.Context, string) (string, bool) { calls++; return "owner@example.net", true }, &recordingForwarder{}, nil)
	session := &inboundSession{server: server}
	got, err := session.classifyRcpt("member@example.test")
	if err != nil || got.class != rcptReply || calls != 1 {
		t.Fatalf("got %+v %v calls=%d", got, err, calls)
	}
	state = InboxRecipientIneligible
	got, err = session.classifyRcpt("member@example.test")
	if err != nil || got.class != rcptReply || calls != 2 {
		t.Fatalf("got %+v %v calls=%d", got, err, calls)
	}
}

func TestInboxClassificationPreservesOverlappingOwnership(t *testing.T) {
	for _, state := range []InboxRecipientState{InboxRecipientEligible, InboxRecipientIneligible, InboxRecipientUnenrolled, "unavailable"} {
		t.Run(string(state), func(t *testing.T) {
			server := NewInboundServer(InboundConfig{Domain: "atmos.email"}, nil, nil)
			inbox := DownstreamSMTPRoute{Domain: "comail.at", Address: "127.0.0.1:2525", TLSServerName: "inbox.comail.at"}
			if err := server.SetInboxRecipientLookup(inbox, []string{"example.test"}, func(context.Context, string) (InboxRecipientState, error) {
				t.Error("classifier called for an existing route")
				if state == "unavailable" {
					return "", errors.New("unavailable")
				}
				return state, nil
			}); err != nil {
				t.Fatal(err)
			}
			messages := DownstreamSMTPRoute{Domain: "example.test", Address: "127.0.0.1:8098", TLSServerName: "messages.example.test"}
			server.downstreamRouteLookup = func(string) (DownstreamSMTPRoute, bool, error) { return messages, true, nil }
			result, err := (&inboundSession{server: server}).classifyRcpt("user@example.test")
			if err != nil || result.downstream != messages {
				t.Fatalf("messages route=%+v err=%v", result, err)
			}
		})
	}
}

func TestInboxDynamicEnrollment(t *testing.T) {
	server := NewInboundServer(InboundConfig{Domain: "atmos.email"}, nil, nil)
	inbox := DownstreamSMTPRoute{Domain: "comail.at", Address: "127.0.0.1:2525", TLSServerName: "inbox.comail.at"}
	state := InboxRecipientIneligible
	if err := server.SetInboxRecipientLookup(inbox, []string{"*"}, func(_ context.Context, address string) (InboxRecipientState, error) {
		if address != "user@new.test" {
			t.Fatalf("unexpected address %q", address)
		}
		return state, nil
	}); err != nil {
		t.Fatal(err)
	}
	session := &inboundSession{server: server}
	for _, tc := range []struct {
		name  string
		state InboxRecipientState
		code  int
	}{
		{"unverified", InboxRecipientIneligible, 550},
		{"verified", InboxRecipientEligible, 0},
		{"proof lost", InboxRecipientIneligible, 550},
		{"removed", InboxRecipientUnenrolled, 550},
		{"enrolled again", InboxRecipientEligible, 0},
		{"plan grace expired", InboxRecipientIneligible, 550},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state = tc.state
			result, err := session.classifyRcpt("User@New.Test")
			if tc.code == 0 {
				if err != nil || result.class != rcptDownstreamSMTP || result.downstream != inbox {
					t.Fatalf("got %+v, %v", result, err)
				}
				return
			}
			var reply *smtp.SMTPError
			if !errors.As(err, &reply) || reply.Code != tc.code {
				t.Fatalf("got %v, want %d", err, tc.code)
			}
		})
	}
}

func TestInboxDynamicClassificationPreservesExistingRoutes(t *testing.T) {
	server := NewInboundServer(InboundConfig{Domain: "atmos.email"}, nil, nil)
	inbox := DownstreamSMTPRoute{Domain: "comail.at", Address: "127.0.0.1:2525", TLSServerName: "inbox.comail.at"}
	messages := DownstreamSMTPRoute{Domain: "messages.test", Address: "127.0.0.1:8098", TLSServerName: "messages.test"}
	if err := server.SetDownstreamSMTPRoutes([]DownstreamSMTPRoute{inbox}); err != nil {
		t.Fatal(err)
	}
	server.downstreamRouteLookup = func(domain string) (DownstreamSMTPRoute, bool, error) {
		return messages, domain == messages.Domain, nil
	}
	server.SetReplyForwarding(func(_ context.Context, domain string) (string, bool) {
		if domain == "no-mailbox.test" {
			return "", true
		}
		return "owner@example.net", domain == "builders.test"
	}, &recordingForwarder{}, nil)
	if err := server.SetInboxRecipientLookup(inbox, []string{"*"}, func(context.Context, string) (InboxRecipientState, error) {
		t.Error("classifier called for an existing route")
		return InboxRecipientEligible, nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		address string
		class   rcptClass
		route   DownstreamSMTPRoute
		code    int
	}{
		{"user@comail.at", rcptDownstreamSMTP, inbox, 0},
		{"user@messages.test", rcptDownstreamSMTP, messages, 0},
		{"user@builders.test", rcptReply, DownstreamSMTPRoute{}, 0},
		{"postmaster@atmos.email", rcptPostmaster, DownstreamSMTPRoute{}, 0},
		{"user@no-mailbox.test", 0, DownstreamSMTPRoute{}, 550},
		{"user@atmos.email", 0, DownstreamSMTPRoute{}, 550},
	} {
		result, err := (&inboundSession{server: server}).classifyRcpt(tc.address)
		if tc.code != 0 {
			var reply *smtp.SMTPError
			if !errors.As(err, &reply) || reply.Code != tc.code {
				t.Fatalf("%s: got %v, want %d", tc.address, err, tc.code)
			}
			continue
		}
		if err != nil || result.class != tc.class || result.downstream != tc.route {
			t.Fatalf("%s: got %+v, %v", tc.address, result, err)
		}
	}
}

func TestInboxDynamicClassificationRequiresOwnershipLookup(t *testing.T) {
	server := NewInboundServer(InboundConfig{Domain: "atmos.email"}, nil, nil)
	server.SetAccountRouting(func(context.Context, string) (string, bool, error) {
		return "", false, errors.New("unavailable")
	}, nil)
	inbox := DownstreamSMTPRoute{Domain: "comail.at", Address: "127.0.0.1:2525", TLSServerName: "inbox.comail.at"}
	if err := server.SetInboxRecipientLookup(inbox, []string{"*"}, func(context.Context, string) (InboxRecipientState, error) {
		t.Error("classifier called without checking existing ownership")
		return InboxRecipientEligible, nil
	}); err != nil {
		t.Fatal(err)
	}
	_, err := (&inboundSession{server: server}).classifyRcpt("user@new.test")
	var reply *smtp.SMTPError
	if !errors.As(err, &reply) || reply.Code != 451 {
		t.Fatalf("got %v, want 451", err)
	}
}

func TestInboxDynamicClassificationFailure(t *testing.T) {
	for _, failure := range []string{"unavailable", "timeout", "invalid state"} {
		t.Run(failure, func(t *testing.T) {
			server := NewInboundServer(InboundConfig{Domain: "atmos.email"}, nil, nil)
			inbox := DownstreamSMTPRoute{Domain: "comail.at", Address: "127.0.0.1:2525", TLSServerName: "inbox.comail.at"}
			if err := server.SetInboxRecipientLookup(inbox, []string{"*"}, func(ctx context.Context, _ string) (InboxRecipientState, error) {
				if failure == "timeout" {
					deadline, ok := ctx.Deadline()
					if !ok || time.Until(deadline) > 5*time.Second {
						t.Fatal("classifier needs a deadline of at most five seconds")
					}
					<-ctx.Done()
					return "", ctx.Err()
				}
				if failure == "invalid state" {
					return "invalid", nil
				}
				return "", errors.New("unavailable")
			}); err != nil {
				t.Fatal(err)
			}
			_, err := (&inboundSession{server: server}).classifyRcpt("user@new.test")
			var reply *smtp.SMTPError
			if !errors.As(err, &reply) || reply.Code != 451 {
				t.Fatalf("got %v, want 451", err)
			}
		})
	}
}

func TestInboxClassifierOutageOnlyDefersListedDomains(t *testing.T) {
	server := NewInboundServer(InboundConfig{Domain: "atmos.email"}, nil, nil)
	inbox := DownstreamSMTPRoute{Domain: "comail.at", Address: "127.0.0.1:2525", TLSServerName: "inbox.comail.at"}
	if err := server.SetDownstreamSMTPRoutes([]DownstreamSMTPRoute{inbox}); err != nil {
		t.Fatal(err)
	}
	messages := DownstreamSMTPRoute{Domain: "messages.test", Address: "127.0.0.1:8098", TLSServerName: "messages.test"}
	server.downstreamRouteLookup = func(domain string) (DownstreamSMTPRoute, bool, error) {
		return messages, domain == messages.Domain, nil
	}
	server.SetReplyForwarding(func(_ context.Context, domain string) (string, bool) {
		return "owner@example.net", domain == "sub.example.test"
	}, &recordingForwarder{}, nil)
	calls := 0
	if err := server.SetInboxRecipientLookup(inbox, []string{"example.test"}, func(context.Context, string) (InboxRecipientState, error) {
		calls++
		return "", errors.New("unavailable")
	}); err != nil {
		t.Fatal(err)
	}

	session := &inboundSession{server: server}
	for _, check := range []struct {
		address string
		route   DownstreamSMTPRoute
	}{
		{"user@comail.at", inbox},
		{"user@messages.test", messages},
	} {
		result, err := session.classifyRcpt(check.address)
		if err != nil || result.class != rcptDownstreamSMTP || result.downstream != check.route {
			t.Fatalf("%s: got %+v, %v", check.address, result, err)
		}
	}
	result, err := session.classifyRcpt("user@sub.example.test")
	if err != nil || result.class != rcptReply {
		t.Fatalf("subdomain: got %+v, %v", result, err)
	}
	if calls != 0 {
		t.Fatalf("classifier called for another domain %d times", calls)
	}

	_, err = session.classifyRcpt("user@Example.Test")
	var reply *smtp.SMTPError
	if !errors.As(err, &reply) || reply.Code != 451 || calls != 1 {
		t.Fatalf("listed domain: got %v, classifier calls %d", err, calls)
	}
}
