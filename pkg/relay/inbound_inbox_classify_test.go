// SPDX-License-Identifier: AGPL-3.0-or-later
package relay

import (
	"context"
	"errors"
	"testing"

	"github.com/emersion/go-smtp"
)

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
	_, err = session.classifyRcpt("member@example.test")
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 451 || calls != 2 {
		t.Fatalf("got %v calls=%d", err, calls)
	}
}

func TestInboxClassificationDefersOverlappingOwnership(t *testing.T) {
	for _, state := range []InboxRecipientState{InboxRecipientEligible, InboxRecipientIneligible, InboxRecipientUnenrolled} {
		t.Run(string(state), func(t *testing.T) {
			server := NewInboundServer(InboundConfig{Domain: "atmos.email"}, nil, nil)
			inbox := DownstreamSMTPRoute{Domain: "comail.at", Address: "127.0.0.1:2525", TLSServerName: "inbox.comail.at"}
			if err := server.SetInboxRecipientLookup(inbox, []string{"example.test"}, func(context.Context, string) (InboxRecipientState, error) { return state, nil }); err != nil {
				t.Fatal(err)
			}
			messages := DownstreamSMTPRoute{Domain: "example.test", Address: "127.0.0.1:8098", TLSServerName: "messages.example.test"}
			server.downstreamRouteLookup = func(string) (DownstreamSMTPRoute, bool, error) { return messages, true, nil }
			result, err := (&inboundSession{server: server}).classifyRcpt("user@example.test")
			if state == InboxRecipientUnenrolled {
				if err != nil || result.downstream != messages {
					t.Fatalf("messages route=%+v err=%v", result, err)
				}
				return
			}
			var reply *smtp.SMTPError
			if !errors.As(err, &reply) || reply.Code != 451 {
				t.Fatalf("overlap got %v", err)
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
