// SPDX-License-Identifier: AGPL-3.0-or-later
package relay

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestIndependentSMTPInboxDelivery(t *testing.T) {
	for _, tc := range []struct {
		name     string
		behavior mockBehavior
		want     string
	}{
		{name: "ordinary inbox", want: "sent"},
		{name: "unknown recipient", behavior: mockBehavior{rcptCode: 550}, want: "bounced"},
		{name: "inbox outage", behavior: mockBehavior{dataCode: 451}, want: "deferred"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inbox := startMockSMTP(t, tc.behavior)
			defer inbox.close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			result := deliverMessageWith(ctx, &QueueEntry{ID: 1, From: "member@sender.example.test", To: NewRecipientFromEmail("owner@independent.example.test"), Data: []byte("Message-ID: <synthetic@sender.example.test>\r\nSubject: independent\r\n\r\nbody\r\n"), MemberDID: "did:plc:abcdefghijklmnopqrstuvwx"}, "relay.example.test", func(context.Context, string) ([]*net.MX, error) {
				return []*net.MX{{Host: "mx.independent.example.test"}}, nil
			}, dialTo(inbox.addr))
			if result.Status != tc.want {
				t.Fatalf("result: %+v", result)
			}
			if tc.want == "sent" {
				inbox.mu.Lock()
				defer inbox.mu.Unlock()
				if len(inbox.received) != 1 || inbox.received[0].To != "owner@independent.example.test" {
					t.Fatal("ordinary SMTP inbox did not receive message")
				}
			}
		})
	}
}
func TestSMTPDeliveryCancellationInterruptsUnresponsiveInbox(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, _, err := deliverToMX(ctx, "mx.example.test", "sender@example.test", "owner@example.test", []byte("Subject: synthetic\r\n\r\nbody\r\n"), "relay.example.test", func(context.Context, string) (net.Conn, error) { return client, nil })
		done <- err
	}()
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled delivery reported accepted")
		}
	case <-time.After(time.Second):
		client.Close()
		<-done
		t.Fatal("delivery ignored cancellation during greeting")
	}
}
