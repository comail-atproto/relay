// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/emersion/go-smtp"
)

func TestForwarderProviderHoldDefersInboundWithoutDialing(t *testing.T) {
	for _, mode := range []string{"reply", "alias"} {
		for _, unavailable := range []bool{false, true} {
			name := mode + "/active_hold"
			gate := &fakeProviderHoldGate{holdID: 42, held: true, reason: "s3150"}
			if unavailable {
				name = mode + "/store_unavailable"
				gate.err = errors.New("hold store unavailable")
			}
			t.Run(name, func(t *testing.T) {
				dials := 0
				f := newForwarder(
					NewSRSRewriter([]byte("forward-hold-test-key"), "relay.test"), "relay.test", gate,
					fakeMX("contoso-example.mail.protection.outlook.com."),
					func(context.Context, string) (net.Conn, error) {
						dials++
						return nil, errors.New("unexpected SMTP dial")
					},
				)
				s := &inboundSession{
					server: &InboundServer{forwarder: f, domain: "relay.test", verpSigner: NewVERPSigner([]byte("forward-hold-verp-key"))},
					from:   "sender@example.net",
				}
				data := []byte("From: sender@example.net\r\nSubject: held forward\r\n\r\nbody\r\n")
				var err error
				if mode == "alias" {
					err = s.forwardAliasTarget(inboundRcpt{addr: "alias@relay.test", aliasID: 7}, "person@contoso.example", data)
				} else {
					err = s.forwardReply("reply@relay.test", "person@contoso.example", data)
				}
				var smtpErr *smtp.SMTPError
				if !errors.As(err, &smtpErr) || smtpErr.Code != 451 || !strings.Contains(smtpErr.Message, "provider delivery hold") {
					t.Errorf("forward error=%v, want SMTP 451 for provider hold", err)
				}
				if dials != 0 {
					t.Errorf("SMTP dials=%d, want zero while held", dials)
				}
			})
		}
	}
}

func TestForwarderProviderHoldProbeAndRelease(t *testing.T) {
	store, err := preparedRelayStore(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := t.Context()
	hold, _, err := store.OpenProviderDeliveryHold(ctx, "microsoft", "s3150", "test")
	if err != nil {
		t.Fatal(err)
	}
	mta := startMockSMTP(t, mockBehavior{})
	t.Cleanup(mta.close)
	dials := 0
	f := newForwarder(
		NewSRSRewriter([]byte("forward-hold-test-key"), "relay.test"), "relay.test", store,
		fakeMX("outlook-com.olc.protection.outlook.com."),
		func(ctx context.Context, _ string) (net.Conn, error) {
			dials++
			return (&net.Dialer{}).DialContext(ctx, "tcp", mta.addr)
		},
	)
	data := []byte("From: sender@example.net\r\nSubject: held forward\r\n\r\nbody\r\n")
	send := func() error { return f.Forward(ctx, "sender@example.net", "person@outlook.com", data) }
	if err := send(); err == nil || !strings.Contains(err.Error(), "provider delivery hold") {
		t.Fatalf("held forward=%v, want provider hold", err)
	}
	if dials != 0 {
		t.Fatalf("held forward made %d SMTP dials", dials)
	}
	if granted, err := store.GrantProviderDeliveryProbe(ctx, hold.ID); err != nil || !granted {
		t.Fatalf("grant probe=%t, err=%v", granted, err)
	}
	if err := send(); err != nil {
		t.Fatalf("probe: %v", err)
	}
	if err := send(); err == nil || !strings.Contains(err.Error(), "provider delivery hold") {
		t.Fatalf("forward after probe=%v, want hold to remain active", err)
	}
	got, err := store.GetProviderDeliveryHold(ctx, hold.ID)
	if err != nil {
		t.Fatal(err)
	}
	if dials != 1 || !got.Active || got.ProbeAllowance || got.LastProbeStatus != "sent" || got.LastProbeSMTPCode != 250 || got.PreventedCount != 2 {
		t.Fatalf("dials=%d hold=%+v, want one recorded probe and two preventions", dials, got)
	}
	if released, err := store.ReleaseProviderDeliveryHold(ctx, hold.ID, "test", "provider cleared"); err != nil || !released {
		t.Fatalf("release=%t, err=%v", released, err)
	}
	aliasSender := "alias-bounce@relay.test"
	if err := f.ForwardWithEnvelopeSender(ctx, aliasSender, "person@outlook.com", data); err != nil {
		t.Fatalf("forward after release: %v", err)
	}
	if dials != 2 {
		t.Fatalf("SMTP dials=%d, want probe and post-release delivery", dials)
	}
	mta.mu.Lock()
	defer mta.mu.Unlock()
	if len(mta.received) != 2 {
		t.Fatalf("received=%d, want two deliveries", len(mta.received))
	}
	if !strings.HasPrefix(mta.received[0].From, "SRS0=") || mta.received[1].From != aliasSender {
		t.Errorf("forwarded envelopes=%q, %q", mta.received[0].From, mta.received[1].From)
	}
	for _, received := range mta.received {
		if received.EHLO != "relay.test" || !strings.HasSuffix(received.Data, string(data)) {
			t.Errorf("forward changed EHLO or original message: %+v", received)
		}
	}
}

func TestForwarderProviderHoldLeavesOtherProvidersDeliverable(t *testing.T) {
	mta := startMockSMTP(t, mockBehavior{})
	t.Cleanup(mta.close)
	gate := &fakeProviderHoldGate{held: true, err: errors.New("hold store unavailable")}
	f := newForwarder(
		NewSRSRewriter([]byte("forward-hold-test-key"), "relay.test"), "relay.test", gate,
		fakeMX("mx.other-provider.example."),
		func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", mta.addr)
		},
	)
	if err := f.Forward(t.Context(), "sender@example.net", "person@other-provider.example", []byte("Subject: test\r\n\r\nbody\r\n")); err != nil {
		t.Fatalf("unaffected provider: %v", err)
	}
}

func TestForwarderProviderHoldDefersEntireAlias(t *testing.T) {
	store, err := preparedRelayStore(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	ctx := t.Context()
	hold, _, err := store.OpenProviderDeliveryHold(ctx, "microsoft", "s3150", "test")
	if err != nil {
		t.Fatal(err)
	}
	mta := startMockSMTP(t, mockBehavior{})
	t.Cleanup(mta.close)
	dials := 0
	f := newForwarder(
		NewSRSRewriter([]byte("forward-hold-test-key"), "relay.test"), "relay.test", store,
		func(_ context.Context, domain string) ([]*net.MX, error) {
			if domain == "contoso.example" {
				return []*net.MX{{Host: "contoso.mail.protection.outlook.com."}}, nil
			}
			return []*net.MX{{Host: "mx.other-provider.example."}}, nil
		},
		func(ctx context.Context, _ string) (net.Conn, error) {
			dials++
			return (&net.Dialer{}).DialContext(ctx, "tcp", mta.addr)
		},
	)
	s := &inboundSession{
		server: &InboundServer{forwarder: f, domain: "relay.test", verpSigner: NewVERPSigner([]byte("forward-hold-verp-key"))},
		from:   "sender@example.net",
	}
	rcpt := inboundRcpt{addr: "alias@relay.test", aliasID: 7, aliasTargets: []string{"person@other-provider.example", "person@contoso.example"}}
	data := []byte("From: sender@example.net\r\nSubject: held alias\r\n\r\nbody\r\n")
	requireDeferred := func() {
		t.Helper()
		err := s.forwardAliasMessage(rcpt, data)
		var smtpErr *smtp.SMTPError
		if !errors.As(err, &smtpErr) || smtpErr.Code != 451 || !strings.Contains(smtpErr.Message, "provider delivery hold") || dials != 0 {
			t.Fatalf("alias error=%v dials=%d, want SMTP 451 before any delivery", err, dials)
		}
	}
	requireDeferred()
	if granted, err := store.GrantProviderDeliveryProbe(ctx, hold.ID); err != nil || !granted {
		t.Fatalf("grant probe=%t, err=%v", granted, err)
	}
	requireDeferred()
	got, err := store.GetProviderDeliveryHold(ctx, hold.ID)
	if err != nil || !got.ProbeAllowance {
		t.Fatalf("hold=%+v err=%v, want probe allowance preserved", got, err)
	}
	if released, err := store.ReleaseProviderDeliveryHold(ctx, hold.ID, "test", "provider cleared"); err != nil || !released {
		t.Fatalf("release=%t, err=%v", released, err)
	}
	if err := s.forwardAliasMessage(rcpt, data); err != nil || dials != len(rcpt.aliasTargets) {
		t.Fatalf("alias after release: err=%v dials=%d, want one delivery per target", err, dials)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	dials = 0
	requireDeferred()
}
