// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	stdsmtp "net/smtp"
	"net/textproto"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-smtp"
)

func TestDownstreamSMTPRoutesValidateExactOwnership(t *testing.T) {
	server := NewInboundServer(InboundConfig{Domain: "atmos.email"}, nil, nil)
	valid := DownstreamSMTPRoute{Domain: "comail.at", Address: "127.0.0.1:2525", TLSServerName: "inbox.comail.at"}
	for _, routes := range [][]DownstreamSMTPRoute{
		{{Domain: "Comail.at", Address: valid.Address, TLSServerName: valid.TLSServerName}},
		{valid, valid},
		{{Domain: "atmos.email", Address: valid.Address, TLSServerName: valid.TLSServerName}},
		{{Domain: "comail.at", Address: "0.0.0.0:25", TLSServerName: valid.TLSServerName}},
		{{Domain: "comail.at", Address: valid.Address, TLSServerName: ""}},
	} {
		if err := server.SetDownstreamSMTPRoutes(routes); err == nil {
			t.Fatalf("accepted unsafe routes: %+v", routes)
		}
	}
	if err := server.SetDownstreamSMTPRoutes([]DownstreamSMTPRoute{valid}); err != nil {
		t.Fatal(err)
	}
}

func TestDownstreamSMTPRoutePrecedesMemberAndAliasWithoutFallback(t *testing.T) {
	server := NewInboundServer(InboundConfig{Domain: "atmos.email"}, nil, nil)
	if err := server.SetDownstreamSMTPRoutes([]DownstreamSMTPRoute{{Domain: "comail.at", Address: "127.0.0.1:2525", TLSServerName: "inbox.comail.at"}}); err != nil {
		t.Fatal(err)
	}
	memberCalls := 0
	server.SetReplyForwarding(func(context.Context, string) (string, bool) { memberCalls++; return "other@example.test", true }, nil, nil)
	session := &inboundSession{server: server, from: "sender@example.test"}
	route, err := session.classifyRcpt("Owner@Comail.AT")
	if err != nil || route.class != rcptDownstreamSMTP || route.addr != "Owner@Comail.AT" || memberCalls != 0 {
		t.Fatalf("route=%+v err=%v memberCalls=%d", route, err, memberCalls)
	}
	server.downstreamDelivery = func(_ context.Context, _ DownstreamSMTPRoute, from, to string, raw []byte) error {
		if from != session.from || to != route.addr || string(raw) != "Subject: test\r\n\r\nbody\r\n" {
			t.Errorf("envelope/body changed: %q %q %q", from, to, raw)
		}
		return errors.New("temporary outage")
	}
	session.rcpts = []inboundRcpt{route}
	err = session.Data(strings.NewReader("Subject: test\r\n\r\nbody\r\n"))
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 451 || memberCalls != 0 {
		t.Fatalf("DATA err=%v memberCalls=%d, want 451 and no fallback", err, memberCalls)
	}
	if _, err := session.classifyRcpt("owner@unknown.example"); err == nil {
		t.Fatal("unknown domain accepted")
	}
	for _, tc := range []struct{ code, want int }{{450, 451}, {550, 550}} {
		server.downstreamDelivery = func(context.Context, DownstreamSMTPRoute, string, string, []byte) error {
			return &textproto.Error{Code: tc.code, Msg: "synthetic peer response"}
		}
		err := session.Data(strings.NewReader("Subject: test\r\n\r\nbody\r\n"))
		if !errors.As(err, &smtpErr) || smtpErr.Code != tc.want {
			t.Fatalf("downstream %d produced %v, want %d", tc.code, err, tc.want)
		}
	}
	if err := session.Rcpt("second@comail.at", nil); err == nil {
		t.Fatal("accepted second routed recipient")
	}
}

func TestDownstreamSMTPVerifiedSTARTTLSAndEnvelope(t *testing.T) {
	certFile, keyFile := writeTestCertPair(t, t.TempDir(), "downstream")
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	peer := &fakeMTA{}
	server := smtp.NewServer(peer)
	server.Domain = "localhost"
	server.TLSConfig = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close(); _ = listener.Close() })
	pem, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("invalid test certificate")
	}
	route := DownstreamSMTPRoute{Domain: "comail.at", Address: listener.Addr().String(), TLSServerName: "localhost"}
	raw := []byte("Subject: verified\r\n\r\nbody\r\n")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := sendDownstreamSMTP(ctx, route, "sender@example.test", "Owner@Comail.AT", raw, &tls.Config{RootCAs: roots}); err != nil {
		t.Fatal(err)
	}
	peer.mu.Lock()
	if len(peer.receivedMessages) != 1 || peer.receivedMessages[0].from != "sender@example.test" || len(peer.receivedMessages[0].to) != 1 || peer.receivedMessages[0].to[0] != "Owner@Comail.AT" || string(peer.receivedMessages[0].data) != string(raw) {
		t.Fatalf("downstream envelope/body changed: %+v", peer.receivedMessages)
	}
	peer.mu.Unlock()
	if err := sendDownstreamSMTP(ctx, route, "", "Owner@Comail.AT", raw, &tls.Config{RootCAs: roots}); err != nil {
		t.Fatal(err)
	}
	peer.mu.Lock()
	if len(peer.receivedMessages) != 2 || peer.receivedMessages[1].from != "" {
		t.Fatalf("null reverse path not preserved: %+v", peer.receivedMessages)
	}
	peer.mu.Unlock()
	route.TLSServerName = "wrong.example.test"
	if err := sendDownstreamSMTP(ctx, route, "sender@example.test", "Owner@Comail.AT", raw, &tls.Config{RootCAs: roots}); err == nil {
		t.Fatal("accepted a peer with the wrong TLS identity")
	}
}

func TestInboundSMTPRoutesOverVerifiedDownstreamSMTP(t *testing.T) {
	certFile, keyFile := writeTestCertPair(t, t.TempDir(), "downstream-route")
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	peer := &fakeMTA{}
	downstream := smtp.NewServer(peer)
	downstream.Domain = "localhost"
	downstream.TLSConfig = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
	peerListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = downstream.Serve(peerListener) }()
	t.Cleanup(func() { _ = downstream.Close(); _ = peerListener.Close() })
	pem, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("invalid test certificate")
	}
	route := DownstreamSMTPRoute{Domain: "comail.at", Address: peerListener.Addr().String(), TLSServerName: "localhost"}
	inbound := NewInboundServer(InboundConfig{Domain: "atmos.email"}, nil, nil)
	if err := inbound.SetDownstreamSMTPRoutes([]DownstreamSMTPRoute{route}); err != nil {
		t.Fatal(err)
	}
	inbound.downstreamDelivery = func(ctx context.Context, route DownstreamSMTPRoute, from, to string, raw []byte) error {
		return sendDownstreamSMTP(ctx, route, from, to, raw, &tls.Config{RootCAs: roots})
	}
	publicListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = inbound.ServeListener(publicListener) }()
	t.Cleanup(func() { _ = inbound.Close(); _ = publicListener.Close() })
	raw := []byte("Subject: protocol route\r\n\r\noriginal body\r\n")
	if err := stdsmtp.SendMail(publicListener.Addr().String(), nil, "sender@example.test", []string{"Owner@Comail.AT"}, raw); err != nil {
		t.Fatal(err)
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if len(peer.receivedMessages) != 1 || peer.receivedMessages[0].from != "sender@example.test" || peer.receivedMessages[0].to[0] != "Owner@Comail.AT" || string(peer.receivedMessages[0].data) != string(raw) {
		t.Fatalf("unexpected downstream delivery: %+v", peer.receivedMessages)
	}
}

func TestDownstreamSMTPRequiresSTARTTLS(t *testing.T) {
	peer := &fakeMTA{}
	server := smtp.NewServer(peer)
	server.Domain = "localhost"
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close(); _ = listener.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	route := DownstreamSMTPRoute{Domain: "comail.at", Address: listener.Addr().String(), TLSServerName: "localhost"}
	if err := sendDownstreamSMTP(ctx, route, "sender@example.test", "owner@comail.at", []byte("Subject: test\r\n\r\nbody\r\n"), nil); err == nil {
		t.Fatal("accepted downstream server without STARTTLS")
	}
	inbound := NewInboundServer(InboundConfig{Domain: "atmos.email"}, nil, nil)
	if err := inbound.SetDownstreamSMTPRoutes([]DownstreamSMTPRoute{route}); err != nil {
		t.Fatal(err)
	}
	session := &inboundSession{server: inbound, from: "sender@example.test", rcpts: []inboundRcpt{{addr: "owner@comail.at", class: rcptDownstreamSMTP, downstream: route}}}
	err = session.Data(strings.NewReader("Subject: test\r\n\r\nbody\r\n"))
	var response *smtp.SMTPError
	if !errors.As(err, &response) || response.Code != 451 {
		t.Fatalf("missing STARTTLS returned %v, want temporary 451", err)
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if len(peer.receivedMessages) != 0 {
		t.Fatal("delivered plaintext to downstream server")
	}
}
