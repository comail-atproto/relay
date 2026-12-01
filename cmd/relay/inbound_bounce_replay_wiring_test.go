// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// Signed VERP replays must not repeat reputation updates or lose suppression evidence.

import (
	"context"
	"net"
	"net/smtp"
	"sync"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/osprey"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/sentinel"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/comail-atproto/comail-relay/pkg/relay"
)

func TestEnableSignedVERPBounces_CountsReplayedBounceOnce(t *testing.T) {
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatalf("relaystore: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	const (
		relayDomain = "atmos.email"
		memberDID   = "did:plc:bouncereplaywiring"
	)
	var (
		mu    sync.Mutex
		bySig = map[string]int{}
	)
	onBounce := func(_ context.Context, did, recipient, bounceType, _, _ string) {
		mu.Lock()
		defer mu.Unlock()
		bySig[did+" "+recipient+" "+bounceType]++
	}
	lookup := func(_ context.Context, hash string) (string, bool) {
		if hash == relay.MemberHashFromDID(memberDID) {
			return memberDID, true
		}
		return "", false
	}
	server := relay.NewInboundServer(relay.InboundConfig{Domain: relayDomain}, onBounce, lookup)
	signer := relay.NewVERPSigner([]byte("bounce-replay-wiring-key-32bytes"))
	enableSignedVERPBounces(server, signer, store)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = server.ServeListener(ln) }()
	t.Cleanup(func() { _ = server.Close() })

	const victim = "victim@external.test"
	replayed := signer.ReturnPath(memberDID, victim, relayDomain)
	for i := 0; i < 3; i++ {
		sendTestDSN(t, ln.Addr().String(), replayed, victim)
	}
	// A different recipient is a different bounce and still counts.
	const other = "other@external.test"
	sendTestDSN(t, ln.Addr().String(), signer.ReturnPath(memberDID, other, relayDomain), other)

	mu.Lock()
	defer mu.Unlock()
	if got := bySig[memberDID+" "+victim+" hard"]; got != 1 {
		t.Errorf("three copies of one signed bounce reached the bounce handler %d times, want 1", got)
	}
	if got := bySig[memberDID+" "+other+" hard"]; got != 1 {
		t.Errorf("a distinct signed bounce reached the bounce handler %d times, want 1", got)
	}
}

// sendTestDSN delivers one hard-bounce DSN for recipient to rcpt over SMTP,
// using the null reverse-path a real bounce carries. The inbound server
// handles the bounce before it answers DATA, so the handler has run by the
// time this returns.
func sendTestDSN(t *testing.T, addr, rcpt, recipient string) {
	t.Helper()
	sendTestDSNStatus(t, addr, rcpt, recipient, "5.1.1")
}

func sendTestDSNStatus(t *testing.T, addr, rcpt, recipient, status string) {
	t.Helper()
	c, err := smtp.Dial(addr)
	if err != nil {
		t.Fatalf("dial inbound: %v", err)
	}
	defer c.Close()
	if err := c.Mail(""); err != nil {
		t.Fatalf("MAIL FROM:<>: %v", err)
	}
	if err := c.Rcpt(rcpt); err != nil {
		t.Fatalf("RCPT TO: %v", err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatalf("DATA: %v", err)
	}
	dsn := "Content-Type: multipart/report; report-type=delivery-status; boundary=\"b1\"\r\n" +
		"From: mailer-daemon@mx.external.test\r\n" +
		"To: " + rcpt + "\r\n" +
		"Subject: Undelivered Mail Returned to Sender\r\n" +
		"\r\n" +
		"--b1\r\n" +
		"Content-Type: text/plain\r\n" +
		"\r\n" +
		"Delivery report.\r\n" +
		"\r\n" +
		"--b1\r\n" +
		"Content-Type: message/delivery-status\r\n" +
		"\r\n" +
		"Reporting-MTA: dns; mx.external.test\r\n" +
		"\r\n" +
		"Final-Recipient: rfc822; " + recipient + "\r\n" +
		"Action: failed\r\n" +
		"Status: " + status + "\r\n" +
		"Diagnostic-Code: smtp; 550 " + status + " delivery failed\r\n" +
		"\r\n" +
		"--b1--\r\n"
	if _, err := w.Write([]byte(dsn)); err != nil {
		t.Fatalf("write DSN: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("end DATA: %v", err)
	}
	if err := c.Quit(); err != nil {
		t.Fatalf("QUIT: %v", err)
	}
}

func TestSetupInboundServer_ReplayedAddressFailureStillSuppresses(t *testing.T) {
	store, err := preparedCommandStore(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	const did = "did:plc:replayedsuppression"
	const recipient = "victim@external.test"
	now := time.Now().UTC()
	if err := relaystoretest.InsertMember(t.Context(), store, &relaystore.Member{
		DID: did, Status: relaystore.StatusActive, HourlyLimit: 100, DailyLimit: 1000,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	metrics := relay.NewMetrics(prometheus.NewRegistry())
	signer := relay.NewVERPSigner([]byte("runtime-replay-suppression-key-32"))
	setup := setupInboundServer(inboundDeps{
		cfg: &RelayConfig{Domain: "atmos.email", StateDir: t.TempDir()}, lifecycle: t.Context(),
		store: store, accounts: store, metrics: metrics, ospreyEmitter: osprey.Noop(),
		bounceProcessor: relay.NewBounceProcessor(store, relay.DefaultBounceConfig()),
		sentinel:        sentinel.New(store, sentinel.Config{Enabled: true}, nil), verpSigner: signer,
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = setup.Server.ServeListener(ln) }()
	t.Cleanup(func() { _ = setup.Server.Close() })
	returnPath := signer.ReturnPath(did, recipient, "atmos.email")
	sendTestDSNStatus(t, ln.Addr().String(), returnPath, recipient, "5.7.1")
	if suppressed, err := store.IsSuppressed(t.Context(), did, recipient); err != nil || suppressed {
		t.Fatalf("policy rejection suppression = %v, err = %v", suppressed, err)
	}
	for i := 0; i < 3; i++ {
		sendTestDSN(t, ln.Addr().String(), returnPath, recipient)
	}
	if suppressed, err := store.IsSuppressed(t.Context(), did, recipient); err != nil || !suppressed {
		t.Fatalf("later address failure suppression = %v, err = %v", suppressed, err)
	}
	if got := testutil.ToFloat64(metrics.BouncesTotal.WithLabelValues("hard")); got != 1 {
		t.Errorf("hard bounce metric = %v, want 1", got)
	}
	if got := testutil.ToFloat64(metrics.SuppressionsRecorded.WithLabelValues(relaystore.SuppressionSourceBounce)); got != 1 {
		t.Errorf("suppression metric = %v, want 1", got)
	}
	profile, err := store.GetSentinelProfile(t.Context(), did)
	if err != nil {
		t.Fatal(err)
	}
	if profile == nil || profile.WindowBounces != 1 {
		t.Fatalf("Sentinel profile = %+v, want one bounce", profile)
	}
}
