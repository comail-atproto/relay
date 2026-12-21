// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

type fakeProviderHoldGate struct {
	holdID int64
	held   bool
	probe  bool
	reason string
	err    error
	record []string
}

func TestQueueProviderHoldIsBoundedAndReleaseCanWakeIt(t *testing.T) {
	var terminal DeliveryResult
	q := NewQueue(func(result DeliveryResult) { terminal = result }, QueueConfig{
		MaxRetries:    2,
		RetryBackoffs: []time.Duration{time.Hour},
		DeliverFunc: func(_ context.Context, entry *QueueEntry, _ string) DeliveryResult {
			return DeliveryResult{
				EntryID: entry.ID, MemberDID: entry.MemberDID, Recipient: entry.To.Email,
				Status: DeliveryStatusProviderHeld, Provider: "microsoft", ProviderReason: "s3150", ProviderHoldID: 42,
			}
		},
	})
	entry := &QueueEntry{ID: 9, To: NewRecipientFromEmail("person@outlook.com")}

	q.deliver(context.Background(), entry)
	if q.Depth() != 1 || entry.Attempts != 1 || entry.HeldProvider != "microsoft" {
		t.Fatalf("after first hold: depth=%d entry=%+v", q.Depth(), entry)
	}
	if got := q.HeldDepth("microsoft"); got != 1 {
		t.Fatalf("HeldDepth=%d, want 1", got)
	}
	if !terminalIsZero(terminal) {
		t.Fatalf("hold became terminal too early: %+v", terminal)
	}

	if woke := q.WakeProvider("microsoft"); woke != 1 {
		t.Fatalf("WakeProvider woke=%d, want 1", woke)
	}
	if entry.NextRetry.After(time.Now()) {
		t.Fatalf("WakeProvider left retry in future: %s", entry.NextRetry)
	}

	// A hold cannot retain mail forever. Once the ordinary retry budget is
	// consumed it becomes a provider-hold expiration (not a member bounce).
	q.mu.Lock()
	q.entries = nil
	q.mu.Unlock()
	q.deliver(context.Background(), entry)
	if terminal.Status != DeliveryStatusProviderHoldExpired || terminal.Provider != "microsoft" {
		t.Fatalf("terminal=%+v, want provider hold expiration", terminal)
	}
}

func TestSpoolRoundTripsHeldProvider(t *testing.T) {
	spool := NewSpool(t.TempDir())
	entry := &QueueEntry{
		ID:           10,
		From:         "sender@example.com",
		To:           NewRecipientFromEmail("person@outlook.com"),
		Data:         []byte("Subject: test\r\n\r\nbody"),
		HeldProvider: "microsoft",
	}
	if err := spool.Write(entry); err != nil {
		t.Fatal(err)
	}
	entries, err := spool.LoadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].HeldProvider != "microsoft" {
		t.Fatalf("entries=%+v, want held provider to survive restart", entries)
	}
}

func terminalIsZero(result DeliveryResult) bool { return result.Status == "" && result.EntryID == 0 }

func (g *fakeProviderHoldGate) CheckProviderDeliveryHold(context.Context, string) (int64, bool, bool, string, error) {
	return g.holdID, g.held, g.probe, g.reason, g.err
}

func (g *fakeProviderHoldGate) CheckProviderDeliveryHoldWithoutProbe(context.Context, string) (bool, error) {
	return g.held || g.probe, g.err
}

func (g *fakeProviderHoldGate) RecordProviderDeliveryProbeResult(_ context.Context, _ int64, status string, _ int) error {
	g.record = append(g.record, status)
	return nil
}

func TestDeliverMessageProviderHoldPreventsSMTPDial(t *testing.T) {
	gate := &fakeProviderHoldGate{holdID: 42, held: true, reason: "s3150"}
	dials := 0
	result := deliverMessageWithProviderHolds(
		context.Background(),
		&QueueEntry{ID: 1, From: "sender@example.com", To: NewRecipientFromEmail("person@contoso.example")},
		"smtp.atmos.email",
		func(context.Context, string) ([]*net.MX, error) {
			return []*net.MX{{Host: "contoso-example.mail.protection.outlook.com."}}, nil
		},
		func(context.Context, string) (net.Conn, error) {
			dials++
			return nil, errors.New("must not dial")
		},
		gate,
	)

	if result.Status != DeliveryStatusProviderHeld || result.Provider != "microsoft" || result.ProviderHoldID != 42 {
		t.Fatalf("result = %+v, want microsoft provider hold", result)
	}
	if dials != 0 {
		t.Fatalf("SMTP dial count=%d, want 0", dials)
	}
}

func TestDeliverMessageProviderProbeConsumesAllowanceAndAttemptsSMTP(t *testing.T) {
	gate := &fakeProviderHoldGate{holdID: 43, probe: true, reason: "s3150"}
	dials := 0
	result := deliverMessageWithProviderHolds(
		context.Background(),
		&QueueEntry{ID: 2, From: "sender@example.com", To: NewRecipientFromEmail("person@outlook.com")},
		"smtp.atmos.email",
		func(context.Context, string) ([]*net.MX, error) {
			return []*net.MX{{Host: "outlook-com.olc.protection.outlook.com."}}, nil
		},
		func(context.Context, string) (net.Conn, error) {
			dials++
			return nil, errors.New("probe dial reached")
		},
		gate,
	)

	if dials != 1 {
		t.Fatalf("SMTP dial count=%d, want 1", dials)
	}
	if result.ProviderProbeHoldID != 43 {
		t.Fatalf("probe hold id=%d, want 43; result=%+v", result.ProviderProbeHoldID, result)
	}
	if len(gate.record) != 1 || gate.record[0] != result.Status {
		t.Fatalf("probe results=%v, result status=%q", gate.record, result.Status)
	}
}

func TestDeliverMessageProviderProbeUsesOnlyHeldProviderMXs(t *testing.T) {
	const microsoftMX = "contoso.mail.protection.outlook.com"
	for _, tc := range []struct {
		status string
		code   int
		err    error
	}{
		{status: "sent", code: 250},
		{status: "deferred", code: 451, err: errors.New("temporary Microsoft failure")},
	} {
		t.Run(tc.status, func(t *testing.T) {
			gate := &fakeProviderHoldGate{holdID: 43, probe: true, reason: "s3150"}
			var attempts []string
			result := deliverMessageWithPolicy(t.Context(), &QueueEntry{To: NewRecipientFromEmail("person@contoso.example")},
				func(context.Context, string) ([]*net.MX, error) {
					return []*net.MX{
						{Host: "preferred.other-provider.example.", Pref: 10},
						{Host: microsoftMX + ".", Pref: 20},
						{Host: "fallback.other-provider.example.", Pref: 30},
					}, nil
				}, gate, func(_ context.Context, host string) (int, string, error) {
					attempts = append(attempts, host)
					if host == microsoftMX {
						return tc.code, "", tc.err
					}
					return 250, "", nil
				},
			)
			if !slices.Equal(attempts, []string{microsoftMX}) {
				t.Errorf("attempted MXs = %v, want only %s", attempts, microsoftMX)
			}
			if result.Status != tc.status || result.SMTPCode != tc.code || !slices.Equal(gate.record, []string{tc.status}) {
				t.Errorf("result = %+v, recorded = %v, want %s %d from Microsoft", result, gate.record, tc.status, tc.code)
			}
		})
	}
}

func TestQueueProviderProbeRejectionWaitsForAlternateMX(t *testing.T) {
	for _, tc := range []struct {
		status     string
		diagnostic string
	}{
		{status: "bounced", diagnostic: "mailbox unavailable"},
		{status: DeliveryStatusProviderBlocked, diagnostic: "550 5.7.1 network is on our block list (S3150)"},
	} {
		t.Run(tc.status, func(t *testing.T) {
			testQueueProviderProbeRejectionWaitsForAlternateMX(t, tc.status, tc.diagnostic)
		})
	}
}

func testQueueProviderProbeRejectionWaitsForAlternateMX(t *testing.T, status, diagnostic string) {
	t.Helper()
	const preferredMX = "preferred.other-provider.example"
	const microsoftMX = "contoso.mail.protection.outlook.com"
	gate := &fakeProviderHoldGate{holdID: 43, probe: true, reason: "s3150"}
	var attempts []string
	var terminal DeliveryResult
	q := NewQueue(func(result DeliveryResult) { terminal = result }, QueueConfig{
		DeliverFunc: func(ctx context.Context, entry *QueueEntry, _ string) DeliveryResult {
			return deliverMessageWithPolicy(ctx, entry, func(context.Context, string) ([]*net.MX, error) {
				return []*net.MX{{Host: preferredMX + ".", Pref: 10}, {Host: microsoftMX + ".", Pref: 20}}, nil
			}, gate, func(_ context.Context, host string) (int, string, error) {
				attempts = append(attempts, host)
				if host == microsoftMX {
					return 550, "", errors.New(diagnostic)
				}
				return 250, "", nil
			})
		},
	})
	spool := NewSpool(t.TempDir())
	q.SetSpool(spool)
	ctx := t.Context()
	if err := q.Enqueue(&QueueEntry{ID: 9, To: NewRecipientFromEmail("person@contoso.example")}); err != nil {
		t.Fatal(err)
	}
	q.deliver(ctx, q.takeReady(time.Now(), ""))
	entries, err := spool.LoadAll()
	if err != nil {
		t.Fatal(err)
	}
	if !terminalIsZero(terminal) || len(entries) != 1 || entries[0].HeldProvider != "microsoft" {
		t.Fatalf("terminal=%+v spool=%+v, want message held for retry", terminal, entries)
	}
	if !slices.Equal(attempts, []string{microsoftMX}) || !slices.Equal(gate.record, []string{status}) {
		t.Fatalf("attempts=%v recorded=%v, want only the Microsoft %s rejection", attempts, gate.record, status)
	}

	gate.probe = false
	if woke := q.WakeProvider("microsoft"); woke != 1 {
		t.Fatalf("woke %d entries, want 1", woke)
	}
	q.deliver(ctx, q.takeReady(time.Now(), ""))
	if terminal.Status != "sent" || !slices.Equal(attempts, []string{microsoftMX, preferredMX}) {
		t.Fatalf("terminal=%+v attempts=%v, want delivery through preferred MX after release", terminal, attempts)
	}
}

func TestDeliverMessageProviderHoldStoreFailureFailsClosed(t *testing.T) {
	gate := &fakeProviderHoldGate{err: errors.New("sqlite unavailable")}
	dials := 0
	result := deliverMessageWithProviderHolds(
		context.Background(),
		&QueueEntry{ID: 3, From: "sender@example.com", To: NewRecipientFromEmail("person@hotmail.com")},
		"smtp.atmos.email",
		func(context.Context, string) ([]*net.MX, error) {
			return []*net.MX{{Host: "hotmail-com.olc.protection.outlook.com."}}, nil
		},
		func(context.Context, string) (net.Conn, error) { dials++; return nil, errors.New("must not dial") },
		gate,
	)
	if result.Status != DeliveryStatusProviderHeld || result.ProviderReason != ProviderHoldReasonStoreUnavailable {
		t.Fatalf("result=%+v, want fail-closed provider hold", result)
	}
	if dials != 0 {
		t.Fatalf("SMTP dial count=%d, want 0", dials)
	}
}

func TestDirectOpMailSenderHonorsProviderHold(t *testing.T) {
	gate := &fakeProviderHoldGate{holdID: 44, held: true, reason: "s3150"}
	dials := 0
	sender := directOpMailSender(
		gate,
		func(context.Context, string) ([]*net.MX, error) {
			return []*net.MX{{Host: "outlook-com.olc.protection.outlook.com."}}, nil
		},
		func(context.Context, string) (net.Conn, error) {
			dials++
			return nil, errors.New("must not dial")
		},
	)

	err := sender(
		OpMailContext{RelayDomain: "smtp.atmos.email"},
		OpMailEnvelope{From: "ops@atmos.email", To: "person@outlook.com"},
		[]byte("Subject: test\r\n\r\nbody"),
	)
	if err == nil || !strings.Contains(err.Error(), "provider held") {
		t.Fatalf("error=%v, want provider-held failure", err)
	}
	if dials != 0 {
		t.Fatalf("SMTP dial count=%d, want 0", dials)
	}
}

func TestProviderForMXHost(t *testing.T) {
	for _, tc := range []struct {
		host string
		want string
	}{
		{"outlook-com.olc.protection.outlook.com.", "microsoft"},
		{"PROTECTION.OUTLOOK.COM", "microsoft"},
		{"mx.google.com.", ""},
		{"notprotection.outlook.com", ""},
	} {
		if got := providerForMXHost(tc.host); got != tc.want {
			t.Errorf("providerForMXHost(%q)=%q, want %q", tc.host, got, tc.want)
		}
	}
}
