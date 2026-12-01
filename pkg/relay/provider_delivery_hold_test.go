// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"net"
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
