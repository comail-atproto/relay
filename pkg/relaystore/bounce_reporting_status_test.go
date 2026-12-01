// SPDX-License-Identifier: AGPL-3.0-or-later
package relaystore

import (
	"testing"
	"time"
)

func TestLatestApplicationBounceDelivery_OwnerIsolation(t *testing.T) {
	s := inboundTestStore(t)
	ctx := t.Context()
	timestamp := time.Date(2026, 10, 13, 7, 0, 0, 0, time.UTC)
	for _, fixture := range []struct {
		owner   string
		app     int
		status  string
		created time.Time
	}{
		{"did:plc:owner", 1, "delivered", timestamp},
		{"did:plc:owner", 0, "queued", timestamp.Add(time.Minute)},
		{"did:plc:other", 1, "dead_letter", timestamp.Add(time.Hour)},
	} {
		endpoint, _, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{OwnerDID: fixture.owner, URL: "https://application.example.test/mail", PayloadMode: InboundPayloadModeRaw})
		if err != nil {
			t.Fatal(err)
		}
		id, err := s.EnqueueInboundWebhookDelivery(ctx, &InboundWebhookDelivery{EndpointID: endpoint, Payload: []byte("private-test-payload"), CreatedAt: fixture.created})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.ExecContext(ctx, "UPDATE inbound_webhook_deliveries SET application_bounce=?, status=?, delivered_at=? WHERE id=?", fixture.app, fixture.status, formatTime(timestamp), id); err != nil {
			t.Fatal(err)
		}
	}
	report, err := s.LatestApplicationBounceDelivery(ctx, "did:plc:owner")
	if err != nil {
		t.Fatal(err)
	}
	if report == nil || report.Status != "delivered" {
		t.Fatalf("leaked another owner's report or ordinary inbound: %+v", report)
	}
	if report.CreatedAt != timestamp.Format(time.RFC3339) || report.DeliveredAt != timestamp.Format(time.RFC3339) {
		t.Fatalf("timestamps are not unambiguous UTC: %+v", report)
	}
	for _, did := range []string{"", "did:plc:missing"} {
		report, err := s.LatestApplicationBounceDelivery(ctx, did)
		if err != nil || report != nil {
			t.Fatalf("missing owner returned report: %+v %v", report, err)
		}
	}
}
