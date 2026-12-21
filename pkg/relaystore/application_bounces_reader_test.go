// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"testing"
	"time"
)

func TestApplicationBounceReaderMigrationAndRetention(t *testing.T) {
	s := testStore(t)
	const did = "did:plc:reader-migration"
	now := time.Now().UTC()
	insertTestMemberWithDomain(t, s, did, "forum.test")
	eid, _, err := s.CreateInboundWebhookEndpoint(t.Context(), &InboundWebhookEndpoint{OwnerDID: did, URL: "https://forum.test/admin/email/handle_mail"})
	if err != nil {
		t.Fatal(err)
	}
	rid, err := s.CreateInboundRoute(t.Context(), &InboundRoute{OwnerDID: did, MatchDomain: "forum.test", MatchLocalpart: "*", WebhookEndpointID: eid})
	if err != nil {
		t.Fatal(err)
	}
	id, err := s.InsertMessage(t.Context(), &Message{MemberDID: did, FromAddr: "replies+verp-0123456789abcdef0123456789abcdef@forum.test", ToAddr: "failed@recipient.test", MessageID: "<migration@forum.test>", Status: MsgBounced, CreatedAt: now.Add(-90 * 24 * time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	appID, err := s.EnqueueInboundWebhookDelivery(t.Context(), &InboundWebhookDelivery{EndpointID: eid, AliasID: rid, Payload: []byte("synthetic application report")})
	if err != nil {
		t.Fatal(err)
	}
	ordinaryID, err := s.EnqueueInboundWebhookDelivery(t.Context(), &InboundWebhookDelivery{EndpointID: eid, Payload: []byte("ordinary inbound mail")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO application_bounce_reports(message_row_id,route_id,endpoint_id,delivery_id) VALUES(?,?,?,?)`, id, rid, eid, appID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`
		ALTER TABLE inbound_webhook_deliveries DROP COLUMN application_bounce;
		ALTER TABLE application_bounce_reports DROP COLUMN preference_revision;
		DROP TABLE application_bounce_preferences;`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.migrateApplicationBounces(); err != nil {
			t.Fatal(err)
		}
	}
	if report, err := s.ApplicationBounceForDelivery(t.Context(), appID); err != nil || report == nil || report.PreferenceRevision != 0 {
		t.Fatalf("legacy report provenance changed: %+v %v", report, err)
	}
	if preference, err := s.GetApplicationBouncePreference(t.Context(), did); err != nil || preference != nil {
		t.Fatalf("migration created a preference: %+v %v", preference, err)
	}
	// The queued application delivery still needs its report, so retention
	// must keep the message row and the report it cascades from.
	if n, err := s.PurgeOldMessages(t.Context(), now.Add(-30*24*time.Hour)); err != nil || n != 0 {
		t.Fatalf("purged=%d error=%v, want queued delivery preserved", n, err)
	}
	rows, err := s.DueInboundWebhookDeliveries(t.Context(), now.Add(time.Minute), 50)
	if err != nil || len(rows) != 2 {
		t.Fatalf("queued=%d error=%v", len(rows), err)
	}
	for _, row := range rows {
		if row.ApplicationBounce != (row.ID == appID) {
			t.Fatalf("incorrect queue provenance: %+v", row)
		}
		if row.ID != appID && row.ID != ordinaryID {
			t.Fatal("migration created new delivery")
		}
	}
	if report, err := s.ApplicationBounceForDelivery(t.Context(), appID); err != nil || report == nil {
		t.Fatalf("lost authorization context: %+v %v", report, err)
	}
}
