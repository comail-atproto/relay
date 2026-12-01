// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func applicationBounceFixture(t *testing.T) (*Store, *Message, int64) {
	t.Helper()
	s := testStore(t)
	insertTestMemberWithDomain(t, s, "did:plc:application", "forum.test")
	id, _, err := s.CreateInboundWebhookEndpoint(t.Context(), &InboundWebhookEndpoint{OwnerDID: "did:plc:application", URL: "https://forum.test/admin/email/handle_mail", PayloadMode: InboundPayloadModeForm})
	if err != nil {
		t.Fatal(err)
	}
	routeID, err := s.CreateInboundRoute(t.Context(), &InboundRoute{OwnerDID: "did:plc:application", MatchDomain: "forum.test", MatchLocalpart: "*", WebhookEndpointID: id})
	if err != nil {
		t.Fatal(err)
	}
	m := &Message{MemberDID: "did:plc:application", FromAddr: "replies+verp-0123456789abcdef0123456789abcdef@forum.test", ToAddr: "alice@recipient.test", MessageID: "<original@forum.test>", Status: MsgQueued, CreatedAt: time.Now().UTC()}
	return s, m, routeID
}

func TestApplicationBounce_DurableDedupSurvivesPayloadPurge(t *testing.T) {
	s, m, route := applicationBounceFixture(t)
	id, err := s.InsertMessageWithBounceRoute(t.Context(), m, route)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.UpdateMessageStatusWithBounce(t.Context(), id, MsgBounced, 450, "4.2.0", "recipient unavailable"); err != nil {
			t.Fatal(err)
		}
	}
	reports, err := s.PendingApplicationBounces(t.Context(), 50)
	if err != nil || len(reports) != 1 {
		t.Fatalf("reports=%+v err=%v", reports, err)
	}
	for range 2 {
		if err := s.EnqueueApplicationBounce(t.Context(), reports[0], []byte("metadata report")); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := s.DueInboundWebhookDeliveries(t.Context(), time.Now().UTC().Add(time.Minute), 50)
	if err != nil || len(rows) != 1 {
		t.Fatalf("deliveries=%+v err=%v", rows, err)
	}
	if err := s.MarkInboundWebhookDelivered(t.Context(), rows[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PurgeInboundWebhookTerminalDeliveries(t.Context(), time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.EnqueueApplicationBounce(t.Context(), reports[0], []byte("duplicate")); err != nil {
		t.Fatal(err)
	}
	rows, err = s.DueInboundWebhookDeliveries(t.Context(), time.Now().UTC().Add(time.Minute), 50)
	if err != nil || len(rows) != 0 {
		t.Fatalf("purged payload was replayed: %+v %v", rows, err)
	}
}

func TestApplicationBounce_LateDSNRequiresUnambiguousOwnedMessage(t *testing.T) {
	s, m, route := applicationBounceFixture(t)
	id, err := s.InsertMessageWithBounceRoute(t.Context(), m, route)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateMessageStatus(t.Context(), id, MsgSent, 250); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][3]string{{"did:plc:other", m.ToAddr, m.MessageID}, {m.MemberDID, "wrong@recipient.test", m.MessageID}, {m.MemberDID, m.ToAddr, ""}, {m.MemberDID, m.ToAddr, "<unknown@test>"}} {
		matched, err := s.RecordApplicationDSN(t.Context(), args[0], args[1], args[2], "5.1.1", "550 User unknown")
		if matched || err != nil {
			t.Fatalf("unsafe match %v: %t %v", args, matched, err)
		}
	}
	matched, err := s.RecordApplicationDSN(t.Context(), m.MemberDID, strings.ToUpper(m.ToAddr), m.MessageID, "5.1.1", "550 User unknown")
	if !matched || err != nil {
		t.Fatalf("valid late bounce: %t %v", matched, err)
	}
	reports, err := s.PendingApplicationBounces(t.Context(), 50)
	if err != nil || len(reports) != 1 || reports[0].MessageRowID != id {
		t.Fatalf("reports %+v %v", reports, err)
	}
	msg, err := s.GetMessage(t.Context(), id)
	if err != nil || msg.Status != MsgSent || msg.SMTPCode != 250 || msg.DeliveredAt.IsZero() {
		t.Fatalf("message %+v %v", msg, err)
	}
	if _, err := s.InsertMessageWithBounceRoute(t.Context(), m, route); err != nil {
		t.Fatal(err)
	}
	matched, err = s.RecordApplicationDSN(t.Context(), m.MemberDID, m.ToAddr, m.MessageID, "5.1.1", "duplicate original ID")
	if matched || err != nil {
		t.Fatalf("ambiguous Message-ID matched: %t %v", matched, err)
	}
}

func TestApplicationBounce_LateFailureSurvivesSMTPAcceptanceCallback(t *testing.T) {
	s, m, route := applicationBounceFixture(t)
	id, err := s.InsertMessageWithBounceRoute(t.Context(), m, route)
	if err != nil {
		t.Fatal(err)
	}
	matched, err := s.RecordApplicationDSN(t.Context(), m.MemberDID, m.ToAddr, m.MessageID, "5.1.1", "unknown recipient")
	if !matched || err != nil {
		t.Fatalf("bounce match=%t error=%v", matched, err)
	}
	// The recipient's mail server can return a bounce before our worker saves
	// its earlier acceptance. Saving that acceptance must not erase the bounce.
	if err := s.UpdateMessageStatus(t.Context(), id, MsgSent, 250); err != nil {
		t.Fatal(err)
	}
	reports, err := s.PendingApplicationBounces(t.Context(), 50)
	if err != nil || len(reports) != 1 || reports[0].Suppressed {
		t.Fatalf("lost accepted failure: %+v %v", reports, err)
	}
}

func TestApplicationBounce_NoHistoricalReplayAndCascadeErasure(t *testing.T) {
	s, m, route := applicationBounceFixture(t)
	m.Status = MsgBounced
	if _, err := s.InsertMessage(t.Context(), m); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DROP TABLE application_bounce_reports`); err != nil {
		t.Fatal(err)
	}
	if err := s.migrateApplicationBounces(); err != nil {
		t.Fatal(err)
	}
	reports, err := s.PendingApplicationBounces(t.Context(), 50)
	if err != nil || len(reports) != 0 {
		t.Fatalf("historical reports %+v %v", reports, err)
	}
	id, err := s.InsertMessageWithBounceRoute(t.Context(), m, route)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateMessageStatusWithBounce(t.Context(), id, MsgBounced, 550, "5.1.1", "unknown user"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteMember(t.Context(), m.MemberDID); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM application_bounce_reports`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("erased account left reports: %d %v", count, err)
	}
}

func TestApplicationBounce_RejectForeignRouteAndIgnoreTestTraffic(t *testing.T) {
	s, m, route := applicationBounceFixture(t)
	insertTestMemberWithDomain(t, s, "did:plc:other", "other.test")
	m.MemberDID = "did:plc:other"
	if _, err := s.InsertMessageWithBounceRoute(t.Context(), m, route); !errors.Is(err, ErrRouteNotFound) {
		t.Fatalf("foreign route error = %v, want ErrRouteNotFound", err)
	}
	if n := countRows(t, s, "messages", "member_did", m.MemberDID); n != 0 {
		t.Fatalf("foreign route left %d messages behind", n)
	}
	m.MemberDID = "did:plc:application"
	m.IsTest = true
	id, err := s.InsertMessageWithBounceRoute(t.Context(), m, route)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateMessageStatusWithBounce(t.Context(), id, MsgBounced, 550, "5.1.1", "test"); err != nil {
		t.Fatal(err)
	}
	reports, err := s.PendingApplicationBounces(t.Context(), 50)
	if err != nil || len(reports) != 0 {
		t.Fatalf("test generated feedback %+v %v", reports, err)
	}
}

func TestApplicationBounce_DeliveryProvenanceSurvivesMigrationAndMessagePurge(t *testing.T) {
	s, m, route := applicationBounceFixture(t)
	now := time.Now().UTC()
	m.CreatedAt = now.Add(-90 * 24 * time.Hour)
	id, err := s.InsertMessageWithBounceRoute(t.Context(), m, route)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateMessageStatusWithBounce(t.Context(), id, MsgBounced, 550, "5.1.1", "unknown recipient"); err != nil {
		t.Fatal(err)
	}
	reports, err := s.PendingApplicationBounces(t.Context(), 50)
	if err != nil || len(reports) != 1 {
		t.Fatalf("reports=%+v error=%v", reports, err)
	}
	if err := s.EnqueueApplicationBounce(t.Context(), reports[0], []byte("application feedback")); err != nil {
		t.Fatal(err)
	}
	ordinaryID, err := s.EnqueueInboundWebhookDelivery(t.Context(), &InboundWebhookDelivery{EndpointID: reports[0].EndpointID, Payload: []byte("ordinary inbound mail")})
	if err != nil {
		t.Fatal(err)
	}
	// Start with a queue table without the application_bounce column. The
	// migration must upgrade an existing store without creating new reports.
	if _, err := s.db.Exec(`ALTER TABLE inbound_webhook_deliveries DROP COLUMN application_bounce`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.migrateApplicationBounces(); err != nil {
			t.Fatal(err)
		}
	}
	if deleted, err := s.PurgeOldMessages(t.Context(), now.Add(-30*24*time.Hour)); err != nil || deleted != 1 {
		t.Fatalf("purged=%d error=%v", deleted, err)
	}
	rows, err := s.DueInboundWebhookDeliveries(t.Context(), now.Add(time.Minute), 50)
	if err != nil || len(rows) != 2 {
		t.Fatalf("queued=%d error=%v", len(rows), err)
	}
	for _, row := range rows {
		if row.ApplicationBounce != (row.ID != ordinaryID) {
			t.Fatalf("lost delivery provenance: %+v", row)
		}
		if row.ID != ordinaryID {
			if report, err := s.ApplicationBounceForDelivery(t.Context(), row.ID); err != nil || report != nil {
				t.Fatalf("purged authorization context: %+v %v", report, err)
			}
		}
	}
}
