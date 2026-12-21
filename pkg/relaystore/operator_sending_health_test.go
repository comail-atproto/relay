// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"testing"
	"time"
)

func TestSendingActivitySkipsFailedSubmissions(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	const did, domain = "did:plc:sender", "sender.example.test"
	insertTestMemberWithDomain(t, s, did, domain)
	at := time.Now().UTC().Truncate(time.Second)
	for _, fixture := range []struct {
		status string
		code   int
		at     time.Time
	}{
		{MsgQueued, 0, at.Add(-2 * time.Second)},
		{MsgBounced, 550, at.Add(-time.Second)},
		{MsgFailed, 554, at},
		{MsgFailed, 0, at.Add(time.Second)},
	} {
		if _, err := s.InsertMessage(ctx, &Message{
			MemberDID: did, FromAddr: "alice@" + domain, ToAddr: "bob@example.test",
			Status: fixture.status, SMTPCode: fixture.code, CreatedAt: fixture.at,
		}); err != nil {
			t.Fatal(err)
		}
	}

	activity, err := s.GetSendingActivity(ctx, did, domain, at.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if activity.Accepted != 3 || activity.Bounced != 1 || activity.LastOutcome != "accepted" || !activity.LastAt.Equal(at) {
		t.Fatalf("activity = %+v, want three accepted and one bounced, last accepted at %v", activity, at)
	}
}

func TestSendingActivityReportsRejectionInSameSecond(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	const did, domain = "did:plc:sender", "sender.example.test"
	insertTestMemberWithDomain(t, s, did, domain)
	at := time.Now().UTC().Truncate(time.Second)
	if _, err := s.InsertMessage(ctx, &Message{
		MemberDID: did, FromAddr: "alice@" + domain, ToAddr: "bob@example.test",
		Status: MsgQueued, CreatedAt: at.Add(100 * time.Millisecond),
	}); err != nil {
		t.Fatal(err)
	}
	const reason = "rate_limit"
	if err := s.InsertRelayEvent(ctx, &RelayEvent{
		ActionName: "relay_rejected", SenderDID: did, SenderDomain: domain,
		EventTimestamp: at.Add(200 * time.Millisecond), RejectReason: reason,
	}); err != nil {
		t.Fatal(err)
	}
	activity, err := s.GetSendingActivity(ctx, did, domain, at.Add(-time.Hour))
	if err != nil || activity.Accepted != 1 || activity.LastOutcome != "rejected" || activity.LastReason != reason || !activity.LastAt.Equal(at) {
		t.Fatalf("activity = %+v, %v; want same-second rejection", activity, err)
	}
}

func TestDomainHealthNotificationsSummarizesLatestEvent(t *testing.T) {
	s := newWebhookTestStore(t)
	ctx := t.Context()
	const did, domain = "did:plc:sender", "sender.example.test"
	const event = WebhookEventDomainPaused
	var endpoints [2]int64
	for i := range endpoints {
		id, err := s.CreateWebhookEndpoint(ctx, &WebhookEndpoint{
			MemberDID: did, URL: "https://example.test/hook", Secret: "test-secret",
			Active: WebhookEndpointActive, EventFilter: event,
		})
		if err != nil {
			t.Fatal(err)
		}
		endpoints[i] = id
	}
	at := time.Now().UTC().Truncate(time.Second)
	enqueue := func(id, eventKey string, endpoint int64, created time.Time) {
		t.Helper()
		if _, err := s.EnqueueWebhookDelivery(ctx, &WebhookDelivery{
			ID: id, MemberDID: did, EndpointID: endpoint, EventType: event, IdempotencyKey: eventKey,
			Payload: []byte(`{"memberDomain":"sender.example.test"}`), CreatedAt: created,
		}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want string) {
		t.Helper()
		notifications, err := s.DomainHealthNotifications(ctx, did, domain, at)
		if err != nil {
			t.Fatal(err)
		}
		if len(notifications) == 0 || notifications[0].Event != event || notifications[0].Status != want || notifications[0].At.IsZero() {
			t.Fatalf("notifications = %+v, want %s for %s", notifications, want, event)
		}
	}
	enqueue("wd_a", "first", endpoints[0], at)
	enqueue("wd_z", "first", endpoints[1], at.Add(time.Second))
	if err := s.MarkWebhookDeliverySucceeded(ctx, "wd_z", endpoints[1], 200); err != nil {
		t.Fatal(err)
	}
	check("enqueued")
	if err := s.MarkWebhookDeliveryRetry(ctx, "wd_a", endpoints[0], 500, "test failure", at, true); err != nil {
		t.Fatal(err)
	}
	check("failed")

	// A later event in the same second can succeed independently.
	enqueue("wd_b", "second", endpoints[0], at)
	enqueue("wd_c", "second", endpoints[1], at)
	for i, id := range []string{"wd_b", "wd_c"} {
		if err := s.MarkWebhookDeliverySucceeded(ctx, id, endpoints[i], 200); err != nil {
			t.Fatal(err)
		}
	}
	check("delivered")
}
