// SPDX-License-Identifier: AGPL-3.0-or-later

package osprey

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestEventSerialization(t *testing.T) {
	evt := Event{
		SendTime: time.Date(2026, 4, 13, 12, 0, 0, 0, time.UTC),
		Data: ActionData{
			ActionID:   "1",
			ActionName: EventRelayAttempt,
			Data: EventData{
				EventType:      EventRelayAttempt,
				SenderDID:      "did:plc:abc123",
				SenderDomain:   "example.com",
				RecipientCount: 3,
				SendCount:      42,
				MemberAgeDays:  2,
			},
		},
	}

	data, err := json.Marshal(evt)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	// Round-trip
	var decoded Event
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if decoded.Data.ActionName != EventRelayAttempt {
		t.Errorf("action_name = %q, want %q", decoded.Data.ActionName, EventRelayAttempt)
	}
	if decoded.Data.Data.SenderDID != "did:plc:abc123" {
		t.Errorf("sender_did = %q, want %q", decoded.Data.Data.SenderDID, "did:plc:abc123")
	}
	if decoded.Data.Data.RecipientCount != 3 {
		t.Errorf("recipient_count = %d, want 3", decoded.Data.Data.RecipientCount)
	}
	if decoded.Data.Data.MemberAgeDays != 2 {
		t.Errorf("member_age_days = %d, want 2", decoded.Data.Data.MemberAgeDays)
	}
}

func TestEventSerializationDeliveryResult(t *testing.T) {
	evt := Event{
		SendTime: time.Now().UTC(),
		Data: ActionData{
			ActionID:   "99",
			ActionName: EventDeliveryResult,
			Data: EventData{
				EventType:       EventDeliveryResult,
				SenderDID:       "did:plc:xyz789",
				SenderDomain:    "mail.example.com",
				RecipientDomain: "gmail.com",
				DeliveryStatus:  "bounced",
				SMTPCode:        550,
				BounceRate:      8.5,
			},
		},
	}

	data, err := json.Marshal(evt)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var decoded Event
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	d := decoded.Data.Data
	if d.DeliveryStatus != "bounced" {
		t.Errorf("delivery_status = %q, want %q", d.DeliveryStatus, "bounced")
	}
	if d.SMTPCode != 550 {
		t.Errorf("smtp_code = %d, want 550", d.SMTPCode)
	}
	if d.BounceRate != 8.5 {
		t.Errorf("bounce_rate = %f, want 8.5", d.BounceRate)
	}
	if d.RecipientDomain != "gmail.com" {
		t.Errorf("recipient_domain = %q, want %q", d.RecipientDomain, "gmail.com")
	}
}

func TestEventOmitsEmptyFields(t *testing.T) {
	evt := Event{
		SendTime: time.Now().UTC(),
		Data: ActionData{
			ActionID:   "1",
			ActionName: EventRelayRejected,
			Data: EventData{
				EventType:    EventRelayRejected,
				SenderDID:    "did:plc:abc123",
				RejectReason: "rate_limit",
			},
		},
	}

	data, err := json.Marshal(evt)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	// Fields with omitempty should not appear when zero/empty
	var raw map[string]interface{}
	json.Unmarshal(data, &raw)
	inner := raw["data"].(map[string]interface{})["data"].(map[string]interface{})

	if _, ok := inner["sender_domain"]; ok {
		t.Error("sender_domain should be omitted when empty")
	}
	if _, ok := inner["recipient_domain"]; ok {
		t.Error("recipient_domain should be omitted when empty")
	}
	if _, ok := inner["smtp_code"]; ok {
		t.Error("smtp_code should be omitted when zero")
	}

	// Fields WITHOUT omitempty must always appear, even at zero.
	// MemberAgeDays=0 (day-zero sender) and SendCount=0 (first send) are
	// critical reputation signals for Osprey — they must not be dropped.
	if _, ok := inner["send_count"]; !ok {
		t.Error("send_count must be present even when zero")
	}
	if _, ok := inner["member_age_days"]; !ok {
		t.Error("member_age_days must be present even when zero")
	}
}

func TestNoopEmitter(t *testing.T) {
	e := Noop()
	if e.Enabled() {
		t.Error("noop emitter should not be enabled")
	}

	// Should not panic
	e.Emit(context.TODO(), EventData{EventType: EventRelayAttempt, SenderDID: "did:plc:test"})

	if err := e.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
}

func TestEventConstants(t *testing.T) {
	// Verify event type constants match expected strings
	tests := []struct {
		got, want string
	}{
		{EventRelayAttempt, "relay_attempt"},
		{EventRelayRejected, "relay_rejected"},
		{EventDeliveryResult, "delivery_result"},
		{EventBounceReceived, "bounce_received"},
		{EventMemberSuspended, "member_suspended"},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("constant = %q, want %q", tt.got, tt.want)
		}
	}
}
