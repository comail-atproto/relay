// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestBoundPrivateWriters(t *testing.T) {
	s := testStoreWithPIIKey(t)
	s.piiMode = PIIModeBound
	ctx := context.Background()
	did := "did:plc:bound-writer"
	token, err := s.CreateUnverifiedMember(ctx, did, "handle", "old@example.net")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyMemberEmail(ctx, did, token); err != nil {
		t.Fatal(err)
	}
	token, err = s.SetPendingEmail(ctx, did, "new@example.net")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyMemberEmail(ctx, did, token); err != nil {
		t.Fatal(err)
	}
	var contact string
	if err := s.db.QueryRow(`SELECT contact_email FROM members WHERE did=?`, did).Scan(&contact); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(contact, boundPIIPrefix) {
		t.Fatal("promoted contact is not bound")
	}
	if _, err := s.CreateDeletionRequest(ctx, did, "test", time.Now(), time.Hour); err != nil {
		t.Fatal(err)
	}
	var snap string
	if err := s.db.QueryRow(`SELECT deletion_contact_email FROM members WHERE did=?`, did).Scan(&snap); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(snap, boundPIIPrefix) {
		t.Fatal("deletion snapshot is not bound")
	}
	d, err := s.GetDeletionRequest(ctx, did)
	if err != nil || d.ContactEmail != "new@example.net" {
		t.Fatalf("snapshot: %v %v", d, err)
	}
	p := &PendingEnrollment{Token: "bound-token", DID: did, Domain: "bound.example", ContactEmail: "pending@example.net", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)}
	if err := s.CreatePendingEnrollment(ctx, p); err != nil {
		t.Fatal(err)
	}
	var email string
	if err := s.db.QueryRow(`SELECT contact_email FROM pending_enrollments WHERE token=?`, p.Token).Scan(&email); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(email, boundPIIPrefix) {
		t.Fatal("enrollment contact is not bound")
	}
	if _, err := s.GetPendingEnrollment(ctx, p.Token); err != nil {
		t.Fatal(err)
	}
	in, _, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{OwnerDID: did, URL: "https://example.com/hook", StaticHeaders: map[string]string{"X-Key": "value"}})
	if err != nil {
		t.Fatal(err)
	}
	var secret, headers string
	if err := s.db.QueryRow(`SELECT hmac_secret,static_headers FROM inbound_webhook_endpoints WHERE id=?`, in).Scan(&secret, &headers); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, boundPIIPrefix) || !strings.HasPrefix(headers, boundPIIPrefix) {
		t.Fatal("inbound fields are not bound")
	}
	if _, err := s.GetInboundWebhookEndpoint(ctx, in, did); err != nil {
		t.Fatal(err)
	}
	out, err := s.CreateWebhookEndpoint(ctx, &WebhookEndpoint{MemberDID: did, URL: "https://example.com/hook", Secret: "secret", EventFilter: "*", Active: WebhookEndpointActive})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT secret FROM webhook_endpoints WHERE id=?`, out).Scan(&secret); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, boundPIIPrefix) {
		t.Fatal("outbound secret is not bound")
	}
	if _, err := s.GetWebhookEndpoint(ctx, out, did); err != nil {
		t.Fatal(err)
	}
}

func TestBoundAccountsNotificationWriter(t *testing.T) {
	s := testStoreWithPIIKey(t)
	s.piiMode = PIIModeBound
	m := authorizedMessage(t, s, "did:plc:bound-notification", 1)
	if err := s.QueueAccountsMessage(t.Context(), m); err != nil {
		t.Fatal(err)
	}
	var id int64
	var raw string
	if err := s.db.QueryRow(`SELECT id,payload FROM pending_notifications WHERE kind=?`, NotificationKindAccountsMessage).Scan(&id, &raw); err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(raw), &payload); err != nil {
		t.Fatal(err)
	}
	sealed, ok := payload["sealed"].(string)
	if !ok || !strings.HasPrefix(sealed, boundPIIPrefix) {
		t.Fatal("queued notification is not bound")
	}
	n := Notification{ID: id, Kind: NotificationKindAccountsMessage, Payload: payload}
	if _, err := s.AccountsMessage(n); err != nil {
		t.Fatal(err)
	}
	n.ID++
	if _, err := s.AccountsMessage(n); err == nil {
		t.Fatal("moved notification authenticated")
	}
}

func TestBoundEnrollmentDomainWrites(t *testing.T) {
	s := testStoreWithPIIKey(t)
	s.piiMode = PIIModeBound
	now := time.Now().UTC()
	member := &Member{DID: "did:plc:bound-enroll", Status: StatusActive, HourlyLimit: 10, DailyLimit: 100, CreatedAt: now, UpdatedAt: now}
	domain := &MemberDomain{Domain: "bound-enroll.example", DID: member.DID, APIKeyHash: []byte("hash"), DKIMRSAPriv: []byte{0x30, 'r'}, DKIMEdPriv: []byte{0x30, 'e'}, DKIMSelector: "sel", ContactEmail: "contact@example.net", ForwardTo: "forward@example.net", CreatedAt: now}
	if err := s.EnrollMember(t.Context(), member, domain); err != nil {
		t.Fatal(err)
	}
	var contact, forward string
	var rsa, ed []byte
	if err := s.db.QueryRow(`SELECT contact_email,forward_to,domain_mail_state.dkim_rsa_privkey,domain_mail_state.dkim_ed_privkey FROM member_domains JOIN domain_mail_state USING (domain) WHERE domain=?`, domain.Domain).Scan(&contact, &forward, &rsa, &ed); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(contact, boundPIIPrefix) || !strings.HasPrefix(forward, boundPIIPrefix) || len(rsa) == 0 || rsa[0] != boundBytesMagic || len(ed) == 0 || ed[0] != boundBytesMagic {
		t.Fatal("enrollment did not bind every private domain field")
	}
	got, err := s.GetMemberDomain(t.Context(), domain.Domain)
	if err != nil || got.ForwardTo != domain.ForwardTo {
		t.Fatalf("domain: %v %v", got, err)
	}
}

func TestBoundWriterRollsBackWhenEncryptionFails(t *testing.T) {
	s := testStoreWithPIIKey(t)
	s.piiMode = PIIModeBound
	msg := authorizedMessage(t, s, "did:plc:failed-write", 1)
	s.piiKey = nil
	if _, _, err := s.CreateInboundWebhookEndpoint(t.Context(), &InboundWebhookEndpoint{OwnerDID: msg.DID, URL: "https://example.com/hook"}); err == nil {
		t.Fatal("inbound encryption unexpectedly succeeded")
	}
	if _, err := s.CreateWebhookEndpoint(t.Context(), &WebhookEndpoint{MemberDID: msg.DID, URL: "https://example.com/hook", Secret: "secret", EventFilter: "*", Active: WebhookEndpointActive}); err == nil {
		t.Fatal("outbound encryption unexpectedly succeeded")
	}
	for _, table := range []string{"inbound_webhook_endpoints", "webhook_endpoints"} {
		var count int
		if err := s.db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil || count != 0 {
			t.Fatalf("%s partial row: %d %v", table, count, err)
		}
	}
}

func TestPrivateCopiesStayBound(t *testing.T) {
	for _, mode := range []PIIMode{PIIModeBound, PIIModeStrict} {
		t.Run(string(mode), func(t *testing.T) {
			s := testStoreWithPIIKey(t)
			s.piiMode = mode
			c := contactFixture()
			if err := s.StageAccountContact(t.Context(), c); err != nil {
				t.Fatal(err)
			}
			if err := s.CompleteAccountContact(t.Context(), c); err != nil {
				t.Fatal(err)
			}
			c.Previous = c.Operation
			c.Operation = strings.Repeat("2", 64)
			c.Email = "next@example.net"
			c.Signup = false
			if err := s.StageAccountContact(t.Context(), c); err != nil {
				t.Fatal(err)
			}
			if err := s.CompleteAccountContact(t.Context(), c); err != nil {
				t.Fatal(err)
			}
			member, err := s.GetMember(t.Context(), c.DID)
			if err != nil || member.ContactEmail != c.Email {
				t.Fatalf("Accounts completion: %v %v", member, err)
			}
			var contact string
			if err := s.db.QueryRow(`SELECT contact_email FROM members WHERE did=?`, c.DID).Scan(&contact); err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(contact, boundPIIPrefix) {
				t.Fatal("Accounts promotion lost binding")
			}
			if _, err := s.CreateDeletionRequest(t.Context(), c.DID, "test", time.Now(), time.Hour); err != nil {
				t.Fatal(err)
			}
			request, err := s.GetDeletionRequest(t.Context(), c.DID)
			if err != nil || request.ContactEmail != c.Email {
				t.Fatalf("snapshot: %v %v", request, err)
			}
			var snapshot string
			if err := s.db.QueryRow(`SELECT deletion_contact_email FROM members WHERE did=?`, c.DID).Scan(&snapshot); err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(snapshot, boundPIIPrefix) {
				t.Fatal("deletion snapshot lost binding")
			}
		})
	}
}

func TestPrivateLegacyVerificationStaysBound(t *testing.T) {
	for _, mode := range []PIIMode{PIIModeBound, PIIModeStrict} {
		t.Run(string(mode), func(t *testing.T) {
			s := testStoreWithPIIKey(t)
			s.piiMode = mode
			did := "did:plc:legacy-bound"
			first, err := s.CreateUnverifiedMember(t.Context(), did, "handle", "first@example.net")
			if err != nil {
				t.Fatal(err)
			}
			if err := s.VerifyMemberEmail(t.Context(), did, first); err != nil {
				t.Fatal(err)
			}
			token, err := s.SetPendingEmail(t.Context(), did, "next@example.net")
			if err != nil {
				t.Fatal(err)
			}
			if err := s.VerifyMemberEmail(t.Context(), did, token); err != nil {
				t.Fatal(err)
			}
			member, err := s.GetMember(t.Context(), did)
			if err != nil || member.ContactEmail != "next@example.net" {
				t.Fatalf("legacy promotion: %v %v", member, err)
			}
			var contact string
			if err := s.db.QueryRow(`SELECT contact_email FROM members WHERE did=?`, did).Scan(&contact); err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(contact, boundPIIPrefix) {
				t.Fatal("legacy promotion lost binding")
			}
		})
	}
}

func TestBoundLegacyRotations(t *testing.T) {
	s := testStoreWithPIIKey(t)
	insertTestMemberWithDomain(t, s, "did:plc:bound-rotate", "rotate-bound.example")
	if _, err := s.db.Exec(`UPDATE member_domains SET forward_to=? WHERE domain=?`, "forward@example.net", "rotate-bound.example"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE domain_mail_state SET dkim_rsa_privkey=?,dkim_ed_privkey=? WHERE domain=?`, []byte{0x30, 'r'}, []byte{0x30, 'e'}, "rotate-bound.example"); err != nil {
		t.Fatal(err)
	}
	s.piiMode = PIIModeBound
	if _, err := s.RotateLegacyForwardToRows(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RotateLegacyDKIMRows(t.Context()); err != nil {
		t.Fatal(err)
	}
	var forward string
	var rsa, ed []byte
	if err := s.db.QueryRow(`SELECT forward_to,domain_mail_state.dkim_rsa_privkey,domain_mail_state.dkim_ed_privkey FROM member_domains JOIN domain_mail_state USING (domain) WHERE domain=?`, "rotate-bound.example").Scan(&forward, &rsa, &ed); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(forward, boundPIIPrefix) || len(rsa) == 0 || rsa[0] != boundBytesMagic || len(ed) == 0 || ed[0] != boundBytesMagic {
		t.Fatal("rotation wrote unbound data")
	}
	if _, err := s.GetMemberDomain(t.Context(), "rotate-bound.example"); err != nil {
		t.Fatal(err)
	}
}
