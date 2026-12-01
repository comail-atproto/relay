// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"testing"
	"time"
)

func remainingBoundFixture(t *testing.T, key PIIKey, table, column, row, value string) string {
	t.Helper()
	b, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, g.NonceSize())
	return "ENC:ROW1:" + base64.StdEncoding.EncodeToString(g.Seal(nonce, nonce, []byte(value), []byte(table+"\x00"+column+"\x00"+row)))
}

func TestRemainingBoundEndpointAndEnrollmentReads(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()
	did := "did:plc:remaining"
	for _, token := range []string{"token1", "token2"} {
		err := s.CreatePendingEnrollment(ctx, &PendingEnrollment{Token: token, DID: did, Domain: token + ".example", ContactEmail: "legacy@example.net", CreatedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
	}
	bound := remainingBoundFixture(t, s.piiKey, "pending_enrollments", "contact_email", "token1", "one@example.net")
	if _, err := s.db.Exec(`UPDATE pending_enrollments SET contact_email=? WHERE token=?`, bound, "token1"); err != nil {
		t.Fatal(err)
	}
	p, err := s.GetPendingEnrollment(ctx, "token1")
	if err != nil || p.ContactEmail != "one@example.net" {
		t.Fatalf("enrollment: %v %v", p, err)
	}
	if _, err := s.ListActivePendingEnrollmentsByDID(ctx, did); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE pending_enrollments SET contact_email=? WHERE token=?`, bound, "token2"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetPendingEnrollment(ctx, "token2"); err == nil {
		t.Fatal("enrollment row copy accepted")
	}
	id, _, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{OwnerDID: did, URL: "https://example.com/hook"})
	if err != nil {
		t.Fatal(err)
	}
	id2, _, err := s.CreateInboundWebhookEndpoint(ctx, &InboundWebhookEndpoint{OwnerDID: did, URL: "https://example.net/hook"})
	if err != nil {
		t.Fatal(err)
	}
	row := strconv.FormatInt(id, 10)
	secret := remainingBoundFixture(t, s.piiKey, "inbound_webhook_endpoints", "hmac_secret", row, "mysecret")
	headers := remainingBoundFixture(t, s.piiKey, "inbound_webhook_endpoints", "static_headers", row, `{"X-Test":"value"}`)
	if _, err := s.db.Exec(`UPDATE inbound_webhook_endpoints SET hmac_secret=?,static_headers=? WHERE id=?`, secret, headers, id); err != nil {
		t.Fatal(err)
	}
	ep, err := s.GetInboundWebhookEndpoint(ctx, id, did)
	if err != nil || ep.HMACSecret != "mysecret" || ep.StaticHeaders["X-Test"] != "value" {
		t.Fatalf("inbound: %v %v", ep, err)
	}
	if _, err := s.ListInboundWebhookEndpoints(ctx, did); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE inbound_webhook_endpoints SET hmac_secret=? WHERE id=?`, secret, id2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetInboundWebhookEndpoint(ctx, id2, did); err == nil {
		t.Fatal("inbound row copy accepted")
	}
	if _, err := s.db.Exec(`UPDATE inbound_webhook_endpoints SET static_headers=? WHERE id=?`, secret, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetInboundWebhookEndpoint(ctx, id, did); err == nil {
		t.Fatal("inbound column copy accepted")
	}
	out, err := s.CreateWebhookEndpoint(ctx, &WebhookEndpoint{MemberDID: did, URL: "https://example.org/hook", Secret: "legacy", EventFilter: "*", Active: WebhookEndpointActive})
	if err != nil {
		t.Fatal(err)
	}
	out2, err := s.CreateWebhookEndpoint(ctx, &WebhookEndpoint{MemberDID: did, URL: "https://example.org/hook2", Secret: "legacy", EventFilter: "*", Active: WebhookEndpointActive})
	if err != nil {
		t.Fatal(err)
	}
	sec := remainingBoundFixture(t, s.piiKey, "webhook_endpoints", "secret", strconv.FormatInt(out, 10), "outsecret")
	if _, err := s.db.Exec(`UPDATE webhook_endpoints SET secret=? WHERE id=?`, sec, out); err != nil {
		t.Fatal(err)
	}
	e, err := s.GetWebhookEndpoint(ctx, out, did)
	if err != nil || e.Secret != "outsecret" {
		t.Fatalf("outbound: %v %v", e, err)
	}
	if _, err := s.ListWebhookEndpoints(ctx, did); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE webhook_endpoints SET secret=? WHERE id=?`, sec, out2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetWebhookEndpoint(ctx, out2, did); err == nil {
		t.Fatal("outbound row copy accepted")
	}
}

func TestRemainingBoundAccountsMessage(t *testing.T) {
	s := testStoreWithPIIKey(t)
	m := authorizedMessage(t, s, "did:plc:boundmail", 1)
	clear, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	sealed := remainingBoundFixture(t, s.piiKey, "pending_notifications", "payload", "42", string(clear))
	n := Notification{ID: 42, Kind: NotificationKindAccountsMessage, Payload: map[string]any{"sealed": sealed}}
	got, err := s.AccountsMessage(n)
	if err != nil || got != m {
		t.Fatalf("bound message: %v %v", got, err)
	}
	for _, id := range []int64{0, 43} {
		n.ID = id
		if _, err := s.AccountsMessage(n); err == nil {
			t.Fatal("missing or wrong notification row accepted")
		}
	}
}

func TestBoundDeletionSnapshot(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()
	did := "did:plc:bound-deletion"
	if _, err := s.CreateUnverifiedMember(ctx, did, "handle", "owner@example.net"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateDeletionRequest(ctx, did, "test", time.Now(), time.Hour); err != nil {
		t.Fatal(err)
	}
	bound := remainingBoundFixture(t, s.piiKey, "members", "deletion_contact_email", did, "snapshot@example.net")
	if _, err := s.db.Exec(`UPDATE members SET deletion_contact_email=? WHERE did=?`, bound, did); err != nil {
		t.Fatal(err)
	}
	d, err := s.GetDeletionRequest(ctx, did)
	if err != nil || d.ContactEmail != "snapshot@example.net" {
		t.Fatalf("deletion snapshot: %v %v", d, err)
	}
	if _, err := s.db.Exec(`UPDATE members SET contact_email=? WHERE did=?`, bound, did); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetMember(ctx, did); err == nil {
		t.Fatal("snapshot moved into contact column accepted")
	}
}
