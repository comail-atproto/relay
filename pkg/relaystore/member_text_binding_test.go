// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"testing"
	"time"
)

func memberBoundFixture(t *testing.T, key PIIKey, did, column, value string) string {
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
	return "ENC:ROW1:" + base64.StdEncoding.EncodeToString(g.Seal(nonce, nonce, []byte(value), []byte("members\x00"+column+"\x00"+did)))
}

func TestMemberBoundEmailReadersAndCopies(t *testing.T) {
	s := testStoreWithPIIKey(t)
	ctx := context.Background()
	did := "did:plc:memberbinding"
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
	contact := memberBoundFixture(t, s.piiKey, did, "contact_email", "old@example.net")
	pending := memberBoundFixture(t, s.piiKey, did, "pending_email", "new@example.net")
	if _, err := s.db.Exec(`UPDATE members SET contact_email=?,pending_email=? WHERE did=?`, contact, pending, did); err != nil {
		t.Fatal(err)
	}
	m, err := s.GetMember(ctx, did)
	if err != nil || m.ContactEmail != "old@example.net" || m.PendingEmail != "new@example.net" {
		t.Fatalf("member: %v %v", m, err)
	}
	list, err := s.ListMembersWithDomainsByDIDs(ctx, []string{did})
	if err != nil || len(list) != 1 || list[0].ContactEmail != "old@example.net" {
		t.Fatalf("summary: %v %v", list, err)
	}
	if err := s.VerifyMemberEmail(ctx, did, token); err != nil {
		t.Fatal(err)
	}
	m, err = s.GetMember(ctx, did)
	if err != nil || m.ContactEmail != "new@example.net" || m.PendingEmail != "" {
		t.Fatalf("promotion: %v %v", m, err)
	}
	if _, err := s.db.Exec(`UPDATE members SET contact_email=? WHERE did=?`, contact, did); err != nil {
		t.Fatal(err)
	}
	request, err := s.CreateDeletionRequest(ctx, did, "test", time.Now(), time.Hour)
	if err != nil || request.ContactEmail != "old@example.net" {
		t.Fatalf("deletion create: %v %v", request, err)
	}
	request, err = s.GetDeletionRequest(ctx, did)
	if err != nil || request.ContactEmail != "old@example.net" {
		t.Fatalf("deletion get: %v %v", request, err)
	}
	if _, err := s.db.Exec(`UPDATE members SET pending_email=? WHERE did=?`, contact, did); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetMember(ctx, did); err == nil {
		t.Fatal("column copy authenticated")
	}
	if _, err := s.db.Exec(`UPDATE members SET pending_email='' WHERE did=?`, did); err != nil {
		t.Fatal(err)
	}
	other := "did:plc:memberother"
	if _, err := s.CreateUnverifiedMember(ctx, other, "handle", "other@example.net"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE members SET contact_email=? WHERE did=?`, contact, other); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetMember(ctx, other); err == nil {
		t.Fatal("row copy authenticated")
	}
}

func TestAccountsBoundPendingEmail(t *testing.T) {
	s := testStoreWithPIIKey(t)
	c := contactFixture()
	if err := s.StageAccountContact(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteAccountContact(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	message := AccountsMessage{ID: "2222222222222222222222222222222222222222222222222222222222222222", DID: c.DID, To: "changed@example.test", Subject: "Verify", Text: "message"}
	c.Previous = c.Operation
	c.Operation = message.ID
	c.Email = message.To
	c.Signup = false
	c.MessageHash = accountsMessageHash(message)
	if err := s.StageAccountContact(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	bound := memberBoundFixture(t, s.piiKey, c.DID, "pending_email", c.Email)
	if _, err := s.db.Exec(`UPDATE members SET pending_email=? WHERE did=?`, bound, c.DID); err != nil {
		t.Fatal(err)
	}
	if applied, err := s.checkAccountsMail(t.Context(), s.db, message); err != nil || applied {
		t.Fatalf("authorized mail: %v %v", applied, err)
	}
	if err := s.CompleteAccountContact(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	m, err := s.GetMember(t.Context(), c.DID)
	if err != nil || m.ContactEmail != c.Email || m.PendingEmail != "" {
		t.Fatalf("completion: %v %v", m, err)
	}
}
