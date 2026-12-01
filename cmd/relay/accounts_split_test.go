// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/admin"
	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestSplitAccountsMail(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	path := filepath.Join(dir, "accounts #1?.sqlite")
	setup, err := relaystoretest.PrepareAccounts(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := setup.Exec("PRAGMA journal_mode=DELETE"); err != nil {
		t.Fatal(err)
	}
	if err := setup.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := relaystoretest.OpenPathWithOptions(t, filepath.Join(dir, "relay.sqlite"), relaystore.PIIKey(strings.Repeat("p", 32)), relaystore.StoreOptions{AccountsDatabasePath: path})
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	db := relaystoretest.Accounts(store)
	rig := newSendAPITestRigWithStore(t, store)
	rig.apiKey = "split-account-send-api-key"
	seedAPIKey(t, rig, "sender", "", rig.apiKey)
	exec := func(stmt string, args ...any) {
		t.Helper()
		if _, err := db.Exec(stmt, args...); err != nil {
			t.Fatal(err)
		}
	}
	a := admin.New(store, "test-admin", "example.test")
	post := func(path, body, token string, status int) string {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		a.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s returned %d, want %d: %s", path, w.Code, status, w.Body.String())
		}
		return w.Body.String()
	}
	token := admin.AccountsServiceToken("test-admin")
	claim := fmt.Sprintf("%x", sha256.Sum256([]byte("test-claim")))
	exec("DELETE FROM member_domains WHERE did = ?", rig.did)
	exec(`INSERT INTO pending_enrollments (token,did,domain,created_at,expires_at)
		VALUES ('test-claim',?,?,'2026-01-01T00:00:00Z','2999-01-01T00:00:00Z')`, rig.did, rig.domain)
	provision := fmt.Sprintf(`{"did":%q,"domain":%q,"claim_id":%q}`, rig.did, rig.domain, claim)
	p := "/internal/accounts/v1/domains/provision"
	first := post(p, provision, token, 200)
	if first != post(p, provision, token, 200) || !strings.Contains(first, "dkim_rsa_public") {
		t.Fatal("provision retry changed the public keys")
	}
	exec(`INSERT INTO member_domains (domain,did,api_key_hash,dkim_rsa_privkey,dkim_ed_privkey,dkim_selector,created_at,ownership_id)
		VALUES (?,?,x'',x'',x'','atmos','2026-01-01T00:00:00Z',?)`, rig.domain, rig.did, claim)

	rig.store, rig.h.store, rig.h.accounts = store, store, store
	rig.withPipeline(t)
	send := func(want int) {
		t.Helper()
		w := httptest.NewRecorder()
		rig.h.HandleSendAPI(w, authedRequest(rig, validBody(rig)))
		if w.Code != want {
			t.Fatalf("send returned %d, want %d: %s", w.Code, want, w.Body.String())
		}
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	send(http.StatusOK)
	after, err := os.Stat(path)
	if err != nil || after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("send changed the Accounts file: %v", err)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "BEGIN EXCLUSIVE"); err != nil {
		t.Fatal(err)
	}
	send(http.StatusServiceUnavailable)
	if _, err := conn.ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	send(http.StatusOK)
	exec("UPDATE api_keys SET revoked_at='2026-01-02' WHERE member_did=?", rig.did)
	send(http.StatusUnauthorized)
	post("/admin/enroll", "{}", "test-admin", http.StatusNotFound)

	operationID := strings.Repeat("a", 64)
	exec("UPDATE members SET pending_email='owner@example.test' WHERE did=?", rig.did)
	messageHash := fmt.Sprintf("%x", sha256.Sum256([]byte("Verify\x00Please verify")))
	exec("INSERT INTO accounts_contacts(did,operation,digest,message_hash) VALUES (?,?,?,?)", rig.did, operationID, operationID, messageHash)
	message := fmt.Sprintf(`{"did":%q,"id":%q,"to":"owner@example.test","subject":"Verify","text":"Please verify"}`, rig.did, operationID)
	post("/internal/accounts/v1/messages", message, token, 200)
	exec("UPDATE accounts_contacts SET operation=? WHERE did=?", strings.Repeat("b", 64), rig.did)
	post("/internal/accounts/v1/messages", message, token, 409)

	if err := store.SetMemberMailHold(ctx, rig.did, relaystore.MailHoldBounce, "test hold"); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO account_effects (id,did,kind,previous_status,current_status,occurred_at)
		VALUES (1,?,'member.status','active','active','2026-01-02T00:00:00Z')`, rig.did)
	effect := fmt.Sprintf(`{"effect_id":1,"did":%q,"kind":"member.status"}`, rig.did)
	post("/internal/accounts/v1/effects", effect, token, 200)
	m, err := store.GetMember(ctx, rig.did)
	if err != nil || m == nil || m.Status != relaystore.StatusActive {
		t.Fatalf("reactivation did not clear hold: %v", err)
	}
	exec("DELETE FROM account_effects WHERE id=1")
	if err := store.SetMemberMailHold(ctx, rig.did, relaystore.MailHoldBounce, "new hold"); err != nil {
		t.Fatal(err)
	}
	post("/internal/accounts/v1/effects", effect, token, 200)
	m, err = store.GetMember(ctx, rig.did)
	if err != nil || m == nil || m.Status != relaystore.StatusSuspended {
		t.Fatalf("effect retry cleared a newer hold: %v", err)
	}

	t.Run("notices", func(t *testing.T) {
		exec("DELETE FROM pending_enrollments WHERE did=?", rig.did)
		exec("DELETE FROM accounts_contacts WHERE did=?", rig.did)
		testSplitAccountNotices(t, store, db, a, rig.did, rig.domain, claim, token)
	})

	exec(`UPDATE members SET deletion_operation_id='test-op', deletion_kind='delete',
		deletion_cleanup_started_at='2026-01-02' WHERE did=?`, rig.did)
	cleanup := fmt.Sprintf(`{"operation_id":"test-op","kind":"delete","domains":[{"domain":%q,"ownership_id":%q}]}`, rig.domain, claim)
	p = "/internal/accounts/v1/members/" + rig.did + "/cleanup"
	post(p, cleanup, token, 200)
	var messages int
	if err := store.SQLDB().QueryRow("SELECT count(*) FROM messages WHERE member_did=?", rig.did).Scan(&messages); err != nil || messages != 0 {
		t.Fatalf("cleanup left %d messages: %v", messages, err)
	}
	var operation string
	if err := db.QueryRow("SELECT deletion_operation_id FROM members WHERE did=?", rig.did).Scan(&operation); err != nil || operation != "test-op" {
		t.Fatalf("Relay wrote the account file: %q %v", operation, err)
	}
	exec("DELETE FROM member_domains WHERE did=?", rig.did)
	exec("DELETE FROM api_keys WHERE member_did=?", rig.did)
	exec("DELETE FROM members WHERE did=?", rig.did)
	post(p, cleanup, token, 200)
}

func testSplitAccountNotices(t *testing.T, store *relaystore.Store, db *sql.DB, a *admin.API, did, domain, claim, serviceToken string) {
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatal(err)
		}
	}
	const contact, operator, proof = "owner@example.test", "operator@example.test", "test-verification-token"
	const erasedDID = "did:web:erased.example.test"
	now := time.Now().UTC().Truncate(time.Second)
	cooldown := now.AddDate(0, 0, 7).Format(time.RFC3339)
	exec("UPDATE member_domains SET contact_email=?, email_verify_token=?, email_verify_expires=? WHERE domain=?",
		contact, fmt.Sprintf("%x", sha256.Sum256([]byte(proof))), cooldown, domain)
	exec("UPDATE members SET deletion_requested_at=?, deletion_cooldown_ends_at=?, deletion_contact_email=? WHERE did=?",
		now.Format(time.RFC3339), cooldown, contact, did)

	var sent []struct{ to, message string }
	mailer := relay.NewOpMailer(relay.OpMailContext{RelayDomain: "example.test"}, nil, func(_ relay.OpMailContext, env relay.OpMailEnvelope, message []byte) error {
		sent = append(sent, struct{ to, message string }{env.To, string(message)})
		return nil
	})
	a.SetOpMailer(mailer, operator, "https://review.example.test")
	a.SetAccountsOrigin("https://accounts.example.test")
	post := func(t *testing.T, body []byte, status int) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/internal/accounts/v1/effects", strings.NewReader(string(body)))
		r.Header.Set("Authorization", "Bearer "+serviceToken)
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("effect returned %d, want %d: %s", w.Code, status, w.Body.String())
		}
		return w.Body.String()
	}
	drain := func(t *testing.T) {
		t.Helper()
		queue, err := store.ClaimPendingNotifications(t.Context(), time.Now().Unix(), 20)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range queue {
			if err := a.DeliverNotification(t.Context(), n); err != nil {
				t.Fatal(err)
			}
			if err := store.MarkNotificationAttempted(t.Context(), n.ID, true, 0, ""); err != nil {
				t.Fatal(err)
			}
		}
	}

	for i, tc := range []struct {
		name, kind, did, domain, owner, to, subject, content string
		supersede                                            bool
	}{
		{"reminder", "member.deletion_reminder", did, "", "", contact, "Reminder: your comail account deletes in 7 days", cooldown[:10], false},
		{"completed", "member.deletion_completed", erasedDID, "", "", contact, "Your comail account has been deleted", "fixture.test", false},
		{"enrolled", "domain.enrolled_notice", did, domain, claim, operator, "New member pending: " + domain, "https://review.example.test/ui/member/did%3Aplc%3A", false},
		{"verification", "domain.email_verification", did, domain, claim, contact, "Verify your comail account", "https://accounts.example.test/verify-email?token=" + proof, false},
		{"rotated", "member.key_rotated", did, domain, claim, contact, "Your comail API key was regenerated", domain, false},
		{"welcome", "member.welcome", did, domain, claim, contact, "Welcome to comail: " + domain + " is approved", domain, false},
		{"old ownership", "domain.enrolled_notice", did, domain, strings.Repeat("a", 64), "", "", "", false},
		{"superseded proof", "domain.email_verification", did, domain, claim, "", "", "", true},
		{"unknown", "domain.future_notice", did, domain, claim, "", "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := 2*i + 2
			stamp := now.Format(time.RFC3339)
			exec("INSERT INTO account_effects(id,did,kind,domain,ownership_id,occurred_at) VALUES (?,?,?,?,?,?)",
				id, tc.did, tc.kind, tc.domain, tc.owner, stamp)
			body, err := json.Marshal(map[string]any{
				"effect_id": id, "did": tc.did, "kind": tc.kind, "domain": tc.domain, "ownership_id": tc.owner, "occurred_at": stamp,
				"notice": map[string]string{"contact_email": contact, "handle": "fixture.test", "cooldown_ends_at": cooldown, "verification_token": proof},
			})
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "unknown" {
				if reply := post(t, body, http.StatusBadRequest); !strings.Contains(reply, "unknown account effect kind") {
					t.Errorf("unexpected rejection: %q", reply)
				}
				return
			}
			sent = nil
			if tc.name == "enrolled" {
				exec(`INSERT INTO account_effects(id,did,kind,previous_status,current_status,occurred_at)
					VALUES (?,?,'member.status','active','active',?)`, id+1, did, stamp)
				if err := store.SetMemberMailHold(t.Context(), did, relaystore.MailHoldBounce, "hold after activation"); err != nil {
					t.Fatal(err)
				}
				status := []byte(fmt.Sprintf(`{"effect_id":%d,"did":%q,"kind":"member.status"}`, id+1, did))
				post(t, status, http.StatusConflict)
				t.Cleanup(func() {
					post(t, status, http.StatusOK)
					exec("DELETE FROM account_effects WHERE id=?", id+1)
				})
			}
			post(t, body, http.StatusOK)
			exec("DELETE FROM account_effects WHERE id=?", id)
			if tc.supersede {
				exec("UPDATE member_domains SET email_verify_token='' WHERE domain=?", domain)
			}
			drain(t)
			if tc.name == "reminder" {
				exec("UPDATE members SET deletion_requested_at='', deletion_cooldown_ends_at='', deletion_contact_email='' WHERE did=?", did)
			}
			post(t, body, http.StatusOK)
			drain(t)
			if tc.to == "" {
				if len(sent) != 0 {
					t.Fatalf("sent %d stale notices", len(sent))
				}
				return
			}
			if len(sent) != 1 || sent[0].to != tc.to ||
				!strings.Contains(sent[0].message, "Subject: "+tc.subject+"\r\n") ||
				!strings.Contains(sent[0].message, tc.content) {
				t.Fatalf("wanted one %q message to %s containing %q, got %+v", tc.subject, tc.to, tc.content, sent)
			}
		})
	}
	exec("DELETE FROM account_effects WHERE did=?", did)
}
