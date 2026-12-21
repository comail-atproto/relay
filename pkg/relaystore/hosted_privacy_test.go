// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newHostedPrivacyStore(t *testing.T) (*Store, string) {
	t.Helper()
	s := preparedTestStore(t, PIIKey(bytes.Repeat([]byte{7}, 32)))
	if err := s.EnableInboxDeliverySenders(t.Context()); err != nil {
		t.Fatal(err)
	}
	const did = "did:plc:private-inbox"
	if _, err := s.InboxDeliverySender(t.Context(), did); err != nil {
		t.Fatal(err)
	}
	return s, did
}

func TestHostedPrivacyFeedbackAndReaders(t *testing.T) {
	s, did := newHostedPrivacyStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	const from, recipient, messageID = "alice@comail.at", "Bob@example.test", "<private@example.test>"
	var ids []int64
	for i, to := range []string{recipient, "carol@other.test", "dave@example.test"} {
		id, err := s.InsertMessage(ctx, &Message{MemberDID: did, FromAddr: from, ToAddr: to, MessageID: messageID,
			Status: MsgBounced, SMTPCode: 550, CreatedAt: now.Add(-time.Hour), ContentFingerprint: "same"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
		if _, err := s.InsertFeedbackEvent(ctx, &FeedbackEvent{MemberDID: did, MessageID: messageID, Recipient: to,
			EventType: "bounce_hard", CreatedAt: now, Details: "failure for " + to}); err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			m, err := s.GetMessage(ctx, id)
			if err != nil || !s.MessageEnvelopeMatches(m, did, from, recipient) || s.MessageEnvelopeMatches(m, did, "other@comail.at", recipient) {
				t.Fatalf("retry envelope binding: %+v, %v", m, err)
			}
		}
	}
	if m, err := s.GetMessageByMessageID(ctx, messageID); err != nil || m == nil {
		t.Fatalf("message lookup lost attribution: %+v, %v", m, err)
	}
	if n, err := s.GetUniqueRecipientDomainsSince(ctx, did, now.Add(-24*time.Hour)); err != nil || n != 2 {
		t.Fatalf("recipient domains=%d, err=%v", n, err)
	}
	if n, err := s.GetSameContentRecipientsSince(ctx, did, "same", now.Add(-24*time.Hour)); err != nil || n != 3 {
		t.Fatalf("same-content recipients=%d, err=%v", n, err)
	}
	if total, bounced, err := s.GetMessageCountsForDomain(ctx, did, "comail.at", now.Add(-24*time.Hour)); err != nil || total != 3 || bounced != 3 {
		t.Fatalf("domain counts=%d/%d, err=%v", total, bounced, err)
	}
	// Original-Rcpt-To alone cannot select one recipient from a fan-out.
	if _, matched, _, err := s.ProcessFBLReport(ctx, did, "comail.at", messageID, recipient, "", "abuse", ""); err != nil || matched {
		t.Fatalf("untrusted recipient selected fan-out: matched=%v err=%v", matched, err)
	}
	h := sha256.Sum256([]byte(recipient))
	hash := hex.EncodeToString(h[:8])
	claimed, matched, changed, err := s.ProcessFBLReport(ctx, did, "comail.at", messageID, recipient, hash, "abuse", "")
	if err != nil || !claimed || !matched || !changed {
		t.Fatalf("authenticated fan-out complaint: %v/%v/%v, %v", claimed, matched, changed, err)
	}
	complaints, err := s.ListMemberComplaints(ctx, did, "comail.at", time.Time{}, 0, 3)
	if err != nil || len(complaints) != 1 || complaints[0].MessageID == nil || *complaints[0].MessageID != ids[0] {
		t.Fatalf("hosted complaints = %v, %v, want delivery %d selected by its VERP hash", complaints, err, ids[0])
	}
	claimed, matched, changed, err = s.ProcessFBLReport(ctx, did, "comail.at", messageID, "redacted@provider.test", hash, "abuse", "")
	if err != nil || claimed || !matched || changed {
		t.Fatalf("complaint replay: %v/%v/%v, %v", claimed, matched, changed, err)
	}
	if suppressed, err := s.IsSuppressed(ctx, did, strings.ToLower(recipient)); err != nil || !suppressed {
		t.Fatalf("complaint suppression=%v err=%v", suppressed, err)
	}
	if suppressed, err := s.IsSuppressed(ctx, did, "carol@other.test"); err != nil || suppressed {
		t.Fatalf("complaint suppressed another recipient=%v err=%v", suppressed, err)
	}
	if n, err := s.GetComplaintCount(ctx, did, now.Add(-24*time.Hour)); err != nil || n != 6 {
		t.Fatalf("complaint count=%d err=%v", n, err)
	}
	if n, err := s.GetComplaintCountForDomain(ctx, did, "comail.at", now.Add(-24*time.Hour)); err != nil || n != 6 {
		t.Fatalf("domain complaint joins=%d err=%v", n, err)
	}
	bounces, err := s.ListBounces(ctx, BounceListFilter{MemberDID: did})
	if err != nil || len(bounces) != 3 || bounces[0].BounceEventType != "bounce_hard" {
		t.Fatalf("bounce attribution: %+v, %v", bounces, err)
	}
	if cleared, err := s.ClearBounce(ctx, ids[0], "operator", "reviewed"); err != nil || !cleared {
		t.Fatalf("clear bounce=%v err=%v", cleared, err)
	}
	if total, bounced, err := s.GetMessageCounts(ctx, did, now.Add(-24*time.Hour)); err != nil || total != 2 || bounced != 2 {
		t.Fatalf("cleared bounce counts=%d/%d err=%v", total, bounced, err)
	}
}

func TestHostedPrivacyCooldownRecoveryAndSuppression(t *testing.T) {
	s, did := newHostedPrivacyStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	const recipient = "bob@example.test"
	for i := range 3 {
		if _, err := s.InsertFeedbackEvent(ctx, &FeedbackEvent{MemberDID: did, Recipient: recipient, MessageID: fmt.Sprintf("<soft-%d@test>", i), EventType: "bounce_soft", CreatedAt: now.Add(-time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	if until, err := s.RecipientSoftBounceCooldown(ctx, did, strings.ToUpper(recipient), now); err != nil || until.IsZero() {
		t.Fatalf("cooldown=%v err=%v", until, err)
	}
	id, err := s.InsertMessage(ctx, &Message{MemberDID: did, FromAddr: "alice@comail.at", ToAddr: recipient, MessageID: "<recovery@test>", Status: MsgQueued, CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	if marked, err := s.MarkMessageDeliveryUnknown(ctx, id, did, recipient); err != nil || !marked {
		t.Fatalf("unknown delivery=%v err=%v", marked, err)
	}
	if err := s.UpdateMessageStatus(ctx, id, MsgSent, 250); err != nil {
		t.Fatal(err)
	}
	if until, err := s.RecipientSoftBounceCooldown(ctx, did, recipient, time.Now().UTC()); err != nil || !until.IsZero() {
		t.Fatalf("successful delivery did not reset cooldown=%v err=%v", until, err)
	}
	if added, err := s.InsertBounceSuppression(ctx, did, recipient); err != nil || !added {
		t.Fatalf("bounce suppression=%v err=%v", added, err)
	}
	if source, exists, err := s.GetSuppressionSource(ctx, did, recipient); err != nil || !exists || source != SuppressionSourceBounce {
		t.Fatalf("suppression source=%q exists=%v err=%v", source, exists, err)
	}
	if err := s.DeleteSuppression(ctx, did, recipient); err != nil {
		t.Fatal(err)
	}
	if suppressed, err := s.IsSuppressed(ctx, did, recipient); err != nil || suppressed {
		t.Fatalf("deleted suppression=%v err=%v", suppressed, err)
	}
}

func TestHostedPrivacyUpgrade(t *testing.T) {
	for _, missingKey := range []bool{false, true} {
		t.Run(fmt.Sprintf("missing-key-%v", missingKey), func(t *testing.T) {
			s, did := newHostedPrivacyStore(t)
			ctx := t.Context()
			const builder = "did:plc:builder"
			insertTestMemberWithDomain(t, s, builder, "builder.test")
			before := &Message{MemberDID: builder, FromAddr: "builder@builder.test", ToAddr: "customer@recipient.test", MessageID: "<builder@builder.test>", Status: MsgSent, CreatedAt: time.Now().UTC()}
			builderID, err := s.InsertMessage(ctx, before)
			if err != nil {
				t.Fatal(err)
			}
			for _, query := range []string{
				`INSERT INTO messages(member_did,from_addr,to_addr,message_id,status,created_at) VALUES(?,'alice@comail.at','bob@example.test','<legacy@example.test>','sent','2026-11-22T00:00:00Z')`,
				`INSERT INTO feedback_events(member_did,event_type,message_id,recipient,details,created_at) VALUES(?,'bounce_soft','<legacy@example.test>','bob@example.test','failure bob@example.test','2026-11-22T01:00:00Z')`,
				`INSERT INTO suppressions(member_did,recipient_addr,source,created_at) VALUES(?,'bob@example.test','bounce','2026-11-22T01:00:00Z')`,
			} {
				if _, err := s.db.ExecContext(ctx, query, did); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.db.Exec(`DELETE FROM data_migrations WHERE name=?; DELETE FROM schema_version WHERE version=25;
				ALTER TABLE messages DROP COLUMN recipient_domain_key;
				ALTER TABLE messages DROP COLUMN recipient_verp_key`, HostedDeliveryPrivacy.Name); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "upgrade.db")
			if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
				t.Fatal(err)
			}
			// Use the same Accounts file so the upgrade distinguishes Builders.
			var accountsPath string
			if err := s.accountsDB.QueryRow(`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&accountsPath); err != nil {
				t.Fatal(err)
			}
			key := s.piiKey
			if missingKey {
				key = nil
			}
			t.Setenv("ATMOS_SKIP_DATA_MIGRATIONS", "true")
			t.Setenv("ATMOS_DATA_MIGRATION_DRY_RUN", "true")
			upgraded, err := NewWithOptions(path, key, StoreOptions{AccountsDatabasePath: accountsPath})
			if missingKey {
				if err == nil {
					_ = upgraded.Close()
					t.Fatal("upgrade served readable hosted rows without a key")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer upgraded.Close()
			m, err := upgraded.GetMessageByMessageID(ctx, "<legacy@example.test>")
			if err != nil || !upgraded.MessageEnvelopeMatches(m, did, "alice@comail.at", "bob@example.test") {
				t.Fatalf("legacy attribution: %+v, %v", m, err)
			}
			if suppressed, err := upgraded.IsSuppressed(ctx, did, "bob@example.test"); err != nil || !suppressed {
				t.Fatalf("legacy suppression=%v err=%v", suppressed, err)
			}
			after, err := upgraded.GetMessage(ctx, builderID)
			if err != nil || after == nil || after.FromAddr != before.FromAddr || after.ToAddr != before.ToAddr || after.MessageID != before.MessageID {
				t.Fatalf("Builders history changed: %+v, %v", after, err)
			}
			for _, file := range []string{path, path + "-wal"} {
				raw, err := os.ReadFile(file)
				if err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
				for _, private := range []string{"alice@comail.at", "bob@example.test", "<legacy@example.test>"} {
					if bytes.Contains(raw, []byte(private)) {
						t.Errorf("%s retained readable hosted metadata", filepath.Base(file))
					}
				}
			}
			if err := upgraded.migrate(); err != nil {
				t.Fatalf("repeat startup: %v", err)
			}
		})
	}
}

func TestHostedPrivacyRejectsReadableKeyPrefixes(t *testing.T) {
	s, did := newHostedPrivacyStore(t)
	m := &Message{MemberDID: did, FromAddr: "hmac:v1:alice@comail.at", ToAddr: "hmac:v1:bob@example.test", MessageID: "hmac:v1:alice@comail.at", Status: MsgQueued, CreatedAt: time.Now().UTC()}
	id, err := s.InsertMessage(t.Context(), m)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := s.GetMessage(t.Context(), id)
	if err != nil || saved == nil || strings.Contains(saved.FromAddr, "alice") || strings.Contains(saved.ToAddr, "bob") || strings.Contains(saved.MessageID, "alice") {
		t.Fatalf("readable key prefix bypassed protection: %+v, %v", saved, err)
	}
}

// A Builders member who also has an Inbox mailbox sends personal mail through
// Inbox, so all of that sender's delivery rows use private keys.
func TestHostedPrivacyCoversMembersWithInboxMailboxes(t *testing.T) {
	s, did := newHostedPrivacyStore(t)
	ctx := t.Context()
	insertTestMemberWithDomain(t, s, did, "member.test")
	id, err := s.InsertMessage(ctx, &Message{MemberDID: did, FromAddr: "alice@comail.at", ToAddr: "bob@example.test", MessageID: "<new@comail.at>", Status: MsgQueued, CreatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	var to string
	if err := s.db.QueryRowContext(ctx, `SELECT to_addr FROM messages WHERE id=?`, id).Scan(&to); err != nil || !isHostedKey(to) {
		t.Fatalf("new member Inbox row to_addr=%q err=%v", to, err)
	}

	// Rows written before this change stayed readable for members.
	if _, err := s.db.ExecContext(ctx, `INSERT INTO messages(member_did,from_addr,to_addr,message_id,status,created_at) VALUES(?,'alice@comail.at','carol@example.test','<old@comail.at>','sent','2026-11-22T00:00:00Z')`, did); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO suppressions(member_did,recipient_addr,source,created_at) VALUES(?,'carol@example.test','bounce','2026-11-22T01:00:00Z')`, did); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM data_migrations WHERE name=?`, HostedMemberDeliveryPrivacy.Name); err != nil {
		t.Fatal(err)
	}
	if err := s.RunDataMigration(ctx, HostedMemberDeliveryPrivacy); err != nil {
		t.Fatal(err)
	}
	var readable int
	if err := s.db.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM messages WHERE member_did=? AND (to_addr NOT LIKE 'hmac:v1:%' OR message_id NOT LIKE 'hmac:v1:%' OR from_addr NOT LIKE 'hmac:v1:%')) +
		(SELECT COUNT(*) FROM suppressions WHERE member_did=? AND recipient_addr NOT LIKE 'hmac:v1:%')`, did, did).Scan(&readable); err != nil || readable != 0 {
		t.Fatalf("readable member rows=%d err=%v", readable, err)
	}
	if suppressed, err := s.IsSuppressed(ctx, did, "carol@example.test"); err != nil || !suppressed {
		t.Fatalf("migrated suppression=%v err=%v", suppressed, err)
	}
}
