// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"database/sql"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/featureflags"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

func TestRollbackReaderFutureQueuePolicy(t *testing.T) {
	for _, change := range []string{"allowed", "feature-disabled", "dedicated-off", "only-dedicated", "default-off", "wrong-DID", "targeted-DID", "live-off", "route-changed", "alias-added", "reviewed", "purged", "purged-feature-disabled", "purged-route-changed", "purged-alias-added", "account-deleted", "endpoint-disabled", "endpoint-mismatch"} {
		t.Run(change, func(t *testing.T) {
			featureflags.Init(featureflags.Features{"application_bounces": true})
			t.Cleanup(func() { featureflags.Init(nil) })
			var appCalls, ordinaryCalls atomic.Int64
			receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Comail-Envelope-To") == "ordinary@elsewhere.test" {
					ordinaryCalls.Add(1)
				} else {
					appCalls.Add(1)
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer receiver.Close()
			path := filepath.Join(t.TempDir(), "future-queue.sqlite")
			s, err := relaystoretest.OpenPath(t, path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			const did = "did:plc:rollback-application"
			now := time.Now().UTC()
			if err := relaystoretest.InsertMember(t.Context(), s, &relaystore.Member{DID: did, Status: relaystore.StatusActive, CreatedAt: now, UpdatedAt: now}); err != nil {
				t.Fatal(err)
			}
			eid, _, err := s.CreateInboundWebhookEndpoint(t.Context(), &relaystore.InboundWebhookEndpoint{OwnerDID: did, URL: receiver.URL})
			if err != nil {
				t.Fatal(err)
			}
			rid, err := relaystoretest.CreateInboundRoute(t.Context(), s, &relaystore.InboundRoute{OwnerDID: did, MatchDomain: "forum.test", MatchLocalpart: "*", WebhookEndpointID: eid})
			if err != nil {
				t.Fatal(err)
			}
			id, err := s.InsertMessage(t.Context(), &relaystore.Message{MemberDID: did, FromAddr: "replies+verp-0123456789abcdef0123456789abcdef@forum.test", ToAddr: "failed@recipient.test", MessageID: "<future@forum.test>", Status: relaystore.MsgBounced, CreatedAt: now.Add(-90 * 24 * time.Hour)})
			if err != nil {
				t.Fatal(err)
			}
			deliveryID, err := s.EnqueueInboundWebhookDelivery(t.Context(), &relaystore.InboundWebhookDelivery{EndpointID: eid, AliasID: rid, EnvelopeTo: "replies+verp-0123456789abcdef0123456789abcdef@forum.test", Payload: []byte("synthetic application delivery-status report")})
			if err != nil {
				t.Fatal(err)
			}
			db, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(ON)")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			// Seed the producer's future queue format without a runtime producer.
			if _, err := db.Exec(`UPDATE inbound_webhook_deliveries SET application_bounce=1 WHERE id=?`, deliveryID); err != nil {
				t.Fatal(err)
			}
			if _, err := db.Exec(`INSERT INTO application_bounce_reports(message_row_id,route_id,endpoint_id,failed_status,failed_at,handled_at,delivery_id) VALUES(?,?,?,'5.1.1',?,?,?)`, id, rid, eid, now.Format(time.RFC3339), now.Format(time.RFC3339), deliveryID); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s, err = relaystoretest.OpenPath(t, path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(change, "purged") {
				// Retention keeps a message whose application delivery is
				// still queued. Simulate the lost authorization context the
				// rollback reader must dead-letter instead.
				if n, err := s.PurgeOldMessages(t.Context(), now.Add(-30*24*time.Hour)); err != nil || n != 0 {
					t.Fatalf("purge=%d err=%v, want queued application report preserved", n, err)
				}
				if _, err := db.Exec(`DELETE FROM application_bounce_reports WHERE message_row_id=?`, id); err != nil {
					t.Fatal(err)
				}
			}
			switch {
			case change == "only-dedicated":
				featureflags.Init(featureflags.Features{"application_bounces": true})
			case change == "dedicated-off":
				featureflags.Init(featureflags.Features{"application_bounces": false})
			case change == "default-off":
				featureflags.Init(featureflags.Features{})
			case change == "wrong-DID" || change == "targeted-DID" || change == "live-off":
				target := did
				if change == "wrong-DID" {
					target = "did:plc:another-member"
				}
				t.Setenv("ATMOS_FEATURE_APPLICATION_BOUNCES_DIDS", target)
				featureflags.Init(featureflags.Features{})
				if change == "live-off" {
					path := filepath.Join(t.TempDir(), "overrides.json")
					off := false
					if err := featureflags.WriteOverrideFile(path, map[string]featureflags.Override{"application_bounces": {Value: &off}}); err != nil {
						t.Fatal(err)
					}
					ov, err := featureflags.LoadOverridesFile(path)
					if err != nil {
						t.Fatal(err)
					}
					featureflags.ApplyOverrides(ov)
				}

			case strings.HasSuffix(change, "feature-disabled"):
				featureflags.Init(nil)
				if featureflags.OnFor(t.Context(), featureflags.ApplicationBounces, did) {
					t.Fatal("feature not disabled")
				}
			case strings.HasSuffix(change, "route-changed"):
				other, _, err := s.CreateInboundWebhookEndpoint(t.Context(), &relaystore.InboundWebhookEndpoint{OwnerDID: did, URL: receiver.URL})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := relaystoretest.UpdateInboundRouteEndpoint(t.Context(), s, rid, did, other); err != nil {
					t.Fatal(err)
				}
			case strings.HasSuffix(change, "alias-added"):
				if _, err := relaystoretest.CreateAlias(t.Context(), s, did, "*", "forum.test", "other@recipient.test"); err != nil {
					t.Fatal(err)
				}
			case change == "endpoint-mismatch":
				other, _, err := s.CreateInboundWebhookEndpoint(t.Context(), &relaystore.InboundWebhookEndpoint{OwnerDID: "did:plc:unrelated", URL: receiver.URL})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := db.Exec(`UPDATE inbound_webhook_deliveries SET endpoint_id=? WHERE id=?`, other, deliveryID); err != nil {
					t.Fatal(err)
				}
			case change == "account-deleted":
				// Leave the stale queue row to exercise the rollback reader.
				if _, err := relaystoretest.Accounts(s).Exec("DELETE FROM members WHERE did=?", did); err != nil {
					t.Fatal(err)
				}
				if _, err := db.Exec("DELETE FROM messages WHERE id=?", id); err != nil {
					t.Fatal(err)
				}
			case change == "reviewed":
				if _, err := db.Exec(`UPDATE messages SET cleared_at=? WHERE id=?`, now.Format(time.RFC3339), id); err != nil {
					t.Fatal(err)
				}
			case change == "endpoint-disabled":
				if _, err := db.Exec(`UPDATE inbound_webhook_endpoints SET disabled_at=? WHERE id=?`, now.Format(time.RFC3339), eid); err != nil {
					t.Fatal(err)
				}
			}
			other, _, err := s.CreateInboundWebhookEndpoint(t.Context(), &relaystore.InboundWebhookEndpoint{OwnerDID: "did:plc:unrelated", URL: receiver.URL})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.EnqueueInboundWebhookDelivery(t.Context(), &relaystore.InboundWebhookDelivery{EndpointID: other, EnvelopeTo: "ordinary@elsewhere.test", Payload: []byte("ordinary inbound message")}); err != nil {
				t.Fatal(err)
			}
			worker := NewInboundWebhookWorker(InboundWebhookWorkerConfig{Store: s, AllowPrivateNet: true})
			var deadLetters atomic.Int64
			worker.deadLetterCounter = counterInc(func() { deadLetters.Add(1) })
			var logs bytes.Buffer
			previousOutput := log.Writer()
			log.SetOutput(&logs)
			t.Cleanup(func() { log.SetOutput(previousOutput) })
			worker.drainOnce(t.Context())
			want := int64(0)
			if change == "allowed" || change == "only-dedicated" || change == "targeted-DID" {
				want = 1
			}
			if appCalls.Load() != want {
				t.Fatalf("application HTTP requests=%d want %d", appCalls.Load(), want)
			}
			wantDeadLetters := int64(1) - want
			if deadLetters.Load() != wantDeadLetters {
				t.Errorf("dead-letter counter=%d want %d", deadLetters.Load(), wantDeadLetters)
			}
			var status string
			if err := db.QueryRow(`SELECT status FROM inbound_webhook_deliveries WHERE id=?`, deliveryID).Scan(&status); err != nil {
				t.Fatal(err)
			}
			wantStatus := "delivered"
			if wantDeadLetters == 1 {
				wantStatus = "dead_letter"
				reason := "route_changed"
				switch {
				case strings.HasPrefix(change, "purged") || change == "account-deleted":
					reason = "purged"
				case change == "reviewed":
					reason = "suppressed"
				case change == "endpoint-mismatch":
					reason = "endpoint_mismatch"
				case change == "feature-disabled" || change == "dedicated-off" || change == "default-off" || change == "wrong-DID" || change == "live-off":
					reason = "flag_off"
				}
				if !strings.Contains(logs.String(), "inbound_webhook_worker.application_bounce_dead_letter:") || !strings.Contains(logs.String(), "reason="+reason) {
					t.Errorf("missing application dead-letter reason %q in logs: %s", reason, logs.String())
				}
			}
			if status != wantStatus {
				t.Errorf("application delivery status=%s want %s", status, wantStatus)
			}
			for _, private := range []string{did, "replies+verp-", "forum.test", "synthetic application delivery-status report"} {
				if strings.Contains(logs.String(), private) {
					t.Errorf("worker logs contain private value %q", private)
				}
			}
			if ordinaryCalls.Load() != 1 {
				t.Fatalf("ordinary HTTP requests=%d want 1", ordinaryCalls.Load())
			}
		})
	}
}

func TestRollbackReaderDoesNotProduceApplicationReports(t *testing.T) {
	featureflags.Init(featureflags.Features{"application_bounces": true})
	t.Cleanup(func() { featureflags.Init(nil) })
	path := filepath.Join(t.TempDir(), "reader-only.sqlite")
	s, err := relaystoretest.OpenPath(t, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	const did = "did:plc:reader-only"
	now := time.Now().UTC()
	if err := relaystoretest.InsertMember(t.Context(), s, &relaystore.Member{DID: did, Status: relaystore.StatusActive, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	eid, _, err := s.CreateInboundWebhookEndpoint(t.Context(), &relaystore.InboundWebhookEndpoint{OwnerDID: did, URL: "https://forum.test/admin/email/handle_mail"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := relaystoretest.CreateInboundRoute(t.Context(), s, &relaystore.InboundRoute{OwnerDID: did, MatchDomain: "forum.test", MatchLocalpart: "*", WebhookEndpointID: eid}); err != nil {
		t.Fatal(err)
	}
	id, err := s.InsertMessage(t.Context(), &relaystore.Message{MemberDID: did, FromAddr: "replies+verp-0123456789abcdef0123456789abcdef@forum.test", ToAddr: "failed@recipient.test", MessageID: "<ordinary@forum.test>", Status: relaystore.MsgQueued, CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{relaystore.MsgSent, relaystore.MsgBounced, relaystore.MsgBounced} {
		if err := s.UpdateMessageStatus(t.Context(), id, status, 450); err != nil {
			t.Fatal(err)
		}
	}
	w := NewInboundWebhookWorker(InboundWebhookWorkerConfig{Store: s})
	w.drainOnce(t.Context())
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, table := range []string{"application_bounce_reports", "inbound_webhook_deliveries"} {
		var count int
		if err := db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("reader-only produced %d %s rows", count, table)
		}
	}
}
