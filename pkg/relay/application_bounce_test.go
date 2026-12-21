// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/featureflags"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/emersion/go-smtp"
)

func applicationReportFixture() relaystore.ApplicationBounceReport {
	return relaystore.ApplicationBounceReport{MessageRowID: 42, MemberDID: "did:plc:app", ReturnPath: "replies+verp-0123456789abcdef0123456789abcdef@forum.test", Recipient: "alice@recipient.test", MessageID: "<original@forum.test>", Status: "5.1.1", Diagnostic: "550 User unknown", FailedAt: time.Now().UTC()}
}

func TestBuildApplicationBounce_StatusComment(t *testing.T) {
	b := applicationReportFixture()
	b.Status = "5.1.1 (recipient unavailable)"
	raw, err := BuildApplicationBounce(b, "relay.test")
	if err != nil {
		t.Fatal(err)
	}
	if report := ParseDSN(raw); report == nil || report.Status != "5.1.1" {
		t.Fatalf("report %+v", report)
	}
}

func TestBuildApplicationBounce_StatusAndOriginalMessage(t *testing.T) {
	for _, tc := range []struct {
		code               int
		diag, status, kind string
	}{{550, "550 5.1.1 User unknown", "5.1.1", "hard"}, {450, "450 4.2.0 recipient unavailable", "4.2.0", "soft"}, {0, "DNS timeout", "4.0.0", "soft"}} {
		b := applicationReportFixture()
		b.Status = BounceEnhancedStatus(tc.code, tc.diag)
		b.Diagnostic = tc.diag
		raw, err := BuildApplicationBounce(b, "relay.test")
		if err != nil {
			t.Fatal(err)
		}
		r := ParseDSN(raw)
		if r == nil || r.Status != tc.status || r.BounceType != tc.kind || r.OriginalMessageID != b.MessageID || r.RecipientCount != 1 || r.Action != "failed" {
			t.Fatalf("report %+v", r)
		}
		msg, err := mail.ReadMessage(strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		if msg.Header.Get("To") != b.ReturnPath || msg.Header.Get("Message-ID") != "<comail-bounce-42@relay.test>" {
			t.Fatalf("headers %+v", msg.Header)
		}
		for _, contentType := range []string{"text/rfc822-headers", "message/rfc822"} {
			withoutTerminator := strings.Replace(string(raw), "Message-ID: "+b.MessageID+"\r\n\r\n", "Message-ID: "+b.MessageID+"\r\n", 1)
			withoutTerminator = strings.Replace(withoutTerminator, "text/rfc822-headers", contentType, 1)
			if report := ParseDSN([]byte(withoutTerminator)); report == nil || report.OriginalMessageID != b.MessageID {
				t.Fatalf("lost %s headers at EOF: %+v", contentType, report)
			}
		}
	}
	for _, field := range []string{"address", "id", "diagnostic", "status"} {
		b := applicationReportFixture()
		switch field {
		case "address":
			b.ReturnPath += "\r\nBcc: attacker@test"
		case "id":
			b.MessageID += "\r\nX-Injected: yes"
		case "diagnostic":
			b.Diagnostic = "550\r\nX-Injected: yes"
		case "status":
			b.Status = "5.1.1\r\nX-Injected: yes"
		}
		raw, err := BuildApplicationBounce(b, "relay.test")
		if field == "diagnostic" {
			if err != nil || strings.Contains(string(raw), "\r\nX-Injected:") {
				t.Fatalf("diagnostic injection %v", err)
			}
		} else if err == nil {
			t.Fatalf("accepted %s injection", field)
		}
	}
}

func TestApplicationBounce_InboundRequiresAuthenticatedMatchingFailedDSN(t *testing.T) {
	const did = "did:plc:app"
	signer := NewVERPSigner([]byte("test persisted signer key"))
	for _, tc := range []struct {
		name                                        string
		forge, wrong, delay, multiple, storageError bool
		want                                        int
	}{{name: "valid", want: 1}, {name: "forged", forge: true}, {name: "wrong recipient", wrong: true}, {name: "delayed", delay: true}, {name: "multiple recipients", multiple: true}, {name: "store unavailable", storageError: true, want: 1}} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			globalCalls := 0
			srv := NewInboundServer(InboundConfig{Domain: "relay.test"}, func(context.Context, string, string, string, string, string) { globalCalls++ }, func(_ context.Context, h string) (string, bool) { return did, h == MemberHashFromDID(did) })
			srv.SetVERPSigner(signer)
			srv.SetApplicationBounceHandler(func(_ context.Context, got string, r *DSNReport) error {
				calls++
				if got != did || r.OriginalMessageID != "<original@forum.test>" {
					t.Fatal("wrong correlation")
				}
				if tc.storageError {
					return errors.New("closed store")
				}
				return nil
			})
			b := applicationReportFixture()
			if tc.wrong {
				b.Recipient = "other@recipient.test"
			}
			raw, err := BuildApplicationBounce(b, "relay.test")
			if err != nil {
				t.Fatal(err)
			}
			if tc.delay {
				raw = []byte(strings.Replace(string(raw), "Action: failed", "Action: delayed", 1))
			}
			if tc.multiple {
				raw = []byte(strings.Replace(string(raw), "Last-Attempt-Date:", "Final-Recipient: rfc822; other@recipient.test\r\nLast-Attempt-Date:", 1))
			}
			addr := signer.ReturnPath(did, "alice@recipient.test", "relay.test")
			if tc.forge {
				addr = strings.Replace(addr, "bounces+", "bounces+bad", 1)
			}
			sess := &inboundSession{server: srv, rcpts: []inboundRcpt{{addr: addr, class: rcptVERPBounce}}}
			err = sess.Data(strings.NewReader(string(raw)))
			if calls != tc.want {
				t.Fatalf("calls=%d want %d", calls, tc.want)
			}
			wantGlobal := 1
			if tc.forge || tc.storageError {
				wantGlobal = 0
			}
			if globalCalls != wantGlobal {
				t.Fatalf("global bounce calls=%d want %d", globalCalls, wantGlobal)
			}
			var smtpErr *smtp.SMTPError
			if tc.storageError {
				if !errors.As(err, &smtpErr) || smtpErr.Code != 451 {
					t.Fatalf("lost persistence error: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestApplicationBounce_WorkerRetriesStableReportAndHonorsRevocation(t *testing.T) {
	featureflags.Init(featureflags.Features{featureflags.ApplicationBounces: true})
	t.Cleanup(func() { featureflags.Init(nil) })
	env := newInboundWebhookWorkerTestEnv(t)
	var bodies []string
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		bodies = append(bodies, r.Form.Get("email"))
		if len(bodies) == 1 {
			w.WriteHeader(503)
		}
	}))
	defer receiver.Close()
	const did = "did:plc:bounce-worker"
	if err := relaystoretest.InsertMember(t.Context(), env.store, &relaystore.Member{DID: did, Status: relaystore.StatusActive, CreatedAt: time.Now(), UpdatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	eid, _, err := env.store.CreateInboundWebhookEndpoint(t.Context(), &relaystore.InboundWebhookEndpoint{OwnerDID: did, URL: receiver.URL, PayloadMode: relaystore.InboundPayloadModeForm})
	if err != nil {
		t.Fatal(err)
	}
	routeID, err := relaystoretest.CreateInboundRoute(t.Context(), env.store, &relaystore.InboundRoute{OwnerDID: did, MatchDomain: "forum.test", MatchLocalpart: "*", WebhookEndpointID: eid})
	if err != nil {
		t.Fatal(err)
	}
	b := applicationReportFixture()
	m := &relaystore.Message{MemberDID: did, FromAddr: b.ReturnPath, ToAddr: b.Recipient, MessageID: b.MessageID, Status: relaystore.MsgQueued, CreatedAt: time.Now()}
	id, err := env.store.InsertMessageWithBounceRoute(t.Context(), m, routeID)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.store.UpdateMessageStatusWithBounce(t.Context(), id, relaystore.MsgBounced, 550, "5.1.1", "unknown recipient"); err != nil {
		t.Fatal(err)
	}
	w := NewInboundWebhookWorker(InboundWebhookWorkerConfig{Store: env.store, AllowPrivateNet: true, RelayDomain: "relay.test"})
	w.drainOnce(t.Context())
	if len(bodies) != 1 {
		t.Fatalf("requests=%d", len(bodies))
	}
	w.now = func() time.Time { return time.Now().UTC().Add(2 * time.Minute) }
	w.drainOnce(t.Context())
	if len(bodies) != 2 || bodies[0] != bodies[1] {
		t.Fatal("HTTP retry changed report identity/content")
	}
	if err := relaystoretest.RevokeInboundRoute(t.Context(), env.store, routeID, did); err != nil {
		t.Fatal(err)
	}
	rows, err := env.store.DueInboundWebhookDeliveries(t.Context(), time.Now().UTC().Add(24*time.Hour), 50)
	if err != nil || len(rows) != 0 {
		t.Fatalf("remaining rows %+v %v", rows, err)
	}
	// Queue another failure, then revoke its route before the worker sends it.
	_, err = relaystoretest.CreateInboundRoute(t.Context(), env.store, &relaystore.InboundRoute{OwnerDID: did, MatchDomain: "forum.test", MatchLocalpart: "*", WebhookEndpointID: eid})
	if err != nil {
		t.Fatal(err)
	}
	m.MessageID = "<second@forum.test>"
	id, err = env.store.InsertMessageWithBounceRoute(t.Context(), m, routeID)
	if err != nil {
		t.Fatal(err)
	}
	if err := env.store.UpdateMessageStatusWithBounce(t.Context(), id, relaystore.MsgBounced, 550, "5.1.1", "unknown recipient"); err != nil {
		t.Fatal(err)
	}
	w.queueApplicationBounces(t.Context())
	if err := relaystoretest.RevokeInboundRoute(t.Context(), env.store, routeID, did); err != nil {
		t.Fatal(err)
	}
	w.drainOnce(t.Context())
	if len(bodies) != 2 {
		t.Fatal("revoked route still received application feedback")
	}
}

func TestApplicationBounce_PurgedMessageCannotBecomeOrdinaryWebhook(t *testing.T) {
	for _, change := range []string{"none", "feature-disabled", "route-changed", "alias-added", "account-deleted"} {
		t.Run(change, func(t *testing.T) {
			featureflags.Init(featureflags.Features{featureflags.ApplicationBounces: true})
			t.Cleanup(func() { featureflags.Init(nil) })
			env := newInboundWebhookWorkerTestEnv(t)
			const did = "did:plc:purged-bounce"
			now := time.Now().UTC()
			if err := relaystoretest.InsertMember(t.Context(), env.store, &relaystore.Member{DID: did, Status: relaystore.StatusActive, CreatedAt: now, UpdatedAt: now}); err != nil {
				t.Fatal(err)
			}
			eid, _, err := env.store.CreateInboundWebhookEndpoint(t.Context(), &relaystore.InboundWebhookEndpoint{OwnerDID: did, URL: env.server.URL})
			if err != nil {
				t.Fatal(err)
			}
			routeID, err := relaystoretest.CreateInboundRoute(t.Context(), env.store, &relaystore.InboundRoute{OwnerDID: did, MatchDomain: "forum.test", MatchLocalpart: "*", WebhookEndpointID: eid})
			if err != nil {
				t.Fatal(err)
			}
			b := applicationReportFixture()
			messageRowID, err := env.store.InsertMessageWithBounceRoute(t.Context(), &relaystore.Message{MemberDID: did, FromAddr: b.ReturnPath, ToAddr: b.Recipient, MessageID: b.MessageID, Status: relaystore.MsgSent, CreatedAt: now.Add(-90 * 24 * time.Hour)}, routeID)
			if err != nil {
				t.Fatal(err)
			}
			// A new bounce can queue a report for an old message still in the store.
			matched, err := env.store.RecordApplicationDSN(t.Context(), did, b.Recipient, b.MessageID, "5.1.1", "unknown recipient")
			if err != nil || !matched {
				t.Fatalf("late DSN matched=%t error=%v", matched, err)
			}
			w := NewInboundWebhookWorker(InboundWebhookWorkerConfig{Store: env.store, AllowPrivateNet: true})
			w.queueApplicationBounces(t.Context())
			rows, err := env.store.DueInboundWebhookDeliveries(t.Context(), now.Add(time.Minute), 50)
			if err != nil || len(rows) != 1 {
				t.Fatalf("queued reports=%d error=%v", len(rows), err)
			}
			if report, err := env.store.ApplicationBounceForDelivery(t.Context(), rows[0].ID); err != nil || report == nil {
				t.Fatalf("missing original guard: %+v %v", report, err)
			}
			if change == "account-deleted" {
				if err := relaystoretest.DeleteMember(t.Context(), env.store, did); err != nil {
					t.Fatal(err)
				}
			} else {
				// A queued application delivery keeps its report now. Simulate
				// the data loss the worker must still handle by dropping only
				// the report and leaving the delivery queued.
				if deleted, err := env.store.PurgeOldMessages(t.Context(), now.Add(-30*24*time.Hour)); err != nil || deleted != 0 {
					t.Fatalf("purged messages=%d error=%v, want queued report preserved", deleted, err)
				}
				if _, err := env.store.SQLDB().ExecContext(t.Context(), `DELETE FROM application_bounce_reports WHERE message_row_id=?`, messageRowID); err != nil {
					t.Fatal(err)
				}
			}
			switch change {
			case "feature-disabled":
				featureflags.Init(nil)
			case "route-changed":
				otherID, _, err := env.store.CreateInboundWebhookEndpoint(t.Context(), &relaystore.InboundWebhookEndpoint{OwnerDID: did, URL: env.server.URL})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := relaystoretest.UpdateInboundRouteEndpoint(t.Context(), env.store, routeID, did, otherID); err != nil {
					t.Fatal(err)
				}
			case "alias-added":
				if _, err := relaystoretest.CreateAlias(t.Context(), env.store, did, "*", "forum.test", "other@recipient.test"); err != nil {
					t.Fatal(err)
				}
			}
			// Pass the row read before cleanup. Cleanup can happen between
			// reading the queue and checking permission to send each report.
			if err := w.handleOne(t.Context(), rows[0]); err != nil && !(change == "account-deleted" && errors.Is(err, relaystore.ErrInboundWebhookEndpointNotFound)) {
				t.Fatal(err)
			}
			if calls := atomic.LoadInt64(&env.calls); calls != 0 {
				t.Fatalf("purged application feedback posted %d HTTP requests", calls)
			}
			if rows, err := env.store.DueInboundWebhookDeliveries(t.Context(), now.Add(time.Minute), 50); err != nil || len(rows) != 0 {
				t.Fatalf("orphan report still queued: %d %v", len(rows), err)
			}
			ordinaryEndpoint, _, err := env.store.CreateInboundWebhookEndpoint(t.Context(), &relaystore.InboundWebhookEndpoint{OwnerDID: "did:plc:ordinary", URL: env.server.URL})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := env.store.EnqueueInboundWebhookDelivery(t.Context(), &relaystore.InboundWebhookDelivery{EndpointID: ordinaryEndpoint, Payload: []byte("ordinary inbound message")}); err != nil {
				t.Fatal(err)
			}
			w.drainOnce(t.Context())
			if calls := atomic.LoadInt64(&env.calls); calls != 1 {
				t.Fatalf("ordinary webhook requests=%d want 1", calls)
			}
		})
	}
}

func setupApplicationBouncePreferenceWorker(t *testing.T) (*inboundWebhookWorkerTestEnv, string, int64, int64) {
	t.Helper()
	ctx := t.Context()
	featureflags.Init(featureflags.Features{featureflags.ApplicationBouncePreferences: true})
	t.Cleanup(func() { featureflags.Init(nil) })
	zero := 0
	featureflags.ApplyOverrides(featureflags.OverridesFromMap(map[string]featureflags.Override{
		featureflags.ApplicationBounces: {Rollout: &zero},
	}))
	env := newInboundWebhookWorkerTestEnv(t)
	const did = "did:plc:preference-worker"
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(relaystoretest.EnrollMember(ctx, env.store, &relaystore.Member{DID: did, Status: relaystore.StatusActive}, &relaystore.MemberDomain{
		DID: did, Domain: "forum.test", DKIMSelector: "fixture", DKIMRSAPriv: []byte("fixture"), DKIMEdPriv: []byte("fixture"),
	}))
	endpoint, _, err := env.store.CreateInboundWebhookEndpoint(ctx, &relaystore.InboundWebhookEndpoint{
		OwnerDID: did, URL: env.server.URL, PayloadMode: relaystore.InboundPayloadModeRaw,
	})
	check(err)
	route, err := relaystoretest.CreateInboundRoute(ctx, env.store, &relaystore.InboundRoute{
		OwnerDID: did, MatchDomain: "forum.test", MatchLocalpart: "*", WebhookEndpointID: endpoint,
	})
	check(err)
	check(env.store.SetApplicationBouncePreference(ctx, did, true))
	env.worker.relayDomain = "relay.test"
	return env, did, endpoint, route
}

func recordFailedApplicationMessage(t *testing.T, store *relaystore.Store, did string, route int64, from, messageID string) {
	t.Helper()
	ctx := t.Context()
	id, err := store.InsertMessageWithBounceRoute(ctx, &relaystore.Message{
		MemberDID: did, FromAddr: from, ToAddr: applicationReportFixture().Recipient,
		MessageID: messageID, CreatedAt: time.Now().UTC(), Status: relaystore.MsgQueued,
	}, route)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateMessageStatusWithBounce(ctx, id, relaystore.MsgBounced, 550, "5.1.1", "recipient unavailable"); err != nil {
		t.Fatal(err)
	}
}

func TestApplicationBounce_WorkerDiscardsReportsFromEarlierOptIn(t *testing.T) {
	ctx := t.Context()
	env, did, endpoint, route := setupApplicationBouncePreferenceWorker(t)
	worker := env.worker
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	from := applicationReportFixture().ReturnPath
	recordFailedApplicationMessage(t, env.store, did, route, from, "<already-queued@forum.test>")
	reports, err := env.store.PendingApplicationBounces(ctx, 50)
	check(err)
	if len(reports) != 1 {
		t.Fatalf("expected a recorded failure before queueing, got %d", len(reports))
	}
	if reason, err := worker.applicationBounceRejection(ctx, reports[0]); reason != "" || err != nil {
		t.Fatalf("new report rejected: %s, %v", reason, err)
	}
	worker.queueApplicationBounces(ctx)
	rows, err := env.store.DueInboundWebhookDeliveries(ctx, time.Now().UTC().Add(time.Minute), 50)
	check(err)
	if len(rows) != 1 || !rows[0].ApplicationBounce {
		t.Fatalf("setup failed to queue a report: %+v", rows)
	}
	recordFailedApplicationMessage(t, env.store, did, route, from, "<waiting-for-queue@forum.test>")

	check(env.store.SetApplicationBouncePreference(ctx, did, false))
	_, err = env.store.EnqueueInboundWebhookDelivery(ctx, &relaystore.InboundWebhookDelivery{
		EndpointID: endpoint, Payload: []byte("ordinary inbound mail"),
	})
	check(err)
	// Re-enable before the worker observes the disabled state.
	check(env.store.SetApplicationBouncePreference(ctx, did, true))
	worker.drainOnce(ctx)
	if calls := atomic.LoadInt64(&env.calls); calls != 1 {
		t.Fatalf("after re-enable HTTP requests=%d, want only ordinary inbound mail", calls)
	}
	recordFailedApplicationMessage(t, env.store, did, route, from, "<new-failure@forum.test>")
	worker.drainOnce(ctx)
	if calls := atomic.LoadInt64(&env.calls); calls != 2 {
		t.Fatalf("new failure HTTP requests=%d, want one additional report", calls)
	}
}

type applicationBounceRouteReader struct {
	AccountReader
	afterResolve func()
}

func (r applicationBounceRouteReader) ResolveInboundRoute(ctx context.Context, local, domain string) (relaystore.InboundRoute, bool, error) {
	route, found, err := r.AccountReader.ResolveInboundRoute(ctx, local, domain)
	r.afterResolve()
	return route, found, err
}

func TestApplicationBounce_WorkerHonorsOptOutDuringRouteLookup(t *testing.T) {
	ctx := t.Context()
	env, did, _, route := setupApplicationBouncePreferenceWorker(t)
	recordFailedApplicationMessage(t, env.store, did, route, applicationReportFixture().ReturnPath, "<pending@forum.test>")
	env.worker.queueApplicationBounces(ctx)
	deadline := time.Now().UTC().Add(time.Minute)
	rows, err := env.store.DueInboundWebhookDeliveries(ctx, deadline, 50)
	if err != nil || len(rows) != 1 {
		t.Fatalf("queued reports=%d error=%v", len(rows), err)
	}
	optedOut := false
	env.worker.accounts = applicationBounceRouteReader{AccountReader: env.store, afterResolve: func() {
		if err := env.store.SetApplicationBouncePreference(ctx, did, false); err != nil {
			t.Fatal(err)
		}
		optedOut = true
	}}
	if err := env.worker.handleOne(ctx, rows[0]); err != nil {
		t.Fatal(err)
	}
	if calls := atomic.LoadInt64(&env.calls); !optedOut || calls != 0 {
		t.Fatalf("opted out during lookup=%t, HTTP requests=%d, want completed opt-out and no request", optedOut, calls)
	}
	if rows, err := env.store.DueInboundWebhookDeliveries(ctx, deadline, 50); err != nil || len(rows) != 0 {
		t.Fatalf("opted-out report still queued: %d %v", len(rows), err)
	}
}

func TestApplicationBounce_WorkerAcceptsMixedCaseSenderDomain(t *testing.T) {
	env, did, _, route := setupApplicationBouncePreferenceWorker(t)
	from := strings.ReplaceAll(applicationReportFixture().ReturnPath, "@forum.test", "@FORUM.TEST")
	recordFailedApplicationMessage(t, env.store, did, route, from, "<mixed-case@forum.test>")
	env.worker.drainOnce(t.Context())
	if calls := atomic.LoadInt64(&env.calls); calls != 1 {
		t.Fatalf("mixed-case sender domain produced %d HTTP requests, want 1", calls)
	}
}

// Regression: oversized application bounce reports must be discarded
// instead of filling the worker's oldest-first 50-report window
// forever. A valid report behind 50 oversized reports must reach the
// queue, and discarding must let retention purge the oversized
// messages.
func TestApplicationBounce_WorkerDiscardsOversizedReportsBeforeValidReport(t *testing.T) {
	ctx := t.Context()
	env, did, _, route := setupApplicationBouncePreferenceWorker(t)
	worker := env.worker
	now := time.Now().UTC()
	oldCreated := now.Add(-90 * 24 * time.Hour)
	from := applicationReportFixture().ReturnPath
	recipient := applicationReportFixture().Recipient
	insertOld := func(messageID string, failedAt time.Time) int64 {
		id, err := env.store.InsertMessageWithBounceRoute(ctx, &relaystore.Message{
			MemberDID: did, FromAddr: from, ToAddr: recipient,
			MessageID: messageID, CreatedAt: oldCreated, Status: relaystore.MsgQueued,
		}, route)
		if err != nil {
			t.Fatal(err)
		}
		if err := env.store.UpdateMessageStatusWithBounce(ctx, id, relaystore.MsgBounced, 550, "5.1.1", "recipient unavailable"); err != nil {
			t.Fatal(err)
		}
		if _, err := env.store.SQLDB().ExecContext(ctx, `UPDATE application_bounce_reports SET failed_at = ? WHERE message_row_id = ?`, failedAt.UTC().Format(time.RFC3339), id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	var oversizedIDs []int64
	for i := range 50 {
		oversizedIDs = append(oversizedIDs, insertOld(fmt.Sprintf("<oversized-%d@forum.test>", i), oldCreated.Add(time.Duration(i)*time.Second)))
	}
	validID := insertOld("<valid-after-oversized@forum.test>", oldCreated.Add(50*time.Second))

	pending, err := env.store.PendingApplicationBounces(ctx, 50)
	if err != nil || len(pending) != 50 {
		t.Fatalf("pending reports = %d, %v; want the 50 oversized reports first", len(pending), err)
	}
	for i, report := range pending {
		if report.MessageRowID != oversizedIDs[i] {
			t.Fatalf("pending[%d] is message %d, want oversized %d (oldest-first order)", i, report.MessageRowID, oversizedIDs[i])
		}
	}

	// Build reports against a long relay domain so each built
	// payload is over the enqueue size cap without storing a
	// 10 MiB field in every row.
	hugeDomain := strings.TrimSuffix(strings.Repeat("a.", relaystore.MaxInboundWebhookPayloadBytes/6+1024), ".")
	worker.relayDomain = hugeDomain
	payload, err := BuildApplicationBounce(pending[0], worker.relayDomain)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) <= relaystore.MaxInboundWebhookPayloadBytes {
		t.Fatalf("built payload = %d bytes, want over %d-byte cap", len(payload), relaystore.MaxInboundWebhookPayloadBytes)
	}

	worker.queueApplicationBounces(ctx)
	pending, err = env.store.PendingApplicationBounces(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(pending) != 1 || pending[0].MessageRowID != validID {
		t.Fatalf("after first pass pending = %d reports, want only the valid report (oversized reports must be discarded)", len(pending))
	}
	if rows, err := env.store.DueInboundWebhookDeliveries(ctx, now.Add(time.Minute), 50); err != nil || len(rows) != 0 {
		t.Fatalf("deliveries after first pass = %d, %v; want none queued yet", len(rows), err)
	}

	worker.relayDomain = "relay.test"
	worker.queueApplicationBounces(ctx)
	rows, err := env.store.DueInboundWebhookDeliveries(ctx, now.Add(time.Minute), 50)
	if err != nil || len(rows) != 1 || !rows[0].ApplicationBounce {
		t.Fatalf("queued deliveries = %+v, %v; want the valid application bounce", rows, err)
	}
	if report, err := env.store.ApplicationBounceForDelivery(ctx, rows[0].ID); err != nil || report == nil || report.MessageRowID != validID {
		t.Fatalf("queued delivery report = %+v, %v; want valid message %d", report, err, validID)
	}

	// Discarding the oversized reports lets retention purge their
	// old messages. The valid message stays: its delivery is queued.
	deleted, err := env.store.PurgeOldMessages(ctx, now.Add(-30*24*time.Hour))
	if err != nil || deleted != 50 {
		t.Fatalf("purged messages = %d, %v; want the 50 discarded oversized messages", deleted, err)
	}
	for _, id := range oversizedIDs {
		msg, err := env.store.GetMessage(ctx, id)
		if err != nil || msg != nil {
			t.Fatalf("oversized message %d remains after purge: %+v, %v", id, msg, err)
		}
	}
	if msg, err := env.store.GetMessage(ctx, validID); err != nil || msg == nil {
		t.Fatalf("valid message was purged with its queued delivery: %+v, %v", msg, err)
	}
}
