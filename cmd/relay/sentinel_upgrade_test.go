// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"

	"github.com/emersion/go-smtp"
	"github.com/prometheus/client_golang/prometheus"
)

// Exercise real HTTP acceptance/signing with disk-backed storage and spool.
// Recovered mail is delivered over SMTP to localhost. DNS/label checks use
// existing test seams; this test never contacts an external mail server.
func TestSentinelUpgradePreservesAcceptedMailAndSending(t *testing.T) {
	for _, mode := range []string{"success", "write failure", "row cap", "receipt failure"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			dsn := filepath.Join(t.TempDir(), "relay.sqlite")
			s, err := relaystoretest.OpenPath(t, dsn)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if s != nil {
					_ = s.Close()
				}
			})
			rig := newSendAPITestRigWithStore(t, s).withPipeline(t)
			spool := relay.NewSpool(t.TempDir())
			rig.h.queue.SetSpool(spool)
			send := func() int64 {
				t.Helper()
				r := httptest.NewRecorder()
				rig.h.HandleSendAPI(r, authedRequest(rig, validBody(rig)))
				if r.Code != http.StatusOK {
					t.Fatalf("send: status=%d body=%s", r.Code, r.Body.String())
				}
				var response sendResponse
				if err := json.Unmarshal(r.Body.Bytes(), &response); err != nil {
					t.Fatal(err)
				}
				if len(response.Accepted) != 1 || len(response.Rejected) != 0 {
					t.Fatalf("send: %+v", response)
				}
				return response.Accepted[0].MessageID
			}
			id := send()
			beforeMessage, err := s.GetMessage(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			beforeMember, err := s.GetMember(ctx, rig.did)
			if err != nil {
				t.Fatal(err)
			}
			beforeSpool, err := spool.LoadAll()
			if err != nil || len(beforeSpool) != 1 {
				t.Fatalf("spool: %v %v", beforeSpool, err)
			}
			if err := s.RecordSentinelSubmission(ctx, rig.did, 483, "", time.Now()); err != nil {
				t.Fatal(err)
			}
			if err := s.UpdateSentinelHourlyBaseline(ctx, rig.did, 7, 1.2); err != nil {
				t.Fatal(err)
			}
			s.Close()
			db, err := sql.Open("sqlite", dsn)
			if err != nil {
				t.Fatal(err)
			}
			_, err = db.Exec(`DELETE FROM data_migrations WHERE name = '2026-09-21-sentinel-active-window-baselines';
				DELETE FROM schema_version WHERE version > 23;
				INSERT OR REPLACE INTO schema_version (version, description, applied_at, binary_marker)
				VALUES (23, 'Store Accounts handoff state', '2026-11-20T07:00:00Z', '');
				UPDATE sentinel_profiles SET ema_hourly_volume = 36.1, completed_windows = 100`)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "receipt failure":
				_, err = db.Exec(`CREATE TRIGGER fail_recovery_receipt BEFORE INSERT ON data_migrations
					WHEN NEW.name = '2026-09-21-sentinel-active-window-baselines'
					BEGIN SELECT RAISE(ABORT, 'test receipt failure'); END`)
			case "write failure":
				_, err = db.Exec(`CREATE TRIGGER fail_baseline_delete BEFORE DELETE ON sentinel_hourly_baselines BEGIN SELECT RAISE(ABORT, 'test failure'); END`)
			case "row cap":
				// More than 1000 affected rows, using valid 24-hour profiles.
				_, err = db.Exec(`WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x < 41)
					INSERT INTO sentinel_profiles (member_did, window_start, first_seen, last_seen, updated_at)
					SELECT 'did:plc:cap-test-' || x, '', '', '', '' FROM n;
					WITH RECURSIVE hours(h) AS (SELECT 0 UNION ALL SELECT h+1 FROM hours WHERE h < 23)
					INSERT INTO sentinel_hourly_baselines (member_did, hour_of_day, ema_volume, observations)
					SELECT member_did, h, 1.2, 100 FROM sentinel_profiles CROSS JOIN hours WHERE member_did LIKE 'did:plc:cap-test-%'`)
			}
			db.Close()
			if err != nil {
				t.Fatal(err)
			}
			s, err = relaystoretest.OpenPath(t, dsn)
			if err != nil {
				t.Fatalf("upgrade prevented startup: %v", err)
			}
			rig.store, rig.h.store = s, s
			rig.h.accounts = s
			rig.withPipeline(t) // Fresh limiter and queue, as on process restart.
			rig.h.queue.SetSpool(spool)
			if n, err := rig.h.queue.LoadSpool(); err != nil || n != 1 {
				t.Fatalf("reload: n=%d err=%v", n, err)
			}
			afterMessage, err := s.GetMessage(ctx, id)
			if err != nil || !reflect.DeepEqual(beforeMessage, afterMessage) {
				t.Fatalf("accepted message changed: %+v err=%v", afterMessage, err)
			}
			afterSpool, err := spool.LoadAll()
			if err != nil || !reflect.DeepEqual(beforeSpool, afterSpool) {
				t.Fatalf("signed mail or delivery metadata changed: err=%v", err)
			}
			afterMember, err := s.GetMember(ctx, rig.did)
			if err != nil || !reflect.DeepEqual(beforeMember, afterMember) {
				t.Fatalf("sender permissions changed: %+v err=%v", afterMember, err)
			}
			enforcing := true
			engine := buildSentinelEngine(SentinelConfig{EnforcementEnabled: &enforcing}, s, prometheus.NewRegistry(), "", "", "")
			if engine.Enabled() != (mode == "success") || engine.EnforcementEnabled() != (mode == "success") {
				t.Fatal("Sentinel availability does not match recovery outcome")
			}
			rig.h.sentinel = engine
			if next := send(); next == id || rig.h.queue.Depth() != 2 {
				t.Fatal("new send did not queue independently after upgrade")
			}
			// Existing suspended accounts still cannot send through the API.
			if err := relaystoretest.UpdateMemberStatus(ctx, s, rig.did, relaystore.StatusSuspended, "existing protection"); err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRecorder()
			rig.h.HandleSendAPI(r, authedRequest(rig, validBody(rig)))
			if r.Code != http.StatusForbidden || rig.h.queue.Depth() != 2 {
				t.Fatalf("suspended send was not rejected: status=%d depth=%d", r.Code, rig.h.queue.Depth())
			}
			// The same runtime flag main uses must retain legacy bounce
			// suspension when Sentinel is unavailable, even if configured on.
			if err := relaystoretest.UpdateMemberStatus(ctx, s, rig.did, relaystore.StatusActive, ""); err != nil {
				t.Fatal(err)
			}
			deliverUpgradedSpool(t, rig, spool)
			for i := range 23 {
				status := relaystore.MsgSent
				if i < 3 {
					status = relaystore.MsgBounced
				}
				if _, err := s.InsertMessage(ctx, &relaystore.Message{MemberDID: rig.did,
					FromAddr: "alice@" + rig.domain, ToAddr: "bob@example.test", Status: status, SMTPCode: 550, CreatedAt: time.Now().UTC()}); err != nil {
					t.Fatal(err)
				}
			}
			bp := relay.NewBounceProcessor(s, relay.DefaultBounceConfig()).WithSentinelEnforcement(engine.EnforcementEnabled())
			action, err := bp.RecordBounce(ctx, rig.did, "bob@example.test", "550 test bounce")
			wantAction := "suspended"
			if mode == "success" {
				wantAction = "sentinel-defer"
			}
			if err != nil || action != wantAction {
				t.Fatalf("bounce fallback: action=%q want=%q err=%v", action, wantAction, err)
			}
		})
	}
}

type upgradeSMTPMessage struct {
	from string
	to   []string
	data string
}

type upgradeSMTPSession struct {
	message  upgradeSMTPMessage
	received chan<- upgradeSMTPMessage
}

func (s *upgradeSMTPSession) Mail(from string, _ *smtp.MailOptions) error {
	s.message.from = from
	return nil
}
func (s *upgradeSMTPSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	s.message.to = append(s.message.to, to)
	return nil
}
func (s *upgradeSMTPSession) Reset()        { s.message = upgradeSMTPMessage{} }
func (s *upgradeSMTPSession) Logout() error { return nil }
func (s *upgradeSMTPSession) Data(r io.Reader) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	s.message.data = string(data)
	s.received <- s.message
	return nil
}

// Verify real queue workers, SMTP delivery, delivery-status persistence, and
// spool removal together, then prove a further restart cannot resend the mail.
func deliverUpgradedSpool(t *testing.T, rig *sendAPITestRig, spool *relay.Spool) {
	t.Helper()
	entries, err := spool.LoadAll()
	if err != nil || len(entries) != 2 {
		t.Fatalf("delivery fixture: entries=%d err=%v", len(entries), err)
	}
	want := make(map[string]*relay.QueueEntry, len(entries))
	for _, entry := range entries {
		want[string(entry.Data)] = entry
	}
	received := make(chan upgradeSMTPMessage, len(entries))
	srv := smtp.NewServer(smtp.BackendFunc(func(*smtp.Conn) (smtp.Session, error) {
		return &upgradeSMTPSession{received: received}, nil
	}))
	srv.Domain = "upgrade-sink.test"
	srv.ReadTimeout, srv.WriteTimeout = 5*time.Second, 5*time.Second
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serverDone := make(chan struct{})
	go func() { defer close(serverDone); _ = srv.Serve(ln) }()
	t.Cleanup(func() { srv.Close(); <-serverDone })
	results := make(chan relay.DeliveryResult, len(entries))
	handler := &deliveryResultHandler{store: rig.store, metrics: rig.h.metrics, ospreyEmitter: rig.h.ospreyEmitter}
	check := authoritativeMemberSafetyPolicyCheck(rig.store, nil, memberSafetyPolicyDeps{
		labels: rig.h.labelChecker, domainControlCheck: rig.h.senderDomainControlErr,
	})
	q := relay.NewQueue(func(result relay.DeliveryResult) { handler.Handle(result); results <- result }, relay.QueueConfig{
		Workers: 1, MaxRetries: 1, DeliveryTimeout: 5 * time.Second, RelayDomain: "relay.test",
		ReleaseAuthorizer: func(ctx context.Context, entry *relay.QueueEntry) error {
			return check(ctx, entry.MemberDID, entry.SenderDomain)
		},
		LookupMX: func(context.Context, string) ([]*net.MX, error) { return []*net.MX{{Host: "upgrade-sink.test"}}, nil },
		DialMX: func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
		},
	})
	q.SetSpool(spool)
	if n, err := q.LoadSpool(); err != nil || n != len(entries) {
		t.Fatalf("delivery reload: n=%d err=%v", n, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	done := make(chan struct{})
	go func() { defer close(done); _ = q.Run(ctx) }()
	defer func() { cancel(); <-done }()
	seen := map[int64]bool{}
	for range entries {
		select {
		case result := <-results:
			if result.Status != "sent" || result.SMTPCode != 250 || seen[result.EntryID] {
				t.Fatalf("delivery outcome: %+v", result)
			}
			seen[result.EntryID] = true
			msg, err := rig.store.GetMessage(ctx, result.EntryID)
			if err != nil || msg == nil || msg.Status != relaystore.MsgSent || msg.SMTPCode != 250 {
				t.Fatalf("delivery not recorded: %+v err=%v", msg, err)
			}
		case <-ctx.Done():
			t.Fatal("recovered mail did not finish delivery")
		}
	}
	for range entries {
		select {
		case message := <-received:
			entry := want[message.data]
			if entry == nil || message.from != entry.From || !reflect.DeepEqual(message.to, []string{entry.To.Email}) {
				t.Fatal("SMTP changed or duplicated signed mail or envelope")
			}
			delete(want, message.data)
		case <-ctx.Done():
			t.Fatal("SMTP sink did not receive recovered mail")
		}
	}
	if len(want) != 0 {
		t.Fatal("SMTP sink missed accepted mail")
	}
	if entries, err := spool.LoadAll(); err != nil || len(entries) != 0 {
		t.Fatalf("delivered spool not cleared: %d entries, err=%v", len(entries), err)
	}
	restarted := relay.NewQueue(nil, relay.QueueConfig{})
	restarted.SetSpool(spool)
	if n, err := restarted.LoadSpool(); err != nil || n != 0 {
		t.Fatalf("restart would redeliver completed mail: n=%d err=%v", n, err)
	}
}
