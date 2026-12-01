// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"database/sql"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestApplicationBounce_ConcurrentSubmissionWriters(t *testing.T) {
	for _, mixed := range []bool{false, true} {
		t.Run(fmt.Sprint("mixed=", mixed), func(t *testing.T) {
			s, m, route := applicationBounceFixture(t)
			s.db.SetMaxOpenConns(16)
			s.db.SetMaxIdleConns(16)
			recorder := newStubBusyRecorder()
			s.SetBusyRecorder(recorder)
			var failed, busy atomic.Int64
			// Give every writer a turn before starting more work; sustained
			// lock contention can exceed SQLite's finite busy timeout.
			for attempt := range 50 {
				start := make(chan struct{})
				var wg sync.WaitGroup
				for worker := range 16 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						started := time.Now()
						msg := *m
						msg.MessageID = fmt.Sprintf("<%d.%d@forum.test>", worker, attempt)
						var err error
						if mixed && worker%2 == 0 {
							_, err = s.InsertMessage(t.Context(), &msg)
						} else {
							_, err = s.InsertMessageWithBounceRoute(t.Context(), &msg, route)
						}
						if err != nil {
							if failed.Add(1) == 1 {
								t.Logf("first submission error after %s: %v", time.Since(started), err)
							}
						}
						if IsSQLiteBusy(err) {
							busy.Add(1)
						}
					}()
				}
				close(start)
				wg.Wait()
			}
			t.Logf("16x50 submissions: failed=%d busy=%d recorded_busy=%d", failed.Load(), busy.Load(), recorder.count("insert_message"))
			if failed.Load() != 0 {
				t.Errorf("lost %d of 800 submissions", failed.Load())
			}
			if int64(recorder.count("insert_message")) != busy.Load() {
				t.Error("SQLITE_BUSY accounting lost failures")
			}
			var messages, reports int
			if err := s.db.QueryRow(`SELECT COUNT(*) FROM messages`).Scan(&messages); err != nil {
				t.Fatal(err)
			}
			if err := s.db.QueryRow(`SELECT COUNT(*) FROM application_bounce_reports`).Scan(&reports); err != nil {
				t.Fatal(err)
			}
			wantReports := 800
			if mixed {
				wantReports = 400
			}
			if messages != 800 || reports != wantReports {
				t.Errorf("messages=%d reports=%d want 800/%d", messages, reports, wantReports)
			}
		})
	}
}

func TestApplicationBounce_RouteLossDoesNotRejectSubmission(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		t.Run(fmt.Sprint("endpoint_disabled=", disabled), func(t *testing.T) {
			s, m, route := applicationBounceFixture(t)
			if disabled {
				if _, err := s.db.Exec(`UPDATE inbound_webhook_endpoints SET disabled_at=?`, formatTime(time.Now().UTC())); err != nil {
					t.Fatal(err)
				}
			} else if err := s.RevokeInboundRoute(t.Context(), route, m.MemberDID); err != nil {
				t.Fatal(err)
			}
			id, err := s.InsertMessageWithBounceRoute(t.Context(), m, route)
			if err != nil {
				t.Fatalf("healthy submission lost its feedback route: %v", err)
			}
			if msg, err := s.GetMessage(t.Context(), id); err != nil || msg == nil {
				t.Fatalf("message=%+v err=%v", msg, err)
			}
			var reports int
			if err := s.db.QueryRow(`SELECT COUNT(*) FROM application_bounce_reports`).Scan(&reports); err != nil || reports != 0 {
				t.Fatalf("reports=%d err=%v", reports, err)
			}
		})
	}
}

func TestApplicationBounce_ConcurrentEnqueueWriters(t *testing.T) {
	s, m, route := applicationBounceFixture(t)
	s.db.SetMaxOpenConns(16)
	s.db.SetMaxIdleConns(16)
	recorder := newStubBusyRecorder()
	s.SetBusyRecorder(recorder)
	for i := range 800 {
		msg := *m
		msg.MessageID = fmt.Sprintf("<enqueue.%d@forum.test>", i)
		id, err := s.InsertMessageWithBounceRoute(t.Context(), &msg, route)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.UpdateMessageStatusWithBounce(t.Context(), id, MsgBounced, 550, "5.1.1", "unknown recipient"); err != nil {
			t.Fatal(err)
		}
	}
	reports, err := s.PendingApplicationBounces(t.Context(), 800)
	if err != nil || len(reports) != 800 {
		t.Fatalf("reports=%d err=%v", len(reports), err)
	}
	var failed, busy atomic.Int64
	for i := range 50 {
		var wg sync.WaitGroup
		start := make(chan struct{})
		for worker := range 16 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				started := time.Now()
				err := s.EnqueueApplicationBounce(t.Context(), reports[worker*50+i], []byte("synthetic DSN"))
				if err != nil {
					if failed.Add(1) == 1 {
						t.Logf("first enqueue error after %s: %v", time.Since(started), err)
					}
				}
				if IsSQLiteBusy(err) {
					busy.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
	}
	t.Logf("16x50 enqueues: failed=%d busy=%d recorded_busy=%d", failed.Load(), busy.Load(), recorder.count("enqueue_application_bounce"))
	if failed.Load() != 0 {
		t.Errorf("lost %d of 800 report enqueues", failed.Load())
	}
	if int64(recorder.count("enqueue_application_bounce")) != busy.Load() {
		t.Error("enqueue SQLITE_BUSY accounting lost failures")
	}
	rows, err := s.DueInboundWebhookDeliveries(t.Context(), time.Now().UTC().Add(time.Minute), 1000)
	if err != nil || len(rows) != 800 {
		t.Fatalf("queued=%d err=%v", len(rows), err)
	}
}

func TestApplicationBounce_BusyFailuresAreRecorded(t *testing.T) {
	for _, op := range []string{"insert_message", "enqueue_application_bounce"} {
		t.Run(op, func(t *testing.T) {
			s, m, route := applicationBounceFixture(t)
			id, err := s.InsertMessageWithBounceRoute(t.Context(), m, route)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.UpdateMessageStatusWithBounce(t.Context(), id, MsgBounced, 550, "5.1.1", "unknown recipient"); err != nil {
				t.Fatal(err)
			}
			reports, err := s.PendingApplicationBounces(t.Context(), 1)
			if err != nil || len(reports) != 1 {
				t.Fatalf("reports=%d err=%v", len(reports), err)
			}
			var seq int
			var name, path string
			if err := s.db.QueryRow(`PRAGMA database_list`).Scan(&seq, &name, &path); err != nil {
				t.Fatal(err)
			}
			s.db.SetMaxOpenConns(1)
			if _, err := s.db.Exec(`PRAGMA busy_timeout=1`); err != nil {
				t.Fatal(err)
			}
			other, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			tx, err := other.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if _, err := tx.Exec(`UPDATE members SET updated_at=updated_at`); err != nil {
				t.Fatal(err)
			}
			recorder := newStubBusyRecorder()
			s.SetBusyRecorder(recorder)
			if op == "insert_message" {
				_, err = s.InsertMessageWithBounceRoute(t.Context(), m, route)
			} else {
				err = s.EnqueueApplicationBounce(t.Context(), reports[0], []byte("synthetic DSN"))
			}
			if !IsSQLiteBusy(err) || recorder.count(op) != 1 {
				t.Fatalf("error=%v recorded_busy=%d want 1", err, recorder.count(op))
			}
		})
	}
}
