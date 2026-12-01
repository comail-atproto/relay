// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestServiceAuthTokenClaims(t *testing.T) {
	s := preparedTestStore(t, nil)
	ctx := context.Background()
	expires := time.Now().Add(time.Minute)
	if fresh, err := s.ConsumeConsoleTicket(ctx, "token", expires); err != nil || !fresh {
		t.Fatalf("console claim = (%v, %v)", fresh, err)
	}
	for _, input := range []struct {
		issuer, id string
		fresh      bool
	}{
		{"issuer-a", "token", true},
		{"issuer-a", "token", false},
		{"issuer-b", "token", true},
		{"issuer-a", "different", true},
		{"a:b", "c", true},
		{"a", "b:c", true},
	} {
		fresh, err := s.ConsumeServiceAuthToken(ctx, input.issuer, input.id, expires)
		if err != nil || fresh != input.fresh {
			t.Fatalf("consume %q/%q = (%v, %v), want (%v, nil)", input.issuer, input.id, fresh, err, input.fresh)
		}
	}
	for _, input := range [][2]string{{"", "token"}, {"issuer", ""}} {
		if fresh, err := s.ConsumeServiceAuthToken(ctx, input[0], input[1], expires); fresh || err == nil {
			t.Fatalf("empty issuer/token accepted: (%v, %v)", fresh, err)
		}
	}
	var expiry int64
	if err := s.db.QueryRow(`SELECT min(expires_at) FROM consumed_console_tickets WHERE jti LIKE 'service-auth:%'`).Scan(&expiry); err != nil || expiry <= expires.Unix() {
		t.Fatalf("claim must outlast expiry boundary: expiry=%d, err=%v", expiry, err)
	}
}

func TestServiceAuthTokenRejectsExpiredConsumption(t *testing.T) {
	s := preparedTestStore(t, nil)
	fresh, err := s.ConsumeServiceAuthToken(context.Background(), "issuer", "expired", time.Now().Add(-time.Second))
	if fresh || err != nil {
		t.Fatalf("expired consumption = (%v, %v), want (false, nil)", fresh, err)
	}
	var count int
	if err := s.db.QueryRow(`SELECT count(*) FROM consumed_console_tickets`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("expired token must not be stored: count=%d, err=%v", count, err)
	}
}

func TestServiceAuthTokenRejectsExpiryWhileWaitingForWriteLock(t *testing.T) {
	path := t.TempDir() + "/relay.db"
	s, err := openRelayDatabase(path, nil, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// A separate Store uses a separate connection pool and contends on SQLite's
	// write lock, rather than just waiting for database/sql's connection pool.
	other, err := openRelayDatabase(path, nil, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM consumed_console_tickets`); err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(500 * time.Millisecond)
	type result struct {
		fresh bool
		err   error
	}
	started := make(chan struct{})
	results := make(chan result, 1)
	go func() {
		close(started)
		fresh, err := other.ConsumeServiceAuthToken(ctx, "issuer", "lock-delay", expires)
		results <- result{fresh, err}
	}()
	<-started
	select {
	case result := <-results:
		t.Fatalf("consumption returned before the write lock was released: %+v", result)
	case <-time.After(100 * time.Millisecond):
	}
	time.Sleep(time.Until(expires.Add(100 * time.Millisecond)))
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	got := <-results
	if got.fresh || got.err != nil {
		t.Fatalf("expired consumption after lock wait = (%v, %v), want (false, nil)", got.fresh, got.err)
	}
	// A subsequent request must not revive the same expired claim either.
	if fresh, err := s.ConsumeServiceAuthToken(ctx, "issuer", "lock-delay", expires); fresh || err != nil {
		t.Fatalf("expired retry = (%v, %v), want (false, nil)", fresh, err)
	}
	var count int
	if err := s.db.QueryRow(`SELECT count(*) FROM consumed_console_tickets`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("expired token must not be stored: count=%d, err=%v", count, err)
	}
}

func TestServiceAuthTokenConcurrentSingleWinner(t *testing.T) {
	path := t.TempDir() + "/relay.db"
	first, err := openRelayDatabase(path, nil, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, err := openRelayDatabase(path, nil, StoreOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	stores := []*Store{first, second}
	expires := time.Now().Add(time.Minute)
	const callers = 16
	type result struct {
		fresh bool
		err   error
	}
	results := make(chan result, callers)
	var ready sync.WaitGroup
	ready.Add(callers)
	start := make(chan struct{})
	for n := range callers {
		go func() {
			ready.Done()
			<-start
			fresh, err := stores[n%len(stores)].ConsumeServiceAuthToken(context.Background(), "issuer", "concurrent", expires)
			results <- result{fresh, err}
		}()
	}
	ready.Wait()
	close(start)
	wins := 0
	for range callers {
		got := <-results
		if got.err != nil {
			t.Errorf("consume: %v", got.err)
		}
		if got.fresh {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("concurrent claims = %d, want exactly 1", wins)
	}
}
