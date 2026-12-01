// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"sync"
	"testing"
	"time"
)

// TestInboundRateLimiter_CloseIdempotent_Sequential verifies that calling
// Close twice from a single goroutine does not panic. The comment on
// Close already promises "Safe to call multiple times"; this pins it.
//
// Regression test for chainlink #593 (Gitea epic #854): two shutdown
// paths can call Close on the same limiter — the second call previously
// panicked with "close of closed channel".
func TestInboundRateLimiter_CloseIdempotent_Sequential(t *testing.T) {
	rl := newInboundRateLimiter(60, 5, time.Minute)
	if rl == nil {
		t.Fatal("expected non-nil limiter")
	}

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("second Close panicked: %v", r)
		}
	}()

	rl.Close()
	rl.Close() // must not panic

	// Side-effect check: stop channel must be closed so the cleanup
	// goroutine has exited.
	select {
	case <-rl.stop:
		// ok — channel is closed
	default:
		t.Fatal("stop channel not closed after Close()")
	}
}

// TestInboundRateLimiter_CloseIdempotent_Concurrent verifies that two
// goroutines racing to Close the same limiter do not double-close the
// internal stop channel. The current check-then-close pattern in Close
// has a race window: both goroutines can pass the select-default and
// then both call close(rl.stop), which panics.
//
// Run with -race for the best signal, but the panic on double-close
// fires deterministically without -race too.
func TestInboundRateLimiter_CloseIdempotent_Concurrent(t *testing.T) {
	const goroutines = 16

	for trial := 0; trial < 50; trial++ {
		rl := newInboundRateLimiter(60, 5, time.Minute)
		if rl == nil {
			t.Fatal("expected non-nil limiter")
		}

		var (
			start     sync.WaitGroup
			done      sync.WaitGroup
			panics    sync.Mutex
			panicVals []any
		)
		start.Add(1)
		done.Add(goroutines)

		for i := 0; i < goroutines; i++ {
			go func() {
				defer done.Done()
				defer func() {
					if r := recover(); r != nil {
						panics.Lock()
						panicVals = append(panicVals, r)
						panics.Unlock()
					}
				}()
				start.Wait()
				rl.Close()
			}()
		}

		start.Done() // release the herd
		done.Wait()

		if len(panicVals) > 0 {
			t.Fatalf("trial %d: concurrent Close panicked: %v", trial, panicVals)
		}

		// stop channel must be closed exactly once → reading must succeed.
		select {
		case <-rl.stop:
		default:
			t.Fatalf("trial %d: stop channel not closed", trial)
		}
	}
}
