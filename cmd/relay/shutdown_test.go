// SPDX-License-Identifier: AGPL-3.0-or-later

package main

// A blocked delivery queue must not hold process shutdown beyond its
// wait deadline. Pending messages remain on the spool for the next boot.

import (
	"testing"
	"time"
)

func TestWaitForQueueDrain(t *testing.T) {
	t.Run("returns true when the queue drains before the timeout", func(t *testing.T) {
		done := make(chan struct{})
		close(done)
		if !waitForQueueDrain(done, time.Second) {
			t.Fatal("want true (queue already drained), got false")
		}
	})

	t.Run("a never-draining queue is bounded by the timeout, not hung", func(t *testing.T) {
		blocked := make(chan struct{})
		start := time.Now()
		if waitForQueueDrain(blocked, 40*time.Millisecond) {
			t.Fatal("want false (timed out), got true")
		}
		// Use a generous timing ceiling so scheduler load does not make
		// this deadline check flaky.
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("drain wait was not bounded: took %s, want ~40ms", elapsed)
		}
	})
}
