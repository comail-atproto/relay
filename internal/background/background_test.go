// SPDX-License-Identifier: AGPL-3.0-or-later

package background

import (
	"testing"
	"time"
)

func TestGoSafeRunsFunction(t *testing.T) {
	done := make(chan struct{})
	GoSafeWithRecorder("worker", func() { close(done) }, nil)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("worker did not run")
	}
}

func TestGoSafeRecordsRecoveredPanic(t *testing.T) {
	for _, name := range []string{"worker", ""} {
		t.Run(name, func(t *testing.T) {
			recorded := make(chan string, 1)
			GoSafeWithRecorder(name, func() { panic("fixture") }, func(name string) { recorded <- name })
			want := name
			if want == "" {
				want = "unnamed"
			}
			select {
			case got := <-recorded:
				if got != want {
					t.Fatalf("recorded %q, want %q", got, want)
				}
			case <-time.After(time.Second):
				t.Fatal("panic was not recorded")
			}
		})
	}
}
