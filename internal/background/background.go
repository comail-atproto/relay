// SPDX-License-Identifier: AGPL-3.0-or-later

// Package background runs goroutines with panic logging and optional metrics.
package background

import (
	"log"
	"runtime/debug"
)

// GoSafeWithRecorder starts fn, logs any recovered panic with its stack trace,
// and calls record when provided. The callback must be safe for concurrent use
// and must not panic. An empty name is recorded as "unnamed". A recovered
// worker exits; this function does not restart it.
func GoSafeWithRecorder(name string, fn func(), record func(string)) {
	if name == "" {
		name = "unnamed"
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("goroutine.panic: name=%s recovered=%v\n%s",
					name, r, string(debug.Stack()))
				if record != nil {
					record(name)
				}
			}
		}()
		fn()
	}()
}
