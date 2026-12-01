// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"sync/atomic"

	"github.com/comail-atproto/comail-relay/internal/background"
)

// PanicRecorder is the narrow interface GoSafe needs to count
// recovered panics, so callers can wire metrics.GoroutineCrashes
// without the relay package taking a hard dependency on Prometheus
// types here. Implementations must be safe for concurrent use.
type PanicRecorder interface {
	IncGoroutineCrash(name string)
}

// panicRecorderHolder wraps PanicRecorder so we can store it inside
// an atomic.Pointer without ever storing a nil pointer-to-interface.
type panicRecorderHolder struct{ r PanicRecorder }

// goSafePanicRecorderPtr holds the current recorder atomically.
// A nil Load() or a holder with a nil r means no recorder is set.
var goSafePanicRecorderPtr atomic.Pointer[panicRecorderHolder]

// SetPanicRecorder installs a metrics recorder used by GoSafe to
// count recovered panics. Calling more than once replaces the
// previous recorder. Safe to call before any GoSafe invocation.
func SetPanicRecorder(r PanicRecorder) {
	goSafePanicRecorderPtr.Store(&panicRecorderHolder{r})
}

// GoSafe starts fn, logs recovered panics, and increments the current recorder.
// Use a stable worker name; an empty name is reported as "unnamed".
func GoSafe(name string, fn func()) {
	background.GoSafeWithRecorder(name, fn, func(name string) {
		if h := goSafePanicRecorderPtr.Load(); h != nil && h.r != nil {
			h.r.IncGoroutineCrash(name)
		}
	})
}
