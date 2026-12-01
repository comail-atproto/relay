// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"log"
	"os"
	"strconv"
	"strings"
	"time"
)

// OwnedDomainsBatchStateFilename is the StateDir file that persists the last
// shared-platform batch send time (unix seconds) across relay restarts. It's
// what makes the batch lane's pacing deploy-independent (chainlink #1239):
// without it, every relay restart (i.e. every deploy) re-fired a batch ~30s
// after boot.
//
// The filename is kept as "opwarmup-last.txt" for back-compat with existing
// installs: a rename would discard the persisted last-send time and cause the
// first post-upgrade boot to fire an immediate batch, violating the
// deploy-pacing invariant. The on-disk name is stable; only the in-code
// concept was renamed from "operator warmup" to "owned-domains warming".
const OwnedDomainsBatchStateFilename = "opwarmup-last.txt"

// ownedDomainsBatchStartupWait returns how long to wait before the FIRST
// shared-platform batch after startup, given the last persisted send time.
// 0 means "fire now".
//
// Deploy-pacing (#1239): if a full interval hasn't elapsed since the last
// send, wait out only the remainder — so a restart (deploy) neither re-fires
// an immediate batch nor resets the clock in a way that could starve warming
// under frequent deploys. A missing/invalid last-send (first boot ever) or a
// clock that moved backward fires now.
func ownedDomainsBatchStartupWait(last time.Time, lastOK bool, interval time.Duration, now time.Time) time.Duration {
	if !lastOK || interval <= 0 {
		return 0
	}
	since := now.Sub(last)
	if since < 0 || since >= interval {
		return 0
	}
	return interval - since
}

// readOwnedDomainsBatchLast reads the persisted last-batch-send time. Returns
// (_, false) when the file is absent, empty, or unparseable — callers treat
// that as "no record, fire now". Never errors loudly: a missing/garbage state
// file must degrade to the old fire-on-startup behavior, never block or crash
// warming.
func readOwnedDomainsBatchLast(path string) (time.Time, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, false
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || sec <= 0 {
		return time.Time{}, false
	}
	return time.Unix(sec, 0), true
}

// writeOwnedDomainsBatchLast persists the last-batch-send time atomically
// (tmp + rename). Best effort: a write failure is logged and ignored — the
// worst case is the batch re-fires on the next restart, which is the
// pre-#1239 behavior, not a crash.
func writeOwnedDomainsBatchLast(path string, t time.Time) {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.FormatInt(t.Unix(), 10)), 0o644); err != nil {
		log.Printf("owned_domains.batch_state_write_error: path=%s err=%v", path, err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		log.Printf("owned_domains.batch_state_rename_error: path=%s err=%v", path, err)
	}
}
