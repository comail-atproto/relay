// SPDX-License-Identifier: AGPL-3.0-or-later

package osprey

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/comail-atproto/comail-relay/internal/dirsync"
)

// EventSpool persists Osprey events to disk when the Kafka emitter
// can't deliver them. A background replayer drains the spool back to
// the broker after reconnect.
//
// Without this, a broker outage silently loses every relay event
// fired during the window — labels stop propagating, trust scoring
// freezes on stale data, and there is no signal an operator can see
// after-the-fact that says "we lost N events between 03:14 and 04:02."
//
// On-disk format: each event is one JSON object per file, named
// {unix-nanos}-{8-hex-rand}.json, stored under dir. Filenames sort
// chronologically so Walk can replay in arrival order.
//
// Bounded: when len(spool) >= maxEntries, the oldest file is dropped
// to make room. Operators MUST graph the drop counter — a non-zero
// drop rate means events were permanently lost.
type EventSpool struct {
	dir         string
	maxEntries  int
	mu          sync.Mutex
	dropMetrics interface{ IncDropped(reason string) }
}

// SpooledEvent is the persisted on-disk representation. Includes the
// event_type so the Kafka header can be reconstructed at replay
// without re-parsing the body.
type SpooledEvent struct {
	EventType string          `json:"event_type"`
	Key       string          `json:"key"`
	Payload   json.RawMessage `json:"payload"`
	SpooledAt time.Time       `json:"spooled_at"`
}

// SpoolDropper is the narrow interface the spool uses to count
// permanent drops (overflow). Optional; nil-safe.
type SpoolDropper interface {
	IncDropped(reason string)
}

// NewEventSpool creates a spool rooted at dir. Creates the directory
// if it doesn't exist. maxEntries caps the spool depth — when full,
// the oldest entries are dropped to make room. Pass 0 for the
// default cap (10k entries).
func NewEventSpool(dir string, maxEntries int) (*EventSpool, error) {
	if maxEntries <= 0 {
		maxEntries = 10_000
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("mkdir spool: %w", err)
	}
	// Ensure the directory is 0700 even if it already existed with
	// looser permissions (e.g. created by an older version with 0755).
	// MkdirAll is a no-op on an existing dir, so it won't fix perms.
	// The runtime owns this private spool, and spool files remain 0600.
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("chmod spool: %w", err)
	}
	return &EventSpool{dir: dir, maxEntries: maxEntries}, nil
}

// SetDropper wires a counter that fires when the spool overflows.
// Without it, drops are logged only — fine for tests, insufficient
// for production observability.
func (s *EventSpool) SetDropper(d SpoolDropper) {
	s.dropMetrics = d
}

// Write persists one event. Atomic via tmp+rename + fsync of the
// parent directory so a crash mid-write can't leave a partial file
// that Walk would later choke on.
func (s *EventSpool) Write(eventType, key string, payload []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Enforce cap before write so a flood doesn't blow past it on
	// race conditions between checks.
	if err := s.enforceCapLocked(); err != nil {
		log.Printf("osprey.spool.cap_error: %v", err)
		// Continue — losing a write because the cleanup failed is
		// strictly worse than tolerating temporary over-cap.
	}

	se := SpooledEvent{
		EventType: eventType,
		Key:       key,
		Payload:   payload,
		SpooledAt: time.Now().UTC(),
	}
	data, err := json.Marshal(se)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}

	var raw [4]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return fmt.Errorf("rand: %w", err)
	}
	name := fmt.Sprintf("%d-%s.json", time.Now().UTC().UnixNano(), hex.EncodeToString(raw[:]))
	path := filepath.Join(s.dir, name)
	tmp := path + ".tmp"

	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open tmp: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("write tmp: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("fsync tmp: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("close tmp: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("rename: %w", err)
	}
	if d, err := os.Open(s.dir); err == nil {
		_ = dirsync.Sync(d)
		_ = d.Close()
	}
	return nil
}

// Walk invokes fn for each spooled event, in arrival (filename) order.
// On fn returning nil, the entry is removed. On fn returning an error,
// the entry is left in place and the walk continues to the next entry
// — failures are per-entry, not fatal to the loop.
//
// Returns (replayed, failed, err) where err is non-nil only on a
// directory-listing failure (permission, missing dir, etc.).
func (s *EventSpool) Walk(fn func(SpooledEvent) error) (int, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries, err := s.listLocked()
	if err != nil {
		return 0, 0, err
	}
	var replayed, failed int
	for _, name := range entries {
		path := filepath.Join(s.dir, name)
		raw, err := os.ReadFile(path)
		if err != nil {
			log.Printf("osprey.spool.read_error: file=%s error=%v", name, err)
			failed++
			continue
		}
		var se SpooledEvent
		if err := json.Unmarshal(raw, &se); err != nil {
			// Corrupt entry — drop so it doesn't block the queue forever.
			log.Printf("osprey.spool.corrupt: file=%s error=%v — dropping", name, err)
			os.Remove(path)
			failed++
			continue
		}
		if err := fn(se); err != nil {
			failed++
			continue // leave in place; replayer will retry next pass
		}
		if err := os.Remove(path); err != nil {
			log.Printf("osprey.spool.remove_error: file=%s error=%v", name, err)
		}
		replayed++
	}
	return replayed, failed, nil
}

// Depth returns the current number of spooled entries. Cheap; called
// every replay tick to update the depth gauge.
func (s *EventSpool) Depth() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.listLocked()
	if err != nil {
		return 0
	}
	return len(entries)
}

// listLocked returns the sorted list of spool filenames. Caller MUST
// hold s.mu.
func (s *EventSpool) listLocked() ([]string, error) {
	dirEntries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, de := range dirEntries {
		if de.IsDir() {
			continue
		}
		n := de.Name()
		if !strings.HasSuffix(n, ".json") {
			continue
		}
		names = append(names, n)
	}
	sort.Strings(names) // chronological by Unix-nanos prefix
	return names, nil
}

// enforceCapLocked drops oldest entries until the spool is below cap.
// Caller MUST hold s.mu.
func (s *EventSpool) enforceCapLocked() error {
	entries, err := s.listLocked()
	if err != nil {
		return err
	}
	for len(entries) >= s.maxEntries {
		oldest := entries[0]
		if err := os.Remove(filepath.Join(s.dir, oldest)); err != nil {
			return err
		}
		entries = entries[1:]
		if s.dropMetrics != nil {
			s.dropMetrics.IncDropped("overflow")
		}
		log.Printf("osprey.spool.dropped: file=%s reason=overflow cap=%d", oldest, s.maxEntries)
	}
	return nil
}
