// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/comail-atproto/comail-relay/internal/dirsync"
)

// Spool persists queued messages to disk so they survive crashes.
// Each message is written as a JSON file named {id}.msg in the spool directory.
type Spool struct {
	syncDirectory func(*os.File) error // optional fault injection; production uses dirsync.Sync
	dir           string
}

// spoolEntry is the on-disk JSON format for a queued message.
//
// To stays `string` intentionally — do NOT widen to relay.Recipient.
// Deployed binaries decode this field with json.Unmarshal into `string`,
// which rejects objects. Widening here without first deploying a binary
// whose Recipient.UnmarshalJSON accepts both shapes would make every
// previously-written spool file fail to load on the live relay (orphaned
// messages, no delivery). The forward-compat hop is: ship the dual-form
// decoder, wait out the deploy window, THEN widen this field.
type spoolEntry struct {
	ID           int64  `json:"id"`
	From         string `json:"from"`
	To           string `json:"to"`
	Data         []byte `json:"data"`
	MemberDID    string `json:"member_did"`
	SenderDomain string `json:"sender_domain,omitempty"`
	Attempts     int    `json:"attempts,omitempty"`
	// ScheduledFor / HoldUntil carry the scheduled-send (#1365) and
	// undo-send (#1366) timestamps. Both are `,omitempty` so a spool
	// file written by a pre-#1365 binary (which never set them) decodes
	// as zero-time — the entry is immediately eligible for delivery,
	// exactly as before. RFC3339 is used for human-readable spool
	// inspection and because time.Time's default JSON already round-
	// trips it; we explicitly parse with a fallback to be defensive.
	ScheduledFor string `json:"scheduled_for,omitempty"`
	HoldUntil    string `json:"hold_until,omitempty"`
	// HeldProvider is the closed provider identifier for a message deferred by
	// a provider circuit breaker. Older spool files omit it and load normally.
	HeldProvider string `json:"held_provider,omitempty"`
}

// NewSpool creates a spool backed by the given directory.
// The directory must already exist.
func NewSpool(dir string) *Spool {
	return &Spool{dir: dir}
}

// beginAttempt removes an entry from automatic restart recovery before SMTP.
// A crash or a lost final reply leaves the body available for operator review.
func (s *Spool) beginAttempt(id int64) (*os.File, error) {
	path := filepath.Join(s.dir, fmt.Sprintf("%d.uncertain", id))
	active := filepath.Join(s.dir, fmt.Sprintf("%d.msg", id))
	file, err := lockSpoolFile(active, syscall.LOCK_EX)
	if err != nil {
		return nil, err
	}
	if err := os.Link(active, path); err != nil {
		file.Close()
		return nil, err
	}
	if err := os.Remove(active); err != nil {
		file.Close()
		return nil, err
	}
	if err := s.syncDir(); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

// requeue restores automatic recovery only after a known temporary failure.
// If interrupted between these writes, the uncertain file takes precedence.
func (s *Spool) requeue(entry *QueueEntry) error {
	if err := s.write(entry); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(s.dir, fmt.Sprintf("%d.uncertain", entry.ID))); err != nil {
		return err
	}
	return s.syncDir()
}

func (s *Spool) syncDir() error {
	dir, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	if s.syncDirectory != nil {
		return s.syncDirectory(dir)
	}
	return dirsync.Sync(dir)
}

func (s *Spool) reviewHeld(id int64) bool {
	_, err := os.Stat(filepath.Join(s.dir, fmt.Sprintf("%d.uncertain", id)))
	return !os.IsNotExist(err)
}

// Write persists a queue entry to the spool directory.
//
// Durability contract: when Write returns nil, the message body has
// been fsynced to the underlying device AND the rename has been
// fsynced to the directory entry. A subsequent power loss cannot lose
// a message that Write claimed to persist. Without these fsyncs the
// rename can appear to succeed but be reordered behind a crash,
// leaving either a zero-length file or no file at all when the kernel
// replays the journal — exactly the orphan case that produces
// duplicate-delivery on SMTP retry.
func (s *Spool) Write(entry *QueueEntry) error {
	if s.reviewHeld(entry.ID) {
		return fmt.Errorf("delivery %d may be in flight or need review", entry.ID)
	}

	return s.write(entry)
}

func (s *Spool) write(entry *QueueEntry) error {
	se := spoolEntry{
		ID:           entry.ID,
		From:         entry.From,
		To:           entry.To.Email,
		Data:         entry.Data,
		MemberDID:    entry.MemberDID,
		SenderDomain: entry.SenderDomain,
		Attempts:     entry.Attempts,
		HeldProvider: entry.HeldProvider,
	}
	// Only persist non-zero scheduling/hold timestamps — keeping the
	// on-disk record minimal for the common immediate-send case and
	// guaranteeing omitempty round-trips cleanly.
	if !entry.ScheduledFor.IsZero() {
		se.ScheduledFor = entry.ScheduledFor.UTC().Format(time.RFC3339Nano)
	}
	if !entry.HoldUntil.IsZero() {
		se.HoldUntil = entry.HoldUntil.UTC().Format(time.RFC3339Nano)
	}

	data, err := json.Marshal(se)
	if err != nil {
		return fmt.Errorf("marshal spool entry: %w", err)
	}

	path := filepath.Join(s.dir, fmt.Sprintf("%d.msg", entry.ID))
	tmp := path + ".tmp"

	// Step 1: write + fsync the temp file. fsync MUST happen before
	// rename or the rename can land in the journal ahead of the data
	// blocks, leaving a zero-byte file after a crash.
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("open spool tmp: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("write spool tmp: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return fmt.Errorf("fsync spool tmp: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("close spool tmp: %w", err)
	}

	// Step 2: rename. With the data fsynced above, the rename's
	// directory-entry change is the only remaining hop, and step 3
	// fsyncs the directory so even that hop can't be lost.
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("rename spool file: %w", err)
	}

	// Step 3: fsync the directory so the rename is durable. Some
	// filesystems (ext4 default, btrfs, zfs) make this implicit when
	// data was fsynced first, but Linux does not guarantee it across
	// all configurations and macOS APFS makes no guarantees either.
	// Failing here means we have a freshly-renamed file that may not
	// survive a crash — log but do not roll back, since the file IS
	// in place from this process's view and rolling back the rename
	// would itself need another sync to be durable.
	dir, err := os.Open(s.dir)
	if err != nil {
		return fmt.Errorf("open spool dir for fsync: %w", err)
	}
	if err := dirsync.Sync(dir); err != nil {
		dir.Close()
		return fmt.Errorf("fsync spool dir: %w", err)
	}
	if err := dir.Close(); err != nil {
		return fmt.Errorf("close spool dir: %w", err)
	}

	return nil
}

// Remove deletes a spool file for the given message ID.
// Returns nil if the file doesn't exist.
//
// fsync of the directory after the unlink is intentional: without
// it, a crash between the unlink and a subsequent operation can
// leave the file ghost-present after journal replay, and LoadAll
// would then re-deliver an already-delivered message. Cost is one
// directory fsync per terminal-state message, which is small
// compared to the cost of an unintended duplicate send.
func (s *Spool) Remove(id int64) error {
	for _, suffix := range []string{".msg", ".uncertain"} {
		path := filepath.Join(s.dir, fmt.Sprintf("%d%s", id, suffix))
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	dir, derr := os.Open(s.dir)
	if derr != nil {
		return fmt.Errorf("open spool dir for fsync: %w", derr)
	}
	defer dir.Close()
	if err := dirsync.Sync(dir); err != nil {
		return fmt.Errorf("fsync spool dir after remove: %w", err)
	}
	return nil
}

// Exists reports whether a spool file for the given message ID is
// currently present. Used by the orphan-reconciliation janitor in
// cmd/relay (a status=queued DB row with no spool file is the
// signature of a dropped Enqueue).
func (s *Spool) Exists(id int64) bool {
	for _, suffix := range []string{".msg", ".uncertain"} {
		_, err := os.Stat(filepath.Join(s.dir, fmt.Sprintf("%d%s", id, suffix)))
		if err == nil {
			return true
		}
	}
	return false
}

// LoadAll reads all spool files and returns queue entries.
// Corrupt files are logged and skipped (not deleted — allows manual inspection).
func (s *Spool) LoadAll() ([]*QueueEntry, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, fmt.Errorf("read spool dir: %w", err)
	}

	var result []*QueueEntry
	for _, de := range entries {
		if !de.IsDir() && strings.HasSuffix(de.Name(), ".uncertain") {
			log.Printf("spool.review_required: file=%s", de.Name())
		}
		if de.IsDir() || !strings.HasSuffix(de.Name(), ".msg") {
			continue
		}
		// A crash while restoring a retry can leave both names. Never send
		// while the durable record still says the outcome needs review.
		held := filepath.Join(s.dir, strings.TrimSuffix(de.Name(), ".msg")+".uncertain")
		if _, err := os.Stat(held); !os.IsNotExist(err) {
			continue
		}

		path := filepath.Join(s.dir, de.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			log.Printf("spool.load: skip %s: read error: %v", de.Name(), err)
			continue
		}

		var se spoolEntry
		if err := json.Unmarshal(data, &se); err != nil {
			log.Printf("spool.load: skip %s: corrupt: %v", de.Name(), err)
			continue
		}

		result = append(result, queueEntryFromSpool(se))
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].ID < result[j].ID
	})

	return result, nil
}

func queueEntryFromSpool(se spoolEntry) *QueueEntry {
	return &QueueEntry{
		ID:           se.ID,
		From:         se.From,
		To:           NewRecipientFromEmail(se.To),
		Data:         se.Data,
		MemberDID:    se.MemberDID,
		SenderDomain: se.SenderDomain,
		Attempts:     se.Attempts,
		ScheduledFor: parseSpoolTime(se.ScheduledFor),
		HoldUntil:    parseSpoolTime(se.HoldUntil),
		HeldProvider: se.HeldProvider,
	}
}

// parseSpoolTime decodes an RFC3339 timestamp from the on-disk spool
// record. Returns the zero time when the field is empty — which is
// exactly the backward-compat shape for a spool file written by a
// pre-#1365 binary (the field is omitted, so it decodes as ""), so an
// old-format entry loads as zero-time and is immediately eligible for
// delivery. A corrupt timestamp is logged and treated as zero rather
// than failing the whole LoadAll (a single bad timestamp must not
// orphan otherwise-recoverable messages).
func parseSpoolTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		// Fall back to the more lenient RFC3339 (no fractional seconds),
		// then give up. We never want a malformed timestamp to block
		// delivery of the message it's attached to.
		t, err = time.Parse(time.RFC3339, s)
		if err != nil {
			log.Printf("spool.load: ignoring unparseable timestamp %q: %v", s, err)
			return time.Time{}
		}
	}
	return t
}
