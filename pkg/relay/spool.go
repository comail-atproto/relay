// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/comail-atproto/comail-relay/internal/dirsync"
)

// Spool persists queued messages to disk so they survive crashes.
// Each message is written as a JSON file named {id}.msg in the spool directory.
type Spool struct {
	isCreditAccepted   func(string) (bool, error)
	deleteRejected     func(int64) error    // optional; deletes a rolled-back batch's queued message row
	syncDirectory      func(*os.File) error // optional fault injection; production uses dirsync.Sync
	promoteCreditStage func(string) error   // optional fault injection; production uses promoteCreditSpoolFile
	removeFile         func(string) error   // optional fault injection; production uses os.Remove
	dir                string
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
	// ScheduledFor and HoldUntil carry the scheduled-send and undo-send
	// timestamps. Both use omitempty so older spool files without them
	// decode as the zero time and remain immediately eligible for delivery.
	// Timestamps are stored as RFC3339 strings for human-readable spool
	// inspection and defensive parsing.
	ScheduledFor string `json:"scheduled_for,omitempty"`
	HoldUntil    string `json:"hold_until,omitempty"`
	// HeldProvider is the closed provider identifier for a message deferred by
	// a provider circuit breaker. Older spool files omit it and load normally.
	HeldProvider    string `json:"held_provider,omitempty"`
	CreditMessageID string `json:"credit_message_id,omitempty"`
}

// NewSpool creates a spool backed by the given directory.
// The directory must already exist.
func NewSpool(dir string) *Spool {
	return &Spool{dir: dir}
}

func (s *Spool) promoteCredit(path string) error {
	if s.promoteCreditStage != nil {
		return s.promoteCreditStage(path)
	}
	return promoteCreditSpoolFile(path)
}

func (s *Spool) remove(path string) error {
	if s.removeFile != nil {
		return s.removeFile(path)
	}
	return os.Remove(path)
}

// SetCreditAcceptanceChecker installs the local acceptance lookup for
// recovering staged batches at startup.
func (s *Spool) SetCreditAcceptanceChecker(accepted func(string) (bool, error)) {
	s.isCreditAccepted = accepted
}

// SetRejectedMessageDeleter installs the cleanup for a queued message row
// whose batch LoadAll rolls back after a crash mid-promotion. The batch
// was never acknowledged, so its rows are rejected submissions, not send
// history.
func (s *Spool) SetRejectedMessageDeleter(deleteRejected func(int64) error) {
	s.deleteRejected = deleteRejected
}

// creditAccepted retries a transient lookup failure (for example a brief
// SQLite read error at startup) before giving up. Returning an error to
// LoadAll's caller is deliberate: skipping the file would strand accepted,
// already-charged mail until the next restart, while the .credit file
// itself stays on disk for recovery on the next attempt.
func (s *Spool) creditAccepted(messageID string) (bool, error) {
	delay := 10 * time.Millisecond
	var lastErr error
	for attempt := range 8 {
		accepted, err := s.isCreditAccepted(messageID)
		if err == nil {
			return accepted, nil
		}
		lastErr = err
		if attempt == 7 {
			break
		}
		time.Sleep(delay)
		delay = min(delay*2, 200*time.Millisecond)
	}
	return false, fmt.Errorf("credit acceptance lookup: %w", lastErr)
}

// beginAttempt removes an entry from automatic restart recovery before SMTP.
// A crash or a lost final reply leaves the body available for operator review.
func (s *Spool) beginAttempt(id int64) (*os.File, error) {
	path := filepath.Join(s.dir, fmt.Sprintf("%d.uncertain", id))
	active := filepath.Join(s.dir, fmt.Sprintf("%d.msg", id))
	file, err := lockSpoolFile(active, syscall.LOCK_EX)
	if os.IsNotExist(err) {
		active = s.creditPath(id)
		file, err = lockSpoolFile(active, syscall.LOCK_EX)
	}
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
	// A provider hold can write the normal spool file after a failed
	// promotion. Both names must be gone before an attempt can proceed.
	if err := os.Remove(s.creditPath(id)); err != nil && !os.IsNotExist(err) {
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
	return s.writeAt(entry, filepath.Join(s.dir, fmt.Sprintf("%d.msg", entry.ID)), "")
}

func (s *Spool) writeAt(entry *QueueEntry, path, creditMessageID string) error {
	se := spoolEntry{
		ID:              entry.ID,
		From:            entry.From,
		To:              entry.To.Email,
		Data:            entry.Data,
		MemberDID:       entry.MemberDID,
		SenderDomain:    entry.SenderDomain,
		Attempts:        entry.Attempts,
		HeldProvider:    entry.HeldProvider,
		CreditMessageID: creditMessageID,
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
	for _, suffix := range []string{".msg", ".uncertain", ".credit"} {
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
	for _, suffix := range []string{".msg", ".uncertain", ".credit"} {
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
	checked := make(map[string]bool)
	changed := false
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		name := de.Name()
		if strings.HasSuffix(name, ".credit.tmp") {
			// A crash while staging left a temporary copy of a recipient
			// body. The queued message row was inserted before staging, so
			// delete it with the file. If the row cannot be deleted, keep
			// the file so the next startup retries instead of orphaning
			// the row for the orphan worker to mark failed forever.
			rowID, err := strconv.ParseInt(strings.TrimSuffix(name, ".credit.tmp"), 10, 64)
			switch {
			case err != nil:
				// Not a staged row name: just discard the temp file.
			case s.deleteRejected == nil:
				log.Printf("spool.credit_tmp_pending: file=%s", name)
				continue
			default:
				if err := s.deleteRejected(rowID); err != nil {
					log.Printf("spool.delete_rejected_message: id=%d error=%v", rowID, err)
					continue
				}
			}
			if err := s.remove(filepath.Join(s.dir, name)); err != nil {
				log.Printf("spool.discard_credit_tmp: file=%s error=%v", name, err)
			} else {
				changed = true
			}
			continue
		}
		if !strings.HasSuffix(name, ".uncertain") {
			continue
		}
		log.Printf("spool.review_required: file=%s", name)
	}
	for _, de := range entries {
		staged := strings.HasSuffix(de.Name(), ".credit")
		if de.IsDir() || (!staged && !strings.HasSuffix(de.Name(), ".msg")) {
			continue
		}
		base := strings.TrimSuffix(strings.TrimSuffix(de.Name(), ".msg"), ".credit")
		if staged {
			if _, err := os.Stat(filepath.Join(s.dir, base+".msg")); !os.IsNotExist(err) {
				continue
			}
		}
		// A crash while restoring a retry can leave both names. Never send
		// while the durable record still says the outcome needs review.
		held := filepath.Join(s.dir, base+".uncertain")
		if _, err := os.Stat(held); !os.IsNotExist(err) {
			continue
		}

		path := filepath.Join(s.dir, de.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			if staged {
				// A .credit file holds accepted mail (charged or
				// uncharged). Skipping it would strand that mail
				// until the next restart, so fail closed instead.
				return nil, fmt.Errorf("read credit spool file %s: %w", de.Name(), err)
			}
			log.Printf("spool.load: skip %s: read error: %v", de.Name(), err)
			continue
		}

		var se spoolEntry
		if err := json.Unmarshal(data, &se); err != nil {
			log.Printf("spool.load: skip %s: corrupt: %v", de.Name(), err)
			continue
		}

		if staged {
			if s.isCreditAccepted == nil || se.CreditMessageID == "" || path != s.creditPath(se.ID) {
				log.Printf("spool.load: credit acceptance unavailable for %s", de.Name())
				continue
			}
			accepted, known := checked[se.CreditMessageID]
			if !known {
				accepted, err = s.creditAccepted(se.CreditMessageID)
				if err != nil {
					return nil, fmt.Errorf("load credit acceptance for %s: %w", de.Name(), err)
				}
				checked[se.CreditMessageID] = accepted
			}
			if !accepted {
				// The reservation never committed, so the queued row is
				// a rejected submission, not send history. Delete it with
				// the file: leaving the row lets the orphan worker mark it
				// failed, which PurgeOldMessages keeps forever. If the row
				// cannot be deleted, keep the .credit file so the next
				// startup retries instead of orphaning the row now.
				if s.deleteRejected != nil {
					if err := s.deleteRejected(se.ID); err != nil {
						log.Printf("spool.delete_rejected_message: id=%d error=%v", se.ID, err)
						continue
					}
				}
				if err := s.remove(path); err != nil {
					log.Printf("spool.discard_credit_stage: file=%s error=%v", de.Name(), err)
				} else {
					changed = true
				}
				continue
			}
			if err := s.promoteCredit(path); err != nil {
				log.Printf("spool.promote_credit_stage: file=%s error=%v", de.Name(), err)
			} else {
				changed = true
			}
		}
		result = append(result, queueEntryFromSpool(se))
	}
	if changed {
		if err := s.syncDir(); err != nil {
			log.Printf("spool.sync_credit_stage: error=%v", err)
		}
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
// record. Returns the zero time when the field is empty so older spool
// files without the field load as zero-time and are immediately eligible
// for delivery. A corrupt timestamp is logged and treated as zero rather
// than failing LoadAll, so a bad timestamp does not orphan
// otherwise-recoverable messages.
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
