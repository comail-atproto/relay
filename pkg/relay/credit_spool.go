// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func (s *Spool) creditPath(id int64) string {
	return filepath.Join(s.dir, fmt.Sprintf("%d.credit", id))
}

func (s *Spool) stageCreditEntry(entry *QueueEntry, messageID string) error {
	return s.writeAt(entry, s.creditPath(entry.ID), messageID)
}

func promoteCreditSpoolFile(path string) error {
	active := strings.TrimSuffix(path, ".credit") + ".msg"
	if _, err := os.Stat(active); err == nil {
		return os.Remove(path)
	} else if !os.IsNotExist(err) {
		return err
	}
	return os.Rename(path, active)
}

// EnqueueCreditBatch stages every recipient durably before committing the
// batch's credit reservation. Once SQLite accepts the batch, it publishes the
// whole batch. The check callback runs before any spool file is written so an
// unfunded or budget-unavailable submission fails without message copies on
// disk; the reserve callback stays authoritative after staging.
//
// SQLite is the single acceptance point. A charged batch commits its
// credit_usage row; a batch whose payer left the enforced cohort commits a
// credit_accepted_batches row instead, with no settlement row. In both cases
// every .credit file is already durable before that commit, so restart
// recovery can trust any leftover .credit file and promote it. Promotion
// after the commit is best effort: a crash or rename failure leaves .credit
// files that LoadAll promotes on the next start.
//
// Rollback note: after the acceptance commit, any .credit files left by a
// crash before promotion are the only copies of accepted mail. LoadAll
// recovers accepted ones at startup. Before starting an older build, set
// creditBilling.enforce to false, let pending credit_usage settlements flush,
// drain the spool with this build until no .credit files remain, and remove
// the creditBilling config block (older builds parse config with
// DisallowUnknownFields). Older builds ignore .credit files, so reverting
// with any present would lose accepted mail.
func (q *Queue) EnqueueCreditBatch(entries []*QueueEntry, messageID string, check func() error, reserve func() (bool, error)) error {
	q.mu.Lock()
	if !q.hasCapacityLocked(len(entries)) {
		q.mu.Unlock()
		return fmt.Errorf("%w (%d messages)", ErrQueueFull, q.maxSize)
	}
	q.admitting += len(entries)
	q.mu.Unlock()
	committed := false
	defer func() {
		q.mu.Lock()
		q.admitting -= len(entries)
		if committed {
			q.entries = append(q.entries, entries...)
			q.updateDepthLocked()
		}
		q.mu.Unlock()
		if committed {
			select {
			case q.notify <- struct{}{}:
			default:
			}
		}
	}()

	if q.spool != nil && q.spool.isCreditAccepted == nil {
		// LoadAll could not tell an accepted .credit file from an
		// interrupted one after a restart, so refuse to stage any.
		return fmt.Errorf("credit acceptance checker not configured")
	}
	if check != nil {
		if err := check(); err != nil {
			return err
		}
	}

	staged := 0
	defer func() {
		if committed || q.spool == nil {
			return
		}
		// Acceptance did not commit: the staged .credit files must not
		// survive. Remove them (and any partial .tmp) before syncing, so
		// a later LoadAll cannot mistake them for accepted mail.
		for _, entry := range entries[:staged] {
			for _, path := range []string{q.spool.creditPath(entry.ID), q.spool.creditPath(entry.ID) + ".tmp"} {
				if err := q.spool.remove(path); err != nil && !os.IsNotExist(err) {
					log.Printf("spool.discard_credit_stage: id=%d error=%v", entry.ID, err)
				}
			}
		}
		if staged > 0 {
			if err := q.spool.syncDir(); err != nil {
				log.Printf("spool.sync_credit_rollback: error=%v", err)
			}
		}
	}()

	now := time.Now()
	for _, entry := range entries {
		entry.NextRetry = now
		if q.undoSendWindow > 0 && entry.HoldUntil.IsZero() {
			entry.HoldUntil = now.Add(q.undoSendWindow)
		}
		if q.spool != nil {
			staged++
			if err := q.spool.stageCreditEntry(entry, messageID); err != nil {
				return fmt.Errorf("stage credit spool entry: %w", err)
			}
		}
	}
	if q.spool != nil {
		// Every .credit file must be durable before SQLite commits
		// acceptance: after that commit restart recovery promotes the
		// remaining files rather than rolling them back.
		if err := q.spool.syncDir(); err != nil {
			return fmt.Errorf("sync credit spool stage: %w", err)
		}
	}
	if _, err := reserve(); err != nil {
		return err
	}
	committed = true

	// Acceptance is durable. Promote best effort; LoadAll recovers any
	// accepted .credit file left by a rename or sync failure.
	if q.spool != nil {
		for _, entry := range entries {
			if err := q.spool.promoteCredit(q.spool.creditPath(entry.ID)); err != nil {
				log.Printf("spool.promote_credit_stage: id=%d error=%v", entry.ID, err)
			}
		}
		if err := q.spool.syncDir(); err != nil {
			log.Printf("spool.sync_credit_stage: error=%v", err)
		}
	}
	return nil
}
