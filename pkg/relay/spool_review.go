// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var (
	ErrDeliveryReviewChanged     = errors.New("delivery review changed; refresh the list before deciding")
	ErrDeliveryInProgress        = errors.New("delivery is being sent or reviewed; try again after it finishes")
	ErrDeliveryReviewConflict    = errors.New("delivery review conflicts with another queue entry")
	ErrDeliveryReviewUnavailable = errors.New("delivery review is not configured")
	ErrDeliveryReviewAction      = errors.New("invalid delivery review action")
	ErrDeliveryReviewQueueFull   = errors.New("delivery queue is full")
)

// DeliveryReviewEntry exposes spool metadata, never the body or addresses.
type DeliveryReviewEntry struct {
	MessageID  string    `json:"messageId,omitempty"`
	Version    string    `json:"version"`
	ID         int64     `json:"id"`
	Bytes      int64     `json:"bytes"`
	ModifiedAt time.Time `json:"modifiedAt"`
}

func lockSpoolFile(path string, mode int) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), mode|syscall.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrDeliveryInProgress
		}
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, err
	}
	current, err := os.Stat(path)
	if err != nil {
		file.Close()
		return nil, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(opened, current) {
		file.Close()
		return nil, ErrDeliveryReviewConflict
	}
	return file, nil
}

func (s *Spool) reviewEntries() ([]DeliveryReviewEntry, error) {
	files, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	entries := make([]DeliveryReviewEntry, 0)
	for _, item := range files {
		if item.IsDir() || !strings.HasSuffix(item.Name(), ".uncertain") {
			continue
		}
		id, err := strconv.ParseInt(strings.TrimSuffix(item.Name(), ".uncertain"), 10, 64)
		if err != nil || strconv.FormatInt(id, 10)+".uncertain" != item.Name() {
			return nil, fmt.Errorf("invalid review filename")
		}
		file, err := lockSpoolFile(filepath.Join(s.dir, item.Name()), syscall.LOCK_SH)
		if errors.Is(err, ErrDeliveryInProgress) || os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		info, err := file.Stat()
		file.Close()
		if err != nil {
			return nil, err
		}
		entries = append(entries, DeliveryReviewEntry{Version: deliveryReviewVersion(info), ID: id, Bytes: info.Size(), ModifiedAt: info.ModTime().UTC()})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	return entries, nil
}

func readReviewEntry(file *os.File, id int64) (*QueueEntry, error) {
	var saved spoolEntry
	decoder := json.NewDecoder(file)
	if err := decoder.Decode(&saved); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, ErrDeliveryReviewConflict
	}
	if saved.ID != id {
		return nil, ErrDeliveryReviewConflict
	}
	return queueEntryFromSpool(saved), nil
}

func (q *Queue) ListDeliveryReview() ([]DeliveryReviewEntry, error) {
	if q.spool == nil {
		return nil, ErrDeliveryReviewUnavailable
	}
	entries, err := q.spool.reviewEntries()
	if err != nil {
		return nil, err
	}
	result := make([]DeliveryReviewEntry, 0, len(entries))
	for _, metadata := range entries {
		file, err := lockSpoolFile(filepath.Join(q.spool.dir, fmt.Sprintf("%d.uncertain", metadata.ID)), syscall.LOCK_SH)
		if errors.Is(err, ErrDeliveryInProgress) || os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		info, err := file.Stat()
		if err != nil {
			file.Close()
			return nil, err
		}
		metadata.Version = deliveryReviewVersion(info)
		metadata.Bytes = info.Size()
		metadata.ModifiedAt = info.ModTime().UTC()
		entry, readErr := readReviewEntry(file, metadata.ID)
		file.Close()
		if readErr == nil {
			if message, err := mail.ReadMessage(bytes.NewReader(entry.Data)); err == nil {
				id := strings.TrimSpace(message.Header.Get("Message-ID"))
				if len(id) <= 512 && !strings.ContainsAny(id, "\r\n\x00") {
					metadata.MessageID = id
				}
			}
		}
		result = append(result, metadata)
	}
	return result, nil
}

// ResolveDeliveryReview handles one deliberate operator decision. before runs
// while the file is locked, before any body is removed or eligible to send.
// Requeued mail still passes the normal sender authorization on release.
func (q *Queue) ResolveDeliveryReview(id int64, version, action string, before func(*QueueEntry) error) error {
	if action != "requeue" && action != "discard" {
		return ErrDeliveryReviewAction
	}
	if q.spool == nil {
		return ErrDeliveryReviewUnavailable
	}
	file, err := lockSpoolFile(filepath.Join(q.spool.dir, fmt.Sprintf("%d.uncertain", id)), syscall.LOCK_EX)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if version == "" || version != deliveryReviewVersion(info) {
		return ErrDeliveryReviewChanged
	}
	entry, err := readReviewEntry(file, id)
	if err != nil {
		return err
	}
	// An interrupted retry can leave both names. Do not overwrite a different
	// message, or reset attempts already written by the known retry result.
	active, err := os.Open(filepath.Join(q.spool.dir, fmt.Sprintf("%d.msg", id)))
	if err == nil {
		retry, readErr := readReviewEntry(active, id)
		active.Close()
		if readErr != nil {
			return readErr
		}
		if retry.MemberDID != entry.MemberDID || retry.From != entry.From || retry.To.Email != entry.To.Email || retry.SenderDomain != entry.SenderDomain || !bytes.Equal(retry.Data, entry.Data) || !retry.ScheduledFor.Equal(entry.ScheduledFor) || !retry.HoldUntil.Equal(entry.HoldUntil) {
			return ErrDeliveryReviewConflict
		}
		if retry.Attempts > entry.Attempts {
			entry = retry
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, pending := range q.entries {
		if pending.ID == id {
			return ErrDeliveryReviewConflict
		}
	}
	if action == "requeue" && q.maxSize > 0 && len(q.entries) >= q.maxSize {
		return ErrDeliveryReviewQueueFull
	}
	if before != nil {
		if err := before(entry); err != nil {
			return err
		}
	}
	if action == "discard" {
		return q.spool.Remove(id)
	}
	entry.NextRetry = time.Now()
	return q.requeueLocked(entry)
}

// Keep ownership even if only the final directory sync fails after the retry
// file became eligible. A marker still present means the body stays for review.
func (q *Queue) requeueLocked(entry *QueueEntry) error {
	previous := len(q.entries)
	q.entries = append(q.entries, entry)
	var err error
	if q.spool != nil {
		err = q.spool.requeue(entry)
		if err != nil && q.spool.reviewHeld(entry.ID) {
			q.entries = q.entries[:previous]
		}
	}
	if q.metrics != nil {
		q.metrics.DeliveryQueueDepth.Set(float64(len(q.entries)))
	}
	if len(q.entries) > previous {
		select {
		case q.notify <- struct{}{}:
		default:
		}
	}
	return err
}

func (q *Queue) requeueKnownFailure(entry *QueueEntry) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.requeueLocked(entry)
}

func deliveryReviewVersion(info os.FileInfo) string {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	digest := sha256.Sum256([]byte(fmt.Sprintf("%d:%d:%d:%d", stat.Dev, stat.Ino, info.ModTime().UnixNano(), info.Size())))
	return fmt.Sprintf("%x", digest)
}

func (q *Queue) restoreDeliveryReviewResults() {
	if q.onDelivery == nil || q.spool == nil {
		return
	}
	entries, err := q.spool.reviewEntries()
	if err != nil {
		return // The scan-success metric alerts on unreadable state.
	}
	for _, metadata := range entries {
		file, err := lockSpoolFile(filepath.Join(q.spool.dir, fmt.Sprintf("%d.uncertain", metadata.ID)), syscall.LOCK_SH)
		if err != nil {
			continue
		}
		entry, err := readReviewEntry(file, metadata.ID)
		if err == nil {
			q.onDelivery(DeliveryResult{EntryID: entry.ID, MemberDID: entry.MemberDID, Recipient: entry.To.Email, Status: DeliveryStatusUncertain, Error: "delivery interrupted; receiver acceptance is unknown"})
		}
		file.Close()
	}
}
