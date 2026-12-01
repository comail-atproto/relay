// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// RelayEventDomainVerified is the relay_events action_name recorded when a
// member domain crosses into the verified state. It is relay-local (not an
// Osprey action) and surfaces publicly as WebhookEventDomainVerified.
const RelayEventDomainVerified = "domain_verified"

// domainVerifiedRaw is the audit payload stored on the relay_events row. It
// deliberately repeats nothing: the DID and domain already live in their own
// columns, and no key material, API key or contact address is recorded.
const domainVerifiedRaw = `{"source":"enrollment"}`

// recordDomainVerifiedTx writes the pull-side relay_events row for a domain
// verification and, when wired, the push-side webhook outbox rows, all inside
// the caller's enrollment transaction.
//
// relay_events.kafka_offset is NOT NULL UNIQUE because it is the Kafka
// consumer's dedup key. Relay-local rows take the next free negative offset
// so they can never collide with a real Kafka offset (always >= 0) and never
// move LastKafkaOffset. The caller's transaction already holds the SQLite
// write lock (it has inserted member_domains), so the MIN()-1 read cannot
// race another writer.
func (s *Store) recordDomainVerifiedTx(ctx context.Context, tx *sql.Tx, did, domain string) error {
	return s.recordDomainVerifiedAt(ctx, tx, did, domain, time.Now().UTC().Truncate(time.Second))
}

func (s *Store) recordDomainVerifiedAt(ctx context.Context, tx *sql.Tx, did, domain string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC().Truncate(time.Second)
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO relay_events (
			action_id, kafka_offset, ingested_at, event_timestamp,
			action_name, event_type, sender_did, sender_domain, raw
		) VALUES (0, (SELECT MIN(0, COALESCE(MIN(kafka_offset), 0)) - 1 FROM relay_events), ?, ?, ?, ?, ?, ?, ?)`,
		formatTime(now), formatTime(now),
		RelayEventDomainVerified, RelayEventDomainVerified, did, domain, domainVerifiedRaw,
	)
	if err != nil {
		return fmt.Errorf("record domain verified event: %w", err)
	}
	eventID, err := res.LastInsertId()
	if err != nil {
		return fmt.Errorf("domain verified event id: %w", err)
	}

	notifier, ok := s.memberStateNotifier.(DomainVerificationNotifier)
	if !ok {
		return nil
	}
	if err := notifier.NotifyDomainVerified(ctx, tx, DomainVerifiedTransition{
		MemberDID:  did,
		Domain:     domain,
		EventID:    eventID,
		VerifiedAt: now,
	}); err != nil {
		return fmt.Errorf("%w: domain verified: %w", ErrMemberStateNotification, err)
	}
	return nil
}
