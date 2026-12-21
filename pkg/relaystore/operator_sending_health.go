// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type SendingActivity struct {
	Accepted, Bounced, Complained int64
	LastAt                        time.Time
	LastOutcome, LastReason       string
}

// GetSendingActivity counts recent confirmed acceptances and reads the newest
// recorded acceptance or rejection, without returning addresses or payloads.
func (s *Store) GetSendingActivity(ctx context.Context, did, domain string, since time.Time) (SendingActivity, error) {
	var activity SendingActivity
	const fromDomain = " AND LOWER(substr(from_addr, instr(from_addr, '@') + 1)) = ?"
	// A failed row without an SMTP reply may have failed before queueing.
	const confirmedAcceptance = ` AND (status <> ? OR smtp_code <> 0)`
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(status = ?), 0)
		FROM messages WHERE member_did = ? AND created_at >= ?`+fromDomain+confirmedAcceptance+excludeAutomatedSends,
		MsgBounced, did, formatTime(since), domain, MsgFailed).Scan(&activity.Accepted, &activity.Bounced)
	if err != nil {
		return activity, fmt.Errorf("count sending activity: %w", err)
	}
	activity.Complained, err = s.GetComplaintCountForDomain(ctx, did, domain, since)
	if err != nil {
		return activity, err
	}
	var last string
	if err := s.db.QueryRowContext(ctx, `SELECT created_at FROM messages WHERE member_did = ?`+fromDomain+confirmedAcceptance+excludeAutomatedSends+
		` ORDER BY created_at DESC LIMIT 1`, did, domain, MsgFailed).Scan(&last); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return activity, err
	}
	if last != "" {
		activity.LastAt, activity.LastOutcome = parseTime(last), "accepted"
	}
	var rejectedAt, reason string
	err = s.db.QueryRowContext(ctx, `SELECT event_timestamp, reject_reason FROM relay_events
		WHERE sender_did = ? AND sender_domain = ? AND action_name = 'relay_rejected'
		ORDER BY event_timestamp DESC, id DESC LIMIT 1`, did, domain).Scan(&rejectedAt, &reason)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return activity, err
	}
	// Both sources record whole seconds. Show the rejection when their
	// timestamps tie so an acceptance does not hide the rejection reason.
	if at := parseTime(rejectedAt); !at.IsZero() && !at.Before(activity.LastAt) {
		activity.LastAt, activity.LastOutcome, activity.LastReason = at, "rejected", reason
	}
	return activity, nil
}

type HealthNotification struct {
	Event, Status string
	At            time.Time
}

// DomainHealthNotifications summarizes deliveries for the latest recorded event
// of each domain safety notification type. It exposes no endpoint secrets.
func (s *Store) DomainHealthNotifications(ctx context.Context, did, domain string, pausedAt time.Time) ([]HealthNotification, error) {
	endpoints, err := s.ListWebhookEndpointsForOutbox(ctx, did)
	if err != nil {
		return nil, err
	}
	var notifications []HealthNotification
	for _, event := range []string{WebhookEventDomainPaused, WebhookEventDomainUnpaused, WebhookEventSubmissionRejected, WebhookEventSubmissionThrottled} {
		notification := HealthNotification{Event: event, Status: "no_matching_endpoint"}
		for _, endpoint := range endpoints {
			if endpoint.Active == WebhookEndpointActive && FilterMatches(endpoint.EventFilter, event) {
				notification.Status = "not_recorded"
				break
			}
		}
		from := time.Time{}
		if event == WebhookEventDomainPaused {
			from = pausedAt
		}
		var pending, succeeded, dead string
		// Endpoints share an idempotency key. Order events by their first row,
		// using insertion order when multiple events start in the same second.
		err := s.db.QueryRowContext(ctx, `SELECT
			MAX(CASE WHEN succeeded_at = '' AND dead_at = '' THEN created_at ELSE '' END),
			MAX(succeeded_at), MAX(CASE WHEN succeeded_at = '' THEN dead_at ELSE '' END)
			FROM webhook_deliveries
			WHERE member_did = ? AND event_type = ? AND created_at >= ?
			AND json_extract(CASE WHEN json_valid(payload) THEN CAST(payload AS TEXT) ELSE '{}' END, '$.memberDomain') = ?
			GROUP BY idempotency_key, CASE WHEN idempotency_key = '' THEN id END
			ORDER BY MIN(created_at) DESC, MIN(rowid) DESC LIMIT 1`, did, event, formatTime(from), domain).Scan(&pending, &succeeded, &dead)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if err == nil {
			switch {
			case dead != "":
				notification.Status, notification.At = "failed", parseTime(dead)
			case pending != "":
				notification.Status, notification.At = "enqueued", parseTime(pending)
			default:
				notification.Status, notification.At = "delivered", parseTime(succeeded)
			}
		}
		notifications = append(notifications, notification)
	}
	return notifications, nil
}

type PausedSendingDomain struct {
	DID, Domain string
	PausedAt    time.Time
}

type PausedSendingDomainsPage struct {
	Domains []PausedSendingDomain
	Next    string
}

// ListPausedSendingDomains lists documented pauses for current enrollments.
func (s *Store) ListPausedSendingDomains(ctx context.Context, after string) (PausedSendingDomainsPage, error) {
	const limit = 50
	var page PausedSendingDomainsPage
	accounts, closeAccounts, err := s.accountSnapshot(ctx)
	if err != nil {
		return page, err
	}
	defer closeAccounts()
	rows, err := s.db.QueryContext(ctx, `SELECT domain, member_did, ownership_id, paused_at
		FROM domain_mail_state WHERE domain > ? AND paused_at <> '' ORDER BY domain`, after)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	for rows.Next() {
		var row PausedSendingDomain
		var ownershipID, pausedAt string
		if err := rows.Scan(&row.Domain, &row.DID, &ownershipID, &pausedAt); err != nil {
			return page, err
		}
		var owned bool
		if err := accounts.QueryRowContext(ctx, `SELECT EXISTS (
			SELECT 1 FROM member_domains WHERE did = ? AND domain = ? AND ownership_id = ?
			AND deletion_operation_id = '')`, row.DID, row.Domain, ownershipID).Scan(&owned); err != nil {
			return page, err
		}
		if !owned {
			continue
		}
		if len(page.Domains) == limit {
			page.Next = page.Domains[limit-1].Domain
			break
		}
		row.PausedAt = parseTime(pausedAt)
		page.Domains = append(page.Domains, row)
	}
	return page, rows.Err()
}
