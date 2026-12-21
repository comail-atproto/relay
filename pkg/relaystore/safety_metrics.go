// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

type SendingSafetyBlock struct {
	Reason string
	Since  time.Time
}

type SendingSafetyMember struct {
	AccountClass string
	Blocks       []SendingSafetyBlock

	latestActivation int64
}

type SendingSafetyCount struct {
	Group, State string
	Count        int64
	Oldest       time.Time
}

type SendingSafetyState struct {
	Members                 map[string]*SendingSafetyMember
	PausedDomains           []SendingSafetyBlock
	InboxSenders            map[string][]SendingSafetyBlock
	InboxUnregisteredBlocks [][]SendingSafetyBlock
	InboxDomainPause        time.Time
	Counts                  []SendingSafetyCount
}

// ReadSendingSafetyState reads current account ownership and Relay safety
// state. Member identities stay inside the collector for deduplication.
func (s *Store) ReadSendingSafetyState(ctx context.Context) (SendingSafetyState, error) {
	accounts, closeAccounts, err := s.accountSnapshot(ctx)
	if err != nil {
		return SendingSafetyState{}, err
	}
	defer closeAccounts()

	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return SendingSafetyState{}, err
	}
	defer tx.Rollback()

	state, err := readSafetyMembers(ctx, accounts, tx)
	if err != nil {
		return SendingSafetyState{}, err
	}
	if err := s.readSafetyHolds(ctx, tx, &state); err != nil {
		return SendingSafetyState{}, err
	}
	state.Counts, err = readSafetyCounts(ctx, tx)
	return state, err
}

func readSafetyMembers(ctx context.Context, accounts, mail sqlReader) (SendingSafetyState, error) {
	// Read Accounts first so an acknowledged activation cannot be paired with an older Relay hold.
	memberRows, err := accounts.QueryContext(ctx, `WITH status_transitions AS (
		SELECT did, current_status, MAX(id) AS id FROM account_effects
		WHERE kind = 'member.status' AND current_status <> 'active' AND previous_status <> current_status
		GROUP BY did, current_status
	) SELECT m.did, m.status, m.account_class, `+memberDeletionCondition+`,
		COALESCE(NULLIF(m.deletion_requested_at,''),NULLIF(m.deletion_cleanup_started_at,''),''),
		e.occurred_at,
		COALESCE((SELECT MAX(id) FROM account_effects WHERE did=m.did AND `+accountActivationEffect+`),0),
		COALESCE(d.domain,''), COALESCE(d.ownership_id,'')
	FROM members m LEFT JOIN status_transitions t ON t.did=m.did AND t.current_status=m.status
	LEFT JOIN account_effects e ON e.id=t.id
	LEFT JOIN member_domains d ON d.did=m.did AND d.deletion_operation_id=''`)
	if err != nil {
		return SendingSafetyState{}, err
	}
	defer memberRows.Close()

	type domainPause struct {
		DID, Ownership string
		Block          SendingSafetyBlock
	}
	pauses := make(map[string]domainPause)
	rows, err := mail.QueryContext(ctx, `SELECT domain, member_did, ownership_id, paused_at, pause_reason
		FROM domain_mail_state WHERE paused_at <> ''`)
	if err != nil {
		return SendingSafetyState{}, err
	}
	for rows.Next() {
		var domain, stamp, reason string
		var pause domainPause
		if err := rows.Scan(&domain, &pause.DID, &pause.Ownership, &stamp, &reason); err != nil {
			rows.Close()
			return SendingSafetyState{}, err
		}
		pause.Block = SendingSafetyBlock{domainPauseReason(reason), parseTime(stamp)}
		pauses[domain] = pause
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return SendingSafetyState{}, err
	}
	statusTransitions, err := readAppliedSafetyStatusTransitions(ctx, mail)
	if err != nil {
		return SendingSafetyState{}, err
	}

	state := SendingSafetyState{Members: make(map[string]*SendingSafetyMember)}
	type domainCounts struct {
		owned, paused int
		lastPause     time.Time
	}
	domains := make(map[string]domainCounts)
	for memberRows.Next() {
		var did, status, class, deletionSince, domain, ownership string
		var pendingSince sql.NullString
		var activation int64
		var deleting bool
		if err := memberRows.Scan(&did, &status, &class, &deleting, &deletionSince, &pendingSince, &activation, &domain, &ownership); err != nil {
			return SendingSafetyState{}, err
		}
		if state.Members[did] == nil {
			member := &SendingSafetyMember{AccountClass: class, latestActivation: activation}
			var statusSince time.Time
			if pendingSince.Valid {
				statusSince = parseTime(pendingSince.String)
			} else if applied := statusTransitions[did]; applied.status == status {
				statusSince = applied.since
			}
			switch status {
			case StatusActive:
			case StatusSuspended, StatusPending, StatusEmailUnverified, StatusNoDomain:
				member.Blocks = append(member.Blocks, SendingSafetyBlock{status, statusSince})
			default:
				member.Blocks = append(member.Blocks, SendingSafetyBlock{"account_inactive", statusSince})
			}
			if deleting {
				member.Blocks = append(member.Blocks, SendingSafetyBlock{"deletion_pending", parseTime(deletionSince)})
			}
			state.Members[did] = member
		}
		if domain != "" {
			count := domains[did]
			count.owned++
			if pause, ok := pauses[domain]; ok && pause.DID == did && pause.Ownership == ownership {
				state.PausedDomains = append(state.PausedDomains, pause.Block)
				count.paused++
				if count.lastPause.Before(pause.Block.Since) {
					count.lastPause = pause.Block.Since
				}
			}
			domains[did] = count
		}
	}
	if err := memberRows.Err(); err != nil {
		return SendingSafetyState{}, err
	}
	for did, member := range state.Members {
		count := domains[did]
		if count.owned == 0 && len(member.Blocks) == 0 {
			member.Blocks = append(member.Blocks, SendingSafetyBlock{Reason: "no_domain"})
		}
		if count.owned > 0 && count.owned == count.paused {
			member.Blocks = append(member.Blocks, SendingSafetyBlock{"all_domains_paused", count.lastPause})
		}
	}
	return state, nil
}

type safetyStatusTransition struct {
	status string
	since  time.Time
}

func readAppliedSafetyStatusTransitions(ctx context.Context, mail sqlReader) (map[string]safetyStatusTransition, error) {
	rows, err := mail.QueryContext(ctx, `SELECT member_did, account_status, account_status_changed_at
		FROM member_mail_state WHERE account_status NOT IN ('','active')
		AND account_status_checked_effect_id=last_account_effect_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	transitions := make(map[string]safetyStatusTransition)
	for rows.Next() {
		var did, status, stamp string
		if err := rows.Scan(&did, &status, &stamp); err != nil {
			return nil, err
		}
		transitions[did] = safetyStatusTransition{status, parseTime(stamp)}
	}
	return transitions, rows.Err()
}

func domainPauseReason(reason string) string {
	switch {
	case strings.HasPrefix(reason, "auto-pause: bounce rate "):
		return "bounce_rate"
	case strings.HasPrefix(reason, "auto-pause: complaint rate "):
		return "complaint_rate"
	default:
		return "other"
	}
}

func inboxAccountBlocks(member *SendingSafetyMember, storedSuspension bool) []SendingSafetyBlock {
	var blocks []SendingSafetyBlock
	if member != nil {
		for _, block := range member.Blocks {
			switch block.Reason {
			case StatusSuspended:
				storedSuspension = false
				fallthrough
			case "deletion_pending", "account_inactive":
				blocks = append(blocks, block)
			}
		}
	}
	if storedSuspension {
		blocks = append(blocks, SendingSafetyBlock{Reason: StatusSuspended})
	}
	return blocks
}

func (s *Store) readSafetyHolds(ctx context.Context, tx *sql.Tx, state *SendingSafetyState) error {
	state.InboxSenders = make(map[string][]SendingSafetyBlock)
	if s.InboxDeliverySendersEnabled() {
		rows, err := tx.QueryContext(ctx, `SELECT did, inbox_suspended FROM delivery_senders WHERE inbox_first_seen <> ''`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var did, suspended string
			if err := rows.Scan(&did, &suspended); err != nil {
				rows.Close()
				return err
			}
			state.InboxSenders[did] = inboxAccountBlocks(state.Members[did], suspended != "")
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT h.member_did, h.source, COALESCE(NULLIF(h.started_at, ''), h.held_at), COALESCE(m.last_account_effect_id,0)
		FROM member_mail_holds h LEFT JOIN member_mail_state m ON m.member_did=h.member_did
		UNION ALL
		SELECT actor_did, 'inbox_pause', changed_at, 0 FROM inbox_sending_pauses WHERE paused = 1`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var did, source, stamp string
		var lastEffect int64
		if err := rows.Scan(&did, &source, &stamp, &lastEffect); err != nil {
			return err
		}
		since := parseTime(stamp)
		if source == "inbox_pause" {
			pause := SendingSafetyBlock{"inbox_pause", since}
			if did == "" {
				state.InboxDomainPause = since
			} else if blocks, ok := state.InboxSenders[did]; ok {
				state.InboxSenders[did] = append(blocks, pause)
			} else {
				blocks := append(inboxAccountBlocks(state.Members[did], false), pause)
				state.InboxUnregisteredBlocks = append(state.InboxUnregisteredBlocks, blocks)
			}
			continue
		}
		var reason string
		switch source {
		case MailHoldBounce:
			reason = "bounce_hold"
		case MailHoldSentinel:
			reason = "sentinel_hold"
		default:
			continue
		}
		if member := state.Members[did]; member != nil && member.latestActivation <= lastEffect {
			member.Blocks = append(member.Blocks, SendingSafetyBlock{reason, since})
		}
		// Inbox delivery checks the stored hold until Relay applies the activation.
		if blocks, ok := state.InboxSenders[did]; ok {
			state.InboxSenders[did] = append(blocks, SendingSafetyBlock{reason, since})
		}
	}
	return rows.Err()
}

func readSafetyCounts(ctx context.Context, tx *sql.Tx) ([]SendingSafetyCount, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT 'profiles', tier, COUNT(*), '' FROM sentinel_profiles WHERE tier IN ('orange','red') GROUP BY tier
		UNION ALL
		SELECT 'alerts', alert_tier, COUNT(*), MIN(created_at) FROM sentinel_alerts
		  WHERE resolved_at = '' AND alert_tier IN ('orange','red') GROUP BY alert_tier
		UNION ALL
		SELECT 'notifications',
		  CASE WHEN dead_letter = 1 THEN 'dead_letter' WHEN attempts > 0 THEN 'retry' ELSE 'pending' END,
		  COUNT(*), '' FROM pending_notifications GROUP BY 2
		UNION ALL
		SELECT 'outbound', CASE WHEN dead_at <> '' THEN 'dead_letter' ELSE 'pending' END,
		  COUNT(*), '' FROM webhook_deliveries WHERE succeeded_at = '' GROUP BY 2
		UNION ALL
		SELECT 'inbound', 'dead_letter', COUNT(*), '' FROM inbound_webhook_deliveries WHERE status = 'dead_letter'`)
	if err != nil {
		return nil, fmt.Errorf("count stored safety state: %w", err)
	}
	defer rows.Close()
	var counts []SendingSafetyCount
	for rows.Next() {
		var count SendingSafetyCount
		var oldest sql.NullString
		if err := rows.Scan(&count.Group, &count.State, &count.Count, &oldest); err != nil {
			return nil, err
		}
		count.Oldest = parseTime(oldest.String)
		counts = append(counts, count)
	}
	return counts, rows.Err()
}
