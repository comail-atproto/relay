// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// OperatorAction records an admin mutation. CreatedAt uses the stored
// formatTime layout; audit rows are append-only.
type OperatorAction struct {
	ID          int64
	Actor       string // authenticated operator: DID / login / "machine" / "unknown"
	ActorSource string // atproto | tailscale | bearer
	Action      string // short verb, e.g. "warming_override.set"
	Target      string // affected entity: DID / domain / recipient
	Detail      string // human note (e.g. the operator-supplied reason)
	CreatedAt   string
}

// RecordOperatorAction appends an audit row attributing an admin mutation to the
// authenticated operator. actor should come from the request identity
// verified by the server, never a client-supplied field; an empty actor is
// stored as "unknown" so a row is never silently unattributed.
func (s *Store) RecordOperatorAction(ctx context.Context, actor, actorSource, action, target, detail string) error {
	if action == "" {
		return fmt.Errorf("record operator action: action required")
	}
	if actor == "" {
		actor = "unknown"
	}
	return recordOperatorAction(ctx, s.db, actor, actorSource, action, target, detail, formatTime(time.Now().UTC()))
}

type operatorAuditWriter interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func recordOperatorAction(ctx context.Context, writer operatorAuditWriter, actor, actorSource, action, target, detail, timestamp string) error {
	if _, err := writer.ExecContext(ctx,
		`INSERT INTO operator_action_audit (actor, actor_source, action, target, detail, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		actor, actorSource, action, target, detail, timestamp,
	); err != nil {
		return fmt.Errorf("insert operator action audit: %w", err)
	}
	return nil
}

// ListOperatorActions returns recent audit rows, newest first.
// Limits outside 1..500 default to 200.
func (s *Store) ListOperatorActions(ctx context.Context, limit int) ([]OperatorAction, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, actor, actor_source, action, target, detail, created_at
		 FROM operator_action_audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("query operator actions: %w", err)
	}
	defer rows.Close()
	var out []OperatorAction
	for rows.Next() {
		var a OperatorAction
		if err := rows.Scan(&a.ID, &a.Actor, &a.ActorSource, &a.Action, &a.Target, &a.Detail, &a.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan operator action: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// OperatorActionFilter selects audit rows using an id DESC cursor.
// BeforeID excludes that row and newer rows so concurrent inserts do not
// shift later pages. Empty filter fields impose no constraint; dates are
// compared using the stored formatTime layout.
type OperatorActionFilter struct {
	Actor    string    // substring match (LIKE)
	Action   string    // substring match (LIKE)
	Source   string    // exact: atproto | tailscale | bearer
	Since    time.Time // created_at >= Since (zero = no lower bound)
	Until    time.Time // created_at <  Until (zero = no upper bound)
	BeforeID int64     // keyset cursor: id < BeforeID (0 = newest page)
	Limit    int
}

// ListOperatorActionsPage returns matching audit rows, newest first,
// and hasMore by fetching one extra row. Limits outside 1..500 default to 50.
func (s *Store) ListOperatorActionsPage(ctx context.Context, f OperatorActionFilter) (out []OperatorAction, hasMore bool, err error) {
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 50
	}

	var where []string
	var args []any
	if f.Actor != "" {
		where = append(where, "actor LIKE ?")
		args = append(args, "%"+f.Actor+"%")
	}
	if f.Action != "" {
		where = append(where, "action LIKE ?")
		args = append(args, "%"+f.Action+"%")
	}
	if f.Source != "" {
		where = append(where, "actor_source = ?")
		args = append(args, f.Source)
	}
	if !f.Since.IsZero() {
		where = append(where, "created_at >= ?")
		args = append(args, formatTime(f.Since.UTC()))
	}
	if !f.Until.IsZero() {
		where = append(where, "created_at < ?")
		args = append(args, formatTime(f.Until.UTC()))
	}
	if f.BeforeID > 0 {
		where = append(where, "id < ?")
		args = append(args, f.BeforeID)
	}

	q := `SELECT id, actor, actor_source, action, target, detail, created_at FROM operator_action_audit`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit+1) // peek one extra → hasMore without a COUNT

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, false, fmt.Errorf("query operator actions page: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var a OperatorAction
		if err := rows.Scan(&a.ID, &a.Actor, &a.ActorSource, &a.Action, &a.Target, &a.Detail, &a.CreatedAt); err != nil {
			return nil, false, fmt.Errorf("scan operator action: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(out) > limit {
		hasMore = true
		out = out[:limit]
	}
	return out, hasMore, nil
}
