// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

const ProviderMicrosoft = "microsoft"

// SupportedProviderDeliveryHolds is the closed vocabulary accepted by the
// operator controls and queue gate. Keep this deliberately small: provider is
// also a Prometheus label, so accepting arbitrary strings would create a
// cardinality and policy bypass hazard.
var SupportedProviderDeliveryHolds = []string{ProviderMicrosoft}

// ProviderDeliveryHold is one durable provider incident. Active incidents
// block SMTP connections; released incidents remain visible to operators.
type ProviderDeliveryHold struct {
	ID                int64
	Provider          string
	Active            bool
	Reason            string
	Source            string
	OpenedAt          time.Time
	UpdatedAt         time.Time
	LastBlockedAt     time.Time
	LastBlockedCode   int
	BlockCount        int64
	PreventedCount    int64
	LastPreventedAt   time.Time
	ProbeAllowance    bool
	LastProbeAt       time.Time
	LastProbeStatus   string
	LastProbeSMTPCode int
	ReleasedAt        time.Time
	ReleasedBy        string
	ReleaseReason     string
}

func normalizeProviderDeliveryHold(provider string) (string, error) {
	provider = strings.ToLower(strings.TrimSpace(provider))
	for _, supported := range SupportedProviderDeliveryHolds {
		if provider == supported {
			return provider, nil
		}
	}
	return "", fmt.Errorf("unsupported provider delivery hold %q", provider)
}

// EnsureInitialProviderDeliveryHold creates a deployment-requested hold only
// when the provider has no incident history at all. This makes the config a
// one-shot bootstrap: an operator release survives every later restart even
// while the deployment variable remains present.
func (s *Store) EnsureInitialProviderDeliveryHold(ctx context.Context, provider, reason string) (ProviderDeliveryHold, bool, error) {
	provider, err := normalizeProviderDeliveryHold(provider)
	if err != nil {
		return ProviderDeliveryHold{}, false, err
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return ProviderDeliveryHold{}, false, errors.New("provider delivery hold reason required")
	}
	now := formatTime(time.Now().UTC())
	result, err := s.db.ExecContext(ctx, `
		INSERT INTO provider_delivery_holds
			(provider, active, reason, source, opened_at, updated_at)
		SELECT ?, 1, ?, 'deployment', ?, ?
		WHERE NOT EXISTS (SELECT 1 FROM provider_delivery_holds WHERE provider = ?)
	`, provider, reason, now, now, provider)
	if err != nil {
		return ProviderDeliveryHold{}, false, fmt.Errorf("ensure initial provider delivery hold: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return ProviderDeliveryHold{}, false, fmt.Errorf("initial provider delivery hold rows affected: %w", err)
	}
	hold, err := s.latestProviderDeliveryHold(ctx, provider)
	if err != nil {
		return ProviderDeliveryHold{}, false, err
	}
	return hold, rows == 1, nil
}

// OpenProviderDeliveryHold activates a manual/deployment incident. When an
// active incident already exists it is returned unchanged and opened=false.
func (s *Store) OpenProviderDeliveryHold(ctx context.Context, provider, reason, source string) (ProviderDeliveryHold, bool, error) {
	provider, err := normalizeProviderDeliveryHold(provider)
	if err != nil {
		return ProviderDeliveryHold{}, false, err
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return ProviderDeliveryHold{}, false, errors.New("provider delivery hold reason required")
	}
	source = strings.TrimSpace(source)
	if source == "" {
		source = "admin"
	}
	now := formatTime(time.Now().UTC())
	result, err := s.db.ExecContext(ctx, `
		INSERT INTO provider_delivery_holds
			(provider, active, reason, source, opened_at, updated_at)
		VALUES (?, 1, ?, ?, ?, ?)
		ON CONFLICT(provider) WHERE active = 1 DO NOTHING
	`, provider, reason, source, now, now)
	if err != nil {
		return ProviderDeliveryHold{}, false, fmt.Errorf("open provider delivery hold: %w", err)
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return ProviderDeliveryHold{}, false, fmt.Errorf("open provider delivery hold rows affected: %w", err)
	}
	hold, err := s.activeProviderDeliveryHold(ctx, provider)
	return hold, rows == 1, err
}

// RecordProviderPolicyBlock opens a new automatic incident or updates the one
// already active for provider. The upsert is atomic across concurrent queue
// workers, so one burst cannot create parallel active holds.
func (s *Store) RecordProviderPolicyBlock(ctx context.Context, provider, reason string, smtpCode int) (ProviderDeliveryHold, bool, error) {
	provider, err := normalizeProviderDeliveryHold(provider)
	if err != nil {
		return ProviderDeliveryHold{}, false, err
	}
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "provider_policy_block"
	}
	_, priorErr := s.activeProviderDeliveryHold(ctx, provider)
	opened := errors.Is(priorErr, sql.ErrNoRows)
	if priorErr != nil && !errors.Is(priorErr, sql.ErrNoRows) {
		return ProviderDeliveryHold{}, false, priorErr
	}
	now := formatTime(time.Now().UTC())
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO provider_delivery_holds
			(provider, active, reason, source, opened_at, updated_at,
			 last_blocked_at, last_blocked_code, block_count)
		VALUES (?, 1, ?, 'smtp_policy', ?, ?, ?, ?, 1)
		ON CONFLICT(provider) WHERE active = 1 DO UPDATE SET
			reason = excluded.reason,
			updated_at = excluded.updated_at,
			last_blocked_at = excluded.last_blocked_at,
			last_blocked_code = excluded.last_blocked_code,
			block_count = provider_delivery_holds.block_count + 1
	`, provider, reason, now, now, now, smtpCode)
	if err != nil {
		return ProviderDeliveryHold{}, false, fmt.Errorf("record provider policy block: %w", err)
	}
	hold, err := s.activeProviderDeliveryHold(ctx, provider)
	return hold, opened && hold.BlockCount == 1, err
}

// CheckProviderDeliveryHold atomically returns the current delivery decision.
// An armed single-message probe is consumed exactly once. Otherwise the
// prevention counter is incremented as part of the same transaction.
func (s *Store) CheckProviderDeliveryHold(ctx context.Context, provider string) (holdID int64, held, probe bool, reason string, err error) {
	return s.checkProviderDeliveryHold(ctx, provider, true)
}

// CheckProviderDeliveryHoldWithoutProbe checks an active hold without using
// its single-message probe allowance.
func (s *Store) CheckProviderDeliveryHoldWithoutProbe(ctx context.Context, provider string) (bool, error) {
	_, held, _, _, err := s.checkProviderDeliveryHold(ctx, provider, false)
	return held, err
}

func (s *Store) checkProviderDeliveryHold(ctx context.Context, provider string, allowProbe bool) (holdID int64, held, probe bool, reason string, err error) {
	provider, err = normalizeProviderDeliveryHold(provider)
	if err != nil {
		return 0, false, false, "", err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, false, "", fmt.Errorf("begin provider hold decision: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var allowance int
	err = tx.QueryRowContext(ctx, `
		SELECT id, reason, probe_allowance
		FROM provider_delivery_holds
		WHERE provider = ? AND active = 1
	`, provider).Scan(&holdID, &reason, &allowance)
	if errors.Is(err, sql.ErrNoRows) {
		if err := tx.Commit(); err != nil {
			return 0, false, false, "", fmt.Errorf("commit empty provider hold decision: %w", err)
		}
		return 0, false, false, "", nil
	}
	if err != nil {
		return 0, false, false, "", fmt.Errorf("read active provider delivery hold: %w", err)
	}
	now := formatTime(time.Now().UTC())
	if allowProbe && allowance > 0 {
		if _, err := tx.ExecContext(ctx, `
			UPDATE provider_delivery_holds
			SET probe_allowance = 0, last_probe_at = ?, last_probe_status = 'in_progress',
				last_probe_smtp_code = 0, updated_at = ?
			WHERE id = ? AND active = 1
		`, now, now, holdID); err != nil {
			return 0, false, false, "", fmt.Errorf("consume provider delivery probe: %w", err)
		}
		probe = true
	} else {
		if _, err := tx.ExecContext(ctx, `
			UPDATE provider_delivery_holds
			SET prevented_count = prevented_count + 1, last_prevented_at = ?, updated_at = ?
			WHERE id = ? AND active = 1
		`, now, now, holdID); err != nil {
			return 0, false, false, "", fmt.Errorf("record provider hold prevention: %w", err)
		}
		held = true
	}
	if err := tx.Commit(); err != nil {
		return 0, false, false, "", fmt.Errorf("commit provider hold decision: %w", err)
	}
	return holdID, held, probe, reason, nil
}

func (s *Store) GrantProviderDeliveryProbe(ctx context.Context, id int64) (bool, error) {
	now := formatTime(time.Now().UTC())
	result, err := s.db.ExecContext(ctx, `
		UPDATE provider_delivery_holds
		SET probe_allowance = 1, updated_at = ?
		WHERE id = ? AND active = 1
	`, now, id)
	if err != nil {
		return false, fmt.Errorf("grant provider delivery probe: %w", err)
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

func (s *Store) RecordProviderDeliveryProbeResult(ctx context.Context, id int64, status string, smtpCode int) error {
	status = strings.TrimSpace(status)
	if status == "" {
		status = "unknown"
	}
	now := formatTime(time.Now().UTC())
	_, err := s.db.ExecContext(ctx, `
		UPDATE provider_delivery_holds
		SET last_probe_at = ?, last_probe_status = ?, last_probe_smtp_code = ?, updated_at = ?
		WHERE id = ?
	`, now, status, smtpCode, now, id)
	if err != nil {
		return fmt.Errorf("record provider delivery probe result: %w", err)
	}
	return nil
}

func (s *Store) ReleaseProviderDeliveryHold(ctx context.Context, id int64, actor, reason string) (bool, error) {
	actor = strings.TrimSpace(actor)
	reason = strings.TrimSpace(reason)
	if actor == "" || reason == "" {
		return false, errors.New("provider delivery hold release actor and reason required")
	}
	now := formatTime(time.Now().UTC())
	result, err := s.db.ExecContext(ctx, `
		UPDATE provider_delivery_holds
		SET active = 0, probe_allowance = 0, released_at = ?, released_by = ?,
			release_reason = ?, updated_at = ?
		WHERE id = ? AND active = 1
	`, now, actor, reason, now, id)
	if err != nil {
		return false, fmt.Errorf("release provider delivery hold: %w", err)
	}
	rows, err := result.RowsAffected()
	return rows == 1, err
}

func (s *Store) ListProviderDeliveryHolds(ctx context.Context, limit int) ([]ProviderDeliveryHold, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, providerDeliveryHoldSelect+` ORDER BY active DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list provider delivery holds: %w", err)
	}
	defer rows.Close()
	var out []ProviderDeliveryHold
	for rows.Next() {
		hold, err := scanProviderDeliveryHold(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, hold)
	}
	return out, rows.Err()
}

func (s *Store) GetProviderDeliveryHold(ctx context.Context, id int64) (ProviderDeliveryHold, error) {
	hold, err := scanProviderDeliveryHold(s.db.QueryRowContext(ctx, providerDeliveryHoldSelect+` WHERE id = ?`, id))
	if err != nil {
		return ProviderDeliveryHold{}, fmt.Errorf("get provider delivery hold: %w", err)
	}
	return hold, nil
}

const providerDeliveryHoldSelect = `
	SELECT id, provider, active, reason, source, opened_at, updated_at,
		last_blocked_at, last_blocked_code, block_count,
		prevented_count, last_prevented_at, probe_allowance,
		last_probe_at, last_probe_status, last_probe_smtp_code,
		released_at, released_by, release_reason
	FROM provider_delivery_holds`

func (s *Store) activeProviderDeliveryHold(ctx context.Context, provider string) (ProviderDeliveryHold, error) {
	return scanProviderDeliveryHold(s.db.QueryRowContext(ctx, providerDeliveryHoldSelect+` WHERE provider = ? AND active = 1`, provider))
}

func (s *Store) latestProviderDeliveryHold(ctx context.Context, provider string) (ProviderDeliveryHold, error) {
	return scanProviderDeliveryHold(s.db.QueryRowContext(ctx, providerDeliveryHoldSelect+` WHERE provider = ? ORDER BY id DESC LIMIT 1`, provider))
}

func scanProviderDeliveryHold(row scanner) (ProviderDeliveryHold, error) {
	var h ProviderDeliveryHold
	var active, allowance int
	var openedAt, updatedAt, lastBlockedAt, lastPreventedAt, lastProbeAt, releasedAt string
	if err := row.Scan(
		&h.ID, &h.Provider, &active, &h.Reason, &h.Source, &openedAt, &updatedAt,
		&lastBlockedAt, &h.LastBlockedCode, &h.BlockCount,
		&h.PreventedCount, &lastPreventedAt, &allowance,
		&lastProbeAt, &h.LastProbeStatus, &h.LastProbeSMTPCode,
		&releasedAt, &h.ReleasedBy, &h.ReleaseReason,
	); err != nil {
		return ProviderDeliveryHold{}, err
	}
	h.Active = active == 1
	h.ProbeAllowance = allowance == 1
	h.OpenedAt = parseTime(openedAt)
	h.UpdatedAt = parseTime(updatedAt)
	h.LastBlockedAt = parseTime(lastBlockedAt)
	h.LastPreventedAt = parseTime(lastPreventedAt)
	h.LastProbeAt = parseTime(lastProbeAt)
	h.ReleasedAt = parseTime(releasedAt)
	return h, nil
}
