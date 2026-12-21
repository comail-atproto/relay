// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// DID-owned email aliases forward inbound mail. Schema creation
// is independent of behavior flags; callers authorize creation and delivery.
// Targets are canonical comma-separated mailbox lists stored without column encryption.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Alias is a DID-owned forwarding address.
type Alias struct {
	ID  int64
	DID string
	// CreateAlias stores the address in lowercase for case-insensitive uniqueness.
	LocalPart   string
	Domain      string
	TargetEmail string
	// Disabled rows cannot resolve, even when unrevoked.
	Enabled   bool
	CreatedAt time.Time
	// Zero RevokedAt means unrevoked; Enabled must also be true to resolve.
	RevokedAt time.Time
	// Zero LastForwardedAt means no forwarding timestamp has been recorded.
	LastForwardedAt time.Time
	// BounceCount tracks forwarding bounces on a best-effort basis.
	BounceCount int
}

func (a Alias) Revoked() bool { return !a.RevokedAt.IsZero() }

// ErrAliasExists reports an occupied address. A revoked alias can only be
// restored by its original owner; its tombstone is never transferred.
var ErrAliasExists = errors.New("relaystore: alias already exists")

// ErrAliasNotFound hides whether an owner-scoped mutation missed because the
// row is absent, differently owned, or ineligible for that mutation.
var ErrAliasNotFound = errors.New("relaystore: alias not found")

// ErrInvalidAliasLocalpart reports a localpart outside the allowed ASCII form.
// CatchAllLocalpart is accepted only as the entire localpart.
var ErrInvalidAliasLocalpart = errors.New("relaystore: invalid alias localpart")

// CatchAllLocalpart matches localparts without a live exact alias. Address
// uniqueness permits at most one catch-all per domain. The API gates creation
// and the inbound resolver gates delivery on the owner's InboundApps flag.
const CatchAllLocalpart = "*"

// maxAliasLocalpartLen follows RFC 5321's 64-octet local-part limit.
const maxAliasLocalpartLen = 64

// validAliasLocalpart accepts 1..64 lowercase ASCII characters from [a-z0-9._-],
// without a leading or trailing dot, or the standalone catch-all sentinel.
// Relay-created addresses use this stricter subset of RFC 5321.
func validAliasLocalpart(lp string) bool {
	if lp == CatchAllLocalpart {
		return true
	}
	if lp == "" || len(lp) > maxAliasLocalpartLen {
		return false
	}
	if lp[0] == '.' || lp[len(lp)-1] == '.' {
		return false
	}
	for i := 0; i < len(lp); i++ {
		c := lp[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
		case c == '.' || c == '_' || c == '-':
		default:
			return false
		}
	}
	return true
}

const aliasColumns = `id, did, alias_localpart, alias_domain, target_email, enabled, created_at, revoked_at`

func scanAlias(sc scanner) (Alias, error) {
	var a Alias
	var enabled int
	var createdAt string
	var revokedAt sql.NullString
	if err := sc.Scan(&a.ID, &a.DID, &a.LocalPart, &a.Domain, &a.TargetEmail,
		&enabled, &createdAt, &revokedAt); err != nil {
		return Alias{}, err
	}
	a.Enabled = enabled != 0
	a.CreatedAt = parseTime(createdAt)
	if revokedAt.Valid {
		a.RevokedAt = parseTime(revokedAt.String)
	}
	return a, nil
}

func readAliasMailState(ctx context.Context, tx *sql.Tx, a Alias) (Alias, error) {
	var stamp sql.NullString
	err := tx.QueryRowContext(ctx, `SELECT last_forwarded_at, bounce_count FROM alias_mail_state
		WHERE alias_id = ? AND member_did = ?`, a.ID, a.DID).Scan(&stamp, &a.BounceCount)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Alias{}, fmt.Errorf("read alias mail state: %w", err)
	}
	a.LastForwardedAt = parseTime(stamp.String)
	return a, nil
}

// ListAliasesByMember includes revoked and disabled aliases for history,
// ordered by creation time then ID, oldest first.
func (s *Store) ListAliasesByMember(ctx context.Context, did string) ([]Alias, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := s.accountsDB.QueryContext(ctx,
		`SELECT `+aliasColumns+` FROM email_aliases WHERE did = ? ORDER BY created_at ASC, id ASC`, did,
	)
	if err != nil {
		return nil, fmt.Errorf("list aliases: %w", err)
	}
	defer rows.Close()
	var out []Alias
	var ids []int64
	for rows.Next() {
		a, err := scanAlias(rows)
		if err != nil {
			return nil, fmt.Errorf("scan alias: %w", err)
		}
		out = append(out, a)
		ids = append(ids, a.ID)
	}
	if err := rows.Err(); err != nil || len(out) == 0 {
		return out, err
	}
	mail, err := tx.QueryContext(ctx, `SELECT ids.key, ms.last_forwarded_at, ms.bounce_count
		FROM json_each(?) ids JOIN alias_mail_state ms ON ms.alias_id = ids.value WHERE ms.member_did = ?`, sqlIDs(ids), did)
	if err != nil {
		return nil, err
	}
	defer mail.Close()
	for mail.Next() {
		var idx, bounces int
		var stamp sql.NullString
		if err := mail.Scan(&idx, &stamp, &bounces); err != nil {
			return nil, err
		}
		out[idx].LastForwardedAt, out[idx].BounceCount = parseTime(stamp.String), bounces
	}
	return out, mail.Err()
}

// ResolveAlias folds address case and tries a live exact alias, then a live
// catch-all on the same domain. Revoked and disabled exact rows do not block
// catch-all fallback. In address-rule mode an exact webhook also takes
// priority over a wildcard email alias. A miss returns (zero Alias, false, nil)
// without revealing inactive rows. The inbound caller checks that the resolved
// owner remains active and owns the receiving domain.
func (s *Store) ResolveAlias(ctx context.Context, localpart, domain string) (Alias, bool, error) {
	localpart = strings.ToLower(localpart)
	domain = strings.ToLower(domain)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Alias{}, false, err
	}
	defer tx.Rollback()
	row := s.accountsDB.QueryRowContext(ctx,
		`SELECT `+aliasColumns+` FROM email_aliases
		 WHERE alias_localpart IN (?, ?) AND alias_domain = ? AND enabled = 1 AND revoked_at IS NULL
		 AND (alias_localpart = ? OR NOT EXISTS (
		     SELECT 1 FROM inbound_routes r
		     JOIN member_domains d ON d.domain = r.match_domain AND d.did = r.owner_did
		     JOIN domain_inbound_modes m ON m.domain = d.domain
		     WHERE r.match_domain = alias_domain AND r.match_localpart = ?
		       AND r.enabled = 1 AND r.revoked_at = ''
		       AND m.effective_mode = 'forward_all' AND d.forward_to = ''
		 ))
		 ORDER BY alias_localpart = ? DESC LIMIT 1`,
		localpart, CatchAllLocalpart, domain, localpart, localpart, localpart,
	)
	a, err := scanAlias(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Alias{}, false, nil
	}
	if err != nil {
		return Alias{}, false, fmt.Errorf("resolve alias: %w", err)
	}
	a, err = readAliasMailState(ctx, tx, a)
	return a, err == nil, err
}

// IncrementAliasBounce increments the counter by ID. A missing ID is a no-op.
func (s *Store) IncrementAliasBounce(ctx context.Context, id int64) error {
	return s.recordAliasUse(ctx, id, true)
}

// TouchAliasForwarded records the current time by ID. A missing ID is a no-op.
func (s *Store) TouchAliasForwarded(ctx context.Context, id int64) error {
	return s.recordAliasUse(ctx, id, false)
}

func (s *Store) recordAliasUse(ctx context.Context, id int64, bounce bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := lockDeliverySenderWrite(ctx, tx); err != nil {
		return err
	}
	var did string
	err = s.accountsDB.QueryRowContext(ctx, `SELECT a.did FROM email_aliases a
		JOIN members m ON m.did=a.did JOIN member_domains d ON d.domain=a.alias_domain AND d.did=a.did
		WHERE a.id=? AND a.enabled AND a.revoked_at IS NULL AND d.deletion_operation_id='' AND NOT `+memberDeletionCondition, id).Scan(&did)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO alias_mail_state(alias_id,member_did,last_forwarded_at,bounce_count)
		VALUES (?,?,CASE WHEN ? THEN NULL ELSE ? END,?)
		ON CONFLICT(alias_id) DO UPDATE SET last_forwarded_at=COALESCE(excluded.last_forwarded_at,last_forwarded_at),
		bounce_count=bounce_count+excluded.bounce_count WHERE member_did=excluded.member_did`, id, did, bounce, formatTime(time.Now().UTC()), bounce); err != nil {
		return err
	}
	return tx.Commit()
}
