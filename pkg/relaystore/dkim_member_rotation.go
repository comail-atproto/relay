// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Member-domain DKIM key rotation.
//
// A rotation stages a fresh RSA-2048 + Ed25519 keypair under new
// selectors while outbound mail keeps signing with the active keys.
// Once the owner publishes the new DNS records and both verify, the
// staged keys become active and the previous keys are retained for
// DKIMRotationOverlapWindow so a bad switch can roll back. Retiring
// the previous keys ends the window.
//
// The active selector lives in domain_mail_state.selector. The
// accounts database is read-only from Relay, so its member_domains
// selector stops being authoritative after the first activation;
// readMemberDomains prefers the mail-state selector when set.

const (
	DKIMRotationStateStaged = "staged"
	DKIMRotationStateActive = "active"
)

// DKIMRotationOverlapWindow is how long the previous keypair stays
// available for rollback after activation.
const DKIMRotationOverlapWindow = 7 * 24 * time.Hour

var (
	ErrDKIMRotationInProgress        = errors.New("relaystore: DKIM rotation already in progress")
	ErrDKIMRotationNotStaged         = errors.New("relaystore: DKIM rotation is not staged")
	ErrDKIMRotationKeysChanged       = errors.New("relaystore: staged DKIM keys changed before activation")
	ErrDKIMRotationActiveSelector    = errors.New("relaystore: DKIM rotation requires a different selector")
	ErrDKIMRotationNotActive         = errors.New("relaystore: DKIM rotation is not active")
	ErrDKIMRotationOverlapNotElapsed = errors.New("relaystore: DKIM rotation overlap window has not elapsed")
)

// DKIMRotation is the stored state of one domain's key rotation.
// Returned key bytes are decrypted PKCS8, ready for
// relay.DKIMKeysFromStored.
type DKIMRotation struct {
	State            string
	ActiveSelector   string
	PendingSelector  string
	PreviousSelector string
	PendingRSA       []byte
	PendingEd        []byte
	PreviousRSA      []byte
	PreviousEd       []byte
	StartedAt        time.Time
	ActivatedAt      time.Time
}

type dkimRotationRow struct {
	memberDID                     string
	selector                      string
	rsaPriv, edPriv               []byte
	pendingSelector               string
	pendingRSA, pendingEd         []byte
	previousSelector              string
	previousRSA, previousEd       []byte
	state, startedAt, activatedAt string
}

const dkimRotationColumns = `member_did, selector, dkim_rsa_privkey, dkim_ed_privkey,
	pending_selector, pending_dkim_rsa_privkey, pending_dkim_ed_privkey,
	previous_selector, previous_dkim_rsa_privkey, previous_dkim_ed_privkey,
	dkim_rotation_state, dkim_rotation_started_at, dkim_rotation_activated_at`

func scanDKIMRotationRow(scan func(...any) error) (dkimRotationRow, error) {
	var r dkimRotationRow
	err := scan(
		&r.memberDID, &r.selector, &r.rsaPriv, &r.edPriv,
		&r.pendingSelector, &r.pendingRSA, &r.pendingEd,
		&r.previousSelector, &r.previousRSA, &r.previousEd,
		&r.state, &r.startedAt, &r.activatedAt,
	)
	return r, err
}

// migrateDKIMRotationColumns adds the rotation columns to databases
// created before member-domain DKIM rotation existed.
func (s *Store) migrateDKIMRotationColumns() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	columns := []struct{ name, ddl string }{
		{"pending_selector", "TEXT NOT NULL DEFAULT ''"},
		{"pending_dkim_rsa_privkey", "BLOB NOT NULL DEFAULT x''"},
		{"pending_dkim_ed_privkey", "BLOB NOT NULL DEFAULT x''"},
		{"previous_selector", "TEXT NOT NULL DEFAULT ''"},
		{"previous_dkim_rsa_privkey", "BLOB NOT NULL DEFAULT x''"},
		{"previous_dkim_ed_privkey", "BLOB NOT NULL DEFAULT x''"},
		{"dkim_rotation_state", "TEXT NOT NULL DEFAULT ''"},
		{"dkim_rotation_started_at", "TEXT NOT NULL DEFAULT ''"},
		{"dkim_rotation_activated_at", "TEXT NOT NULL DEFAULT ''"},
	}
	for _, col := range columns {
		var exists bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM pragma_table_info('domain_mail_state') WHERE name=?)`, col.name).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			if _, err := tx.Exec(`ALTER TABLE domain_mail_state ADD COLUMN ` + col.name + ` ` + col.ddl); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// checkDKIMRotationOwnership confirms the accounts database still
// lists did as the domain owner. The mail-state member_did check in
// each method is the second half of the ownership test.
func (s *Store) checkDKIMRotationOwnership(ctx context.Context, did, domain string) error {
	if s.accountsDB == nil {
		return nil
	}
	accounts, closeAccounts, err := s.accountSnapshot(ctx)
	if err != nil {
		return err
	}
	defer closeAccounts()
	var owns bool
	if err := accounts.QueryRowContext(ctx,
		`SELECT EXISTS(SELECT 1 FROM member_domains WHERE domain = ? AND did = ? AND deletion_operation_id = '')`,
		domain, did).Scan(&owns); err != nil {
		return err
	}
	if !owns {
		return ErrDomainNotFound
	}
	return nil
}

func readDKIMRotationRow(ctx context.Context, q rowQuerier, domain string) (dkimRotationRow, error) {
	return scanDKIMRotationRow(q.QueryRowContext(ctx,
		`SELECT `+dkimRotationColumns+` FROM domain_mail_state WHERE domain = ?`, domain).Scan)
}

func (r dkimRotationRow) checkOwner(did string) error {
	if r.memberDID != did {
		return ErrDomainNotFound
	}
	return nil
}

// StageDKIMRotation stores a fresh keypair as pending. Active signing
// keys are untouched, so outbound mail keeps verifying against the
// DNS records already published. Only one rotation may be in flight
// per domain.
func (s *Store) StageDKIMRotation(ctx context.Context, did, domain string, keys DomainSigningKeys) error {
	if keys.Selector == "" || len(keys.RSA) == 0 || len(keys.Ed) == 0 {
		return fmt.Errorf("stage DKIM rotation: selector and both private keys are required")
	}
	if err := s.checkDKIMRotationOwnership(ctx, did, domain); err != nil {
		return err
	}
	rsa, err := s.encryptPrivateDKIM(keys.RSA, domain, "pending_dkim_rsa_privkey")
	if err != nil {
		return err
	}
	ed, err := s.encryptPrivateDKIM(keys.Ed, domain, "pending_dkim_ed_privkey")
	if err != nil {
		return err
	}

	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	row, err := readDKIMRotationRow(ctx, tx, domain)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDomainNotFound
	}
	if err != nil {
		return err
	}
	if err := row.checkOwner(did); err != nil {
		return err
	}
	if row.state != "" {
		return ErrDKIMRotationInProgress
	}
	activeSelector := row.selector
	if activeSelector == "" && s.accountsDB != nil {
		activeSelector, err = s.GetOwnedMemberDomainSelector(ctx, did, domain)
		if err != nil {
			return err
		}
	}
	if strings.EqualFold(keys.Selector, activeSelector) {
		return ErrDKIMRotationActiveSelector
	}
	res, err := tx.ExecContext(ctx, `UPDATE domain_mail_state
		SET pending_selector = ?, pending_dkim_rsa_privkey = ?, pending_dkim_ed_privkey = ?,
			dkim_rotation_state = ?, dkim_rotation_started_at = ?
		WHERE domain = ? AND member_did = ? AND dkim_rotation_state = ''`,
		keys.Selector, rsa, ed, DKIMRotationStateStaged, formatTime(time.Now().UTC()), domain, did)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrDKIMRotationInProgress
	}
	return tx.Commit()
}

// ActivateDKIMRotation switches to the staged keys that the caller verified
// in DNS. The caller passes the selector and key bytes from GetDKIMRotation.
// The previous keypair is retained until retirement or rollback.
func (s *Store) ActivateDKIMRotation(ctx context.Context, did, domain string, verified DomainSigningKeys) error {
	if err := s.checkDKIMRotationOwnership(ctx, did, domain); err != nil {
		return err
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	row, err := readDKIMRotationRow(ctx, tx, domain)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDomainNotFound
	}
	if err != nil {
		return err
	}
	if err := row.checkOwner(did); err != nil {
		return err
	}
	if row.state != DKIMRotationStateStaged {
		return ErrDKIMRotationNotStaged
	}
	if row.pendingSelector != verified.Selector {
		return ErrDKIMRotationKeysChanged
	}

	oldRSA, err := s.decryptPrivateDKIM(row.rsaPriv, domain, "dkim_rsa_privkey")
	if err != nil {
		return err
	}
	oldEd, err := s.decryptPrivateDKIM(row.edPriv, domain, "dkim_ed_privkey")
	if err != nil {
		return err
	}
	newRSA, err := s.decryptPrivateDKIM(row.pendingRSA, domain, "pending_dkim_rsa_privkey")
	if err != nil {
		return err
	}
	newEd, err := s.decryptPrivateDKIM(row.pendingEd, domain, "pending_dkim_ed_privkey")
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(newRSA, verified.RSA) != 1 || subtle.ConstantTimeCompare(newEd, verified.Ed) != 1 {
		return ErrDKIMRotationKeysChanged
	}
	prevRSA, err := s.encryptPrivateDKIM(oldRSA, domain, "previous_dkim_rsa_privkey")
	if err != nil {
		return err
	}
	prevEd, err := s.encryptPrivateDKIM(oldEd, domain, "previous_dkim_ed_privkey")
	if err != nil {
		return err
	}
	activeRSA, err := s.encryptPrivateDKIM(newRSA, domain, "dkim_rsa_privkey")
	if err != nil {
		return err
	}
	activeEd, err := s.encryptPrivateDKIM(newEd, domain, "dkim_ed_privkey")
	if err != nil {
		return err
	}

	res, err := tx.ExecContext(ctx, `UPDATE domain_mail_state
		SET selector = ?, dkim_rsa_privkey = ?, dkim_ed_privkey = ?,
			previous_selector = ?, previous_dkim_rsa_privkey = ?, previous_dkim_ed_privkey = ?,
			pending_selector = '', pending_dkim_rsa_privkey = x'', pending_dkim_ed_privkey = x'',
			dkim_rotation_state = ?, dkim_rotation_activated_at = ?
		WHERE domain = ? AND member_did = ? AND dkim_rotation_state = ?`,
		row.pendingSelector, activeRSA, activeEd,
		row.selector, prevRSA, prevEd,
		DKIMRotationStateActive, formatTime(time.Now().UTC()), domain, did, DKIMRotationStateStaged)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrDKIMRotationNotStaged
	}
	return tx.Commit()
}

// RollbackDKIMRotation discards a staged rotation, or restores the
// previous keypair as active after activation. It fails once the
// previous keys have been retired.
func (s *Store) RollbackDKIMRotation(ctx context.Context, did, domain string) error {
	if err := s.checkDKIMRotationOwnership(ctx, did, domain); err != nil {
		return err
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	row, err := readDKIMRotationRow(ctx, tx, domain)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDomainNotFound
	}
	if err != nil {
		return err
	}
	if err := row.checkOwner(did); err != nil {
		return err
	}

	switch row.state {
	case DKIMRotationStateStaged:
		_, err := tx.ExecContext(ctx, `UPDATE domain_mail_state
			SET pending_selector = '', pending_dkim_rsa_privkey = x'', pending_dkim_ed_privkey = x'',
				dkim_rotation_state = '', dkim_rotation_started_at = ''
			WHERE domain = ? AND member_did = ? AND dkim_rotation_state = ?`,
			domain, did, DKIMRotationStateStaged)
		if err != nil {
			return err
		}
	case DKIMRotationStateActive:
		prevRSA, err := s.decryptPrivateDKIM(row.previousRSA, domain, "previous_dkim_rsa_privkey")
		if err != nil {
			return err
		}
		prevEd, err := s.decryptPrivateDKIM(row.previousEd, domain, "previous_dkim_ed_privkey")
		if err != nil {
			return err
		}
		activeRSA, err := s.encryptPrivateDKIM(prevRSA, domain, "dkim_rsa_privkey")
		if err != nil {
			return err
		}
		activeEd, err := s.encryptPrivateDKIM(prevEd, domain, "dkim_ed_privkey")
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE domain_mail_state
			SET selector = ?, dkim_rsa_privkey = ?, dkim_ed_privkey = ?,
				previous_selector = '', previous_dkim_rsa_privkey = x'', previous_dkim_ed_privkey = x'',
				dkim_rotation_state = '', dkim_rotation_started_at = '', dkim_rotation_activated_at = ''
			WHERE domain = ? AND member_did = ? AND dkim_rotation_state = ?`,
			row.previousSelector, activeRSA, activeEd, domain, did, DKIMRotationStateActive)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrDKIMRotationNotActive
		}
	default:
		return ErrDKIMRotationNotActive
	}
	return tx.Commit()
}

// RetirePreviousDKIMRotation clears the previous private keys after the
// rollback window. Keep the previous DNS records published until mail signed
// with those keys has finished delivery, including retries and mail scheduled
// up to 30 days ahead.
func (s *Store) RetirePreviousDKIMRotation(ctx context.Context, did, domain string, now time.Time) error {
	if err := s.checkDKIMRotationOwnership(ctx, did, domain); err != nil {
		return err
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	row, err := readDKIMRotationRow(ctx, tx, domain)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrDomainNotFound
	}
	if err != nil {
		return err
	}
	if err := row.checkOwner(did); err != nil {
		return err
	}
	if row.state != DKIMRotationStateActive {
		return ErrDKIMRotationNotActive
	}
	activatedAt := parseTime(row.activatedAt)
	if !activatedAt.IsZero() && now.UTC().Before(activatedAt.Add(DKIMRotationOverlapWindow)) {
		return ErrDKIMRotationOverlapNotElapsed
	}
	_, err = tx.ExecContext(ctx, `UPDATE domain_mail_state
		SET previous_selector = '', previous_dkim_rsa_privkey = x'', previous_dkim_ed_privkey = x'',
			dkim_rotation_state = '', dkim_rotation_started_at = '', dkim_rotation_activated_at = ''
		WHERE domain = ? AND member_did = ? AND dkim_rotation_state = ?`,
		domain, did, DKIMRotationStateActive)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// GetDKIMRotation returns the domain's rotation state with decrypted
// pending and previous key material. Unknown or unowned domains
// return ErrDomainNotFound.
func (s *Store) GetDKIMRotation(ctx context.Context, did, domain string) (DKIMRotation, error) {
	if err := s.checkDKIMRotationOwnership(ctx, did, domain); err != nil {
		return DKIMRotation{}, err
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return DKIMRotation{}, err
	}
	defer tx.Rollback()
	row, err := readDKIMRotationRow(ctx, tx, domain)
	if errors.Is(err, sql.ErrNoRows) {
		return DKIMRotation{}, ErrDomainNotFound
	}
	if err != nil {
		return DKIMRotation{}, err
	}
	if err := row.checkOwner(did); err != nil {
		return DKIMRotation{}, err
	}
	rot := DKIMRotation{
		State:            row.state,
		ActiveSelector:   row.selector,
		PendingSelector:  row.pendingSelector,
		PreviousSelector: row.previousSelector,
		StartedAt:        parseTime(row.startedAt),
		ActivatedAt:      parseTime(row.activatedAt),
	}
	if len(row.pendingRSA) > 0 {
		if rot.PendingRSA, err = s.decryptPrivateDKIM(row.pendingRSA, domain, "pending_dkim_rsa_privkey"); err != nil {
			return DKIMRotation{}, err
		}
	}
	if len(row.pendingEd) > 0 {
		if rot.PendingEd, err = s.decryptPrivateDKIM(row.pendingEd, domain, "pending_dkim_ed_privkey"); err != nil {
			return DKIMRotation{}, err
		}
	}
	if len(row.previousRSA) > 0 {
		if rot.PreviousRSA, err = s.decryptPrivateDKIM(row.previousRSA, domain, "previous_dkim_rsa_privkey"); err != nil {
			return DKIMRotation{}, err
		}
	}
	if len(row.previousEd) > 0 {
		if rot.PreviousEd, err = s.decryptPrivateDKIM(row.previousEd, domain, "previous_dkim_ed_privkey"); err != nil {
			return DKIMRotation{}, err
		}
	}
	return rot, nil
}
