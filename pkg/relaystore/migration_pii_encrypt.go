// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

// Encrypt legacy plaintext DKIM private keys.
//
// Without piiKey, the framework records a zero-row pass. Configuring the key later
// does not automatically rerun a migration already recorded in data_migrations.

import (
	"context"
	"database/sql"
	"fmt"
)

// piiBytesTarget identifies a key-blob column and its row key.
type piiBytesTarget struct {
	table  string
	column string
	pkCol  string
}

var piiBytesTargets = []piiBytesTarget{
	{table: "domain_mail_state", column: "dkim_rsa_privkey", pkCol: "domain"},
	{table: "domain_mail_state", column: "dkim_ed_privkey", pkCol: "domain"},
}

func columnExists(ctx context.Context, tx *sql.Tx, table, column string) (bool, error) {
	var n int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`,
		table, column,
	).Scan(&n); err != nil {
		return false, fmt.Errorf("pragma_table_info(%s.%s): %w", table, column, err)
	}
	return n > 0, nil
}

// PIIAtRestEncrypt encrypts legacy plaintext in the configured target columns.
// Per-row encryption failures are audited and skipped; SQL errors abort the pass.
var PIIAtRestEncrypt = DataMigration{
	Name:        "2026-05-20-pii-at-rest-encrypt",
	Description: "Encrypt legacy plaintext DKIM private keys under RELAY_PII_KEY.",
	CountCap:    100_000,

	CountAffected: func(ctx context.Context, s *Store, tx *sql.Tx) (int, error) {
		if len(s.piiKey) == 0 {
			return 0, nil
		}
		var total int
		// Skip both legacy and row-bound encrypted blobs.
		magicByte := []byte{encBytesMagic}
		for _, t := range piiBytesTargets {
			ok, err := columnExists(ctx, tx, t.table, t.column)
			if err != nil {
				return 0, err
			}
			if !ok {
				continue
			}
			var n int
			q := fmt.Sprintf(
				`SELECT COUNT(*) FROM %s WHERE length(%s) > 0 AND substr(%s, 1, 1) NOT IN (?, ?)`,
				t.table, t.column, t.column,
			)
			if err := tx.QueryRowContext(ctx, q, magicByte, []byte{boundBytesMagic}).Scan(&n); err != nil {
				return 0, fmt.Errorf("pii count %s.%s: %w", t.table, t.column, err)
			}
			total += n
		}
		return total, nil
	},

	Apply: func(ctx context.Context, s *Store, tx *sql.Tx, audit AuditLogger) (int, error) {
		if len(s.piiKey) == 0 {
			return 0, nil
		}
		var applied int
		for _, t := range piiBytesTargets {
			ok, err := columnExists(ctx, tx, t.table, t.column)
			if err != nil {
				return applied, err
			}
			if !ok {
				continue
			}
			n, err := encryptBytesColumn(ctx, s, tx, audit, t)
			if err != nil {
				return applied, err
			}
			applied += n
		}
		return applied, nil
	},
}

func encryptBytesColumn(ctx context.Context, s *Store, tx *sql.Tx, audit AuditLogger, t piiBytesTarget) (int, error) {
	magicByte := []byte{encBytesMagic}
	selectQ := fmt.Sprintf(
		`SELECT %s, %s FROM %s WHERE length(%s) > 0 AND substr(%s, 1, 1) NOT IN (?, ?)`,
		t.pkCol, t.column, t.table, t.column, t.column,
	)
	rows, err := tx.QueryContext(ctx, selectQ, magicByte, []byte{boundBytesMagic})
	if err != nil {
		return 0, fmt.Errorf("pii select %s.%s: %w", t.table, t.column, err)
	}
	type pair struct {
		pk  string
		val []byte
	}
	var batch []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.pk, &p.val); err != nil {
			rows.Close()
			return 0, fmt.Errorf("pii scan %s.%s: %w", t.table, t.column, err)
		}
		batch = append(batch, p)
	}
	if cerr := rows.Close(); cerr != nil {
		return 0, fmt.Errorf("pii rows close %s.%s: %w", t.table, t.column, cerr)
	}
	if rerr := rows.Err(); rerr != nil {
		return 0, fmt.Errorf("pii rows err %s.%s: %w", t.table, t.column, rerr)
	}

	updateQ := fmt.Sprintf(
		`UPDATE %s SET %s = ? WHERE %s = ? AND substr(%s, 1, 1) NOT IN (?, ?)`,
		t.table, t.column, t.pkCol, t.column,
	)
	var applied int
	for _, p := range batch {
		enc, err := s.encryptPrivateDKIM(p.val, p.pk, t.column)
		if err != nil {
			audit.Row(p.pk, "skip", fmt.Sprintf("encrypt %s.%s failed: %s", t.table, t.column, err))
			continue
		}
		if len(enc) == 0 || (enc[0] != encBytesMagic && enc[0] != boundBytesMagic) {
			audit.Row(p.pk, "skip", fmt.Sprintf("%s.%s encrypt returned non-ciphertext", t.table, t.column))
			continue
		}
		res, err := tx.ExecContext(ctx, updateQ, enc, p.pk, magicByte, []byte{boundBytesMagic})
		if err != nil {
			return applied, fmt.Errorf("pii update %s.%s pk=%s: %w", t.table, t.column, p.pk, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return applied, fmt.Errorf("pii rows-affected %s.%s pk=%s: %w", t.table, t.column, p.pk, err)
		}
		if n > 0 {
			audit.Row(p.pk, "encrypt", fmt.Sprintf("%s.%s", t.table, t.column))
			applied++
		}
	}
	return applied, nil
}
