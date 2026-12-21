// SPDX-License-Identifier: AGPL-3.0-or-later
package relaystore

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/loghash"
)

type PIIBatchProgress struct {
	Selected  int `json:"selected"`
	Updated   int `json:"updated"`
	Remaining int `json:"remaining"`
}
type piiTable struct {
	table, id           string
	columns             []string
	blobs, notification bool
}

var piiTables = []piiTable{
	{"domain_mail_state", "domain", []string{
		"dkim_rsa_privkey", "dkim_ed_privkey",
		"pending_dkim_rsa_privkey", "pending_dkim_ed_privkey",
		"previous_dkim_rsa_privkey", "previous_dkim_ed_privkey",
	}, true, false},
	{"inbound_webhook_endpoints", "id", []string{"hmac_secret", "static_headers"}, false, false},
	{"webhook_endpoints", "id", []string{"secret"}, false, false},
	{"pending_notifications", "id", []string{"payload"}, false, true},
}

type piiRecord struct {
	table     piiTable
	id        string
	kind      string
	old, next []any
}

// ReencryptPIIBatch validates stored values and converts at most limit rows in
// one transaction. Progress counts rows, and dry runs never write.
func ReencryptPIIBatch(ctx context.Context, db *sql.DB, key PIIKey, target string, limit int, apply bool) (PIIBatchProgress, error) {
	var progress PIIBatchProgress
	if db == nil || len(key) != 32 || (target != "bound" && target != "legacy") || limit < 1 || limit > 500 {
		return progress, errors.New("PII re-encryption requires a database, key, target and batch size from 1 to 500")
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return progress, errors.New("cannot begin PII re-encryption batch")
	}
	defer tx.Rollback()
	if err := requirePIIMigrationSchema(ctx, tx); err != nil {
		return progress, err
	}
	var batch []piiRecord
	for _, spec := range piiTables {
		query := "SELECT CAST(" + spec.id + " AS TEXT), " + strings.Join(spec.columns, ", ") + " FROM " + spec.table
		var args []any
		if spec.notification {
			query = "SELECT CAST(id AS TEXT), payload, kind FROM pending_notifications WHERE kind IN (?,?)"
			args = append(args, NotificationKindAccountsMessage, NotificationKindAccountNotice)
		}
		query += " ORDER BY " + spec.id
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return PIIBatchProgress{}, errors.New("cannot inspect PII rows")
		}
		for rows.Next() {
			rec := piiRecord{table: spec, old: make([]any, len(spec.columns)), next: make([]any, len(spec.columns))}
			ptr := make([]any, len(spec.columns)+1)
			ptr[0] = &rec.id
			for i := range rec.old {
				ptr[i+1] = &rec.old[i]
			}
			if spec.notification {
				ptr = append(ptr, &rec.kind)
			}
			if rows.Scan(ptr...) != nil {
				rows.Close()
				return PIIBatchProgress{}, errors.New("cannot read PII row")
			}
			needs := false
			for i, col := range spec.columns {
				if rec.old[i] == nil {
					continue
				}
				var changed bool
				var conversionErr error
				if spec.blobs {
					raw, ok := rec.old[i].([]byte)
					if !ok {
						rows.Close()
						return PIIBatchProgress{}, piiFieldError("invalid PII blob", spec.table, col, rec.id)
					}
					// Keep a nonnil empty BLOB for the compare-and-swap.
					raw = append([]byte{}, raw...)
					rec.old[i] = raw
					rec.next[i], changed, conversionErr = convertPIIBlob(key, raw, target, spec.table, col, rec.id)
				} else {
					value, ok := rec.old[i].(string)
					if !ok {
						rows.Close()
						return PIIBatchProgress{}, piiFieldError("invalid PII value", spec.table, col, rec.id)
					}
					rec.next[i], changed, conversionErr = convertPIIText(key, value, target, spec.table, col, rec.id, rec.kind)
				}
				if conversionErr != nil {
					rows.Close()
					return PIIBatchProgress{}, conversionErr
				}
				needs = needs || changed
			}
			if needs {
				progress.Remaining++
				if len(batch) < limit {
					batch = append(batch, rec)
				}
			}
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return PIIBatchProgress{}, errors.New("cannot inspect PII rows")
		}
	}
	progress.Selected = len(batch)
	if apply {
		for _, rec := range batch {
			set := make([]string, len(rec.table.columns))
			cond := make([]string, len(set))
			args := make([]any, 0, 2*len(set)+1)
			for i, c := range rec.table.columns {
				set[i] = c + " = ?"
				cond[i] = c + " IS ?"
				args = append(args, rec.next[i])
			}
			args = append(args, rec.id)
			args = append(args, rec.old...)
			query := fmt.Sprintf("UPDATE %s SET %s WHERE %s = ? AND %s", rec.table.table, strings.Join(set, ", "), rec.table.id, strings.Join(cond, " AND "))
			if rec.kind != "" {
				query += " AND kind=?"
				args = append(args, rec.kind)
			}
			result, e := tx.ExecContext(ctx, query, args...)
			if e != nil {
				return PIIBatchProgress{}, errors.New("cannot write PII batch")
			}
			changed, e := result.RowsAffected()
			if e != nil || changed != 1 {
				return PIIBatchProgress{}, errors.New("PII row changed during re-encryption")
			}
		}
		if target == "bound" {
			if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO schema_version (version, description, applied_at, binary_marker) VALUES (?, ?, ?, '')`, BoundPIISchemaVersion, "row-bound private fields", time.Now().UTC().Format(time.RFC3339)); err != nil {
				return PIIBatchProgress{}, errors.New("cannot activate PII schema")
			}
		}
		if tx.Commit() != nil {
			return PIIBatchProgress{}, errors.New("cannot commit PII batch")
		}
		progress.Updated = progress.Selected
		progress.Remaining -= progress.Updated
	}
	return progress, nil
}

// VerifyBoundPII authenticates every nonempty value and rejects legacy data.
func VerifyBoundPII(ctx context.Context, db *sql.DB, key PIIKey) error {
	p, err := ReencryptPIIBatch(ctx, db, key, "bound", 1, false)
	if err != nil {
		return err
	}
	if p.Remaining != 0 {
		return errors.New("PII store contains unbound values")
	}
	return nil
}

func convertPIIBlob(key PIIKey, raw []byte, target, table, column, id string) ([]byte, bool, error) {
	if len(raw) == 0 {
		return raw, false, nil
	}
	if raw[0] != 0x30 && raw[0] != encBytesMagic && raw[0] != boundBytesMagic {
		return nil, false, piiFieldError("unsupported PII blob envelope", table, column, id)
	}
	plain, err := decryptDomainDKIM(key, raw, id, column)
	if err != nil {
		return nil, false, piiFieldError("PII authentication failed", table, column, id)
	}
	// Plain DER aliases the original value used by the CAS.
	if raw[0] == 0x30 {
		plain = append([]byte(nil), plain...)
	}
	defer clear(plain)
	convert := (raw[0] == boundBytesMagic) != (target == "bound") || (target == "legacy" && raw[0] != encBytesMagic)
	if !convert {
		return raw, false, nil
	}
	var next []byte
	if target == "bound" {
		next, err = encryptBoundDKIM(key, plain, id, column)
	} else {
		next, err = EncryptBytes(key, plain)
	}
	if err != nil {
		return nil, false, piiFieldError("cannot encrypt PII", table, column, id)
	}
	check, checkErr := decryptDomainDKIM(key, next, id, column)
	equal := checkErr == nil && bytes.Equal(check, plain)
	clear(check)
	if !equal {
		return nil, false, piiFieldError("PII conversion verification failed", table, column, id)
	}
	return next, true, nil
}

func convertPIIText(key PIIKey, value, target, table, column, id, notification string) (string, bool, error) {
	sealed := value
	var err error
	if notification != "" {
		sealed, err = readPIINotification(value)
		if err != nil {
			return "", false, piiFieldError("invalid private notification envelope", table, column, id)
		}
	}
	if sealed == "" {
		return value, false, nil
	}
	plain, err := decryptBoundPII(key, sealed, table, column, id)
	if err != nil {
		return "", false, piiFieldError("PII authentication failed", table, column, id)
	}
	if notification != "" {
		decoder := json.NewDecoder(strings.NewReader(plain))
		decoder.DisallowUnknownFields()
		var extra any
		var valid bool
		if notification == NotificationKindAccountNotice {
			var e AccountEffect
			valid = decoder.Decode(&e) == nil && e.ValidNotice()
		} else {
			var msg AccountsMessage
			valid = decoder.Decode(&msg) == nil && validAccountsMessage(msg)
		}
		if !valid || decoder.Decode(&extra) != io.EOF {
			return "", false, piiFieldError("invalid private notification payload", table, column, id)
		}
	}
	bound := strings.HasPrefix(sealed, boundPIIPrefix)
	if bound == (target == "bound") && (target != "legacy" || strings.HasPrefix(sealed, piiPrefix)) {
		return value, false, nil
	}
	if target == "bound" {
		sealed, err = encryptBoundPII(key, plain, table, column, id)
	} else {
		sealed, err = EncryptPII(key, plain)
	}
	if err != nil {
		return "", false, piiFieldError("cannot encrypt PII", table, column, id)
	}
	check, checkErr := decryptBoundPII(key, sealed, table, column, id)
	if checkErr != nil || check != plain {
		return "", false, piiFieldError("PII conversion verification failed", table, column, id)
	}
	if notification != "" {
		b, _ := json.Marshal(map[string]string{"sealed": sealed})
		return string(b), true, nil
	}
	return sealed, true, nil
}

func readPIINotification(value string) (string, error) {
	decoder := json.NewDecoder(strings.NewReader(value))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') || !decoder.More() {
		return "", errors.New("invalid envelope")
	}
	token, err = decoder.Token()
	if err != nil || token != "sealed" {
		return "", errors.New("invalid envelope")
	}
	var sealed string
	if decoder.Decode(&sealed) != nil || decoder.More() {
		return "", errors.New("invalid envelope")
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') {
		return "", errors.New("invalid envelope")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF || !strings.HasPrefix(sealed, piiPrefix) {
		return "", errors.New("invalid envelope")
	}
	return sealed, nil
}

// The offline command must not write envelopes until older binaries reject this
// database and every migration for the current schema has completed.
func requirePIIMigrationSchema(ctx context.Context, tx *sql.Tx) error {
	invalid := errors.New("PII migration requires the completed current schema")
	version, _, err := readSchemaVersion(ctx, tx)
	if err != nil || version < CurrentSchemaVersion {
		return invalid
	}
	var marker string
	if tx.QueryRowContext(ctx, `SELECT binary_marker FROM schema_version WHERE version=?`, CurrentSchemaVersion).Scan(&marker) != nil || marker != schemaMigrationCompleteMarker() {
		return invalid
	}
	if len(registeredDataMigrations) == 0 {
		return nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(registeredDataMigrations)), ",")
	args := make([]any, 0, len(registeredDataMigrations))
	for _, migration := range registeredDataMigrations {
		args = append(args, migration.Name)
	}
	var applied int
	if tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM data_migrations WHERE name IN (`+placeholders+`)`, args...).Scan(&applied) != nil || applied != len(registeredDataMigrations) {
		return invalid
	}
	return nil
}

func piiFieldError(reason, table, column, id string) error {
	return fmt.Errorf("%s: table=%s column=%s row=%s", reason, table, column, loghash.ForLog(id))
}
