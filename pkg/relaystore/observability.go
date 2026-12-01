// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"strings"
)

// BusyRecorder is the narrow interface the Store needs to count
// SQLITE_BUSY errors at hot-path writers, without taking a hard
// dependency on Prometheus types in the relaystore package.
// *relay.Metrics implements this; cmd/relay wires it via
// SetBusyRecorder during construction.
type BusyRecorder interface {
	IncBusyError(op string)
}

// SetBusyRecorder installs the busy-error recorder. Calling more
// than once replaces the previous recorder; safe to call once
// during wiring before the Store sees any traffic.
func (s *Store) SetBusyRecorder(r BusyRecorder) {
	s.busyRecorder = r
}

// recordIfBusy is a small helper that callers use to classify a
// freshly-returned error from a sql.DB call. Returns the error
// unchanged so call sites can chain it inline.
func (s *Store) recordIfBusy(op string, err error) error {
	if err != nil && s.busyRecorder != nil && IsSQLiteBusy(err) {
		s.busyRecorder.IncBusyError(op)
	}
	return err
}

// PoolStats is a Store-level snapshot of *sql.DB pool counters
// suitable for emitting as Prometheus gauges. Returned each time
// SampleStats is called so a caller in cmd/relay can drive a
// periodic update loop without exposing *sql.DB outside the
// package.
type PoolStats struct {
	OpenConnections    int
	InUse              int
	Idle               int
	WaitCount          int64
	WaitDurationSecond float64
}

// SampleStats reads sql.DB.Stats() and converts it into a
// transport-friendly snapshot. Cheap to call (atomic loads under
// the hood); cmd/relay should poll this every ~10s and forward
// the values into the Prometheus gauges defined in
// internal/relay/metrics.go.
//
// Why we expose sql.DB.Stats() rather than wrapping every Exec /
// Query call site: the relay has 90+ DB call sites across the
// store package, and SQLITE_BUSY errors that escape the 5s
// busy_timeout PRAGMA are rare. The pool stats are a near-perfect
// proxy: WaitCount climbing means contention is brewing, even
// before any error escapes; InUse near MaxOpenConns means the
// next caller will wait. Combined with BusyErrorClassify on the
// hot writers, this gives operators a complete picture without
// touching every callsite.
func (s *Store) SampleStats() PoolStats {
	st := s.db.Stats()
	return PoolStats{
		OpenConnections:    st.OpenConnections,
		InUse:              st.InUse,
		Idle:               st.Idle,
		WaitCount:          st.WaitCount,
		WaitDurationSecond: st.WaitDuration.Seconds(),
	}
}

// IsSQLiteBusy reports whether an error returned from modernc/sqlite
// is a SQLITE_BUSY or locked condition. modernc does NOT export a
// typed sentinel for these (the official driver wraps them as
// *sqlite.Error but the value is unexported), so we fall back to
// a robust substring match on the well-known reason strings.
//
// Used by store-level helpers to increment metrics.SQLiteBusyErrors
// at the hot-path writers (InsertMessage, UpdateMessageStatus,
// IncrementSendCount, RecordRateCount). False positives are
// effectively impossible: these phrases are reserved by SQLite for
// busy/locked conditions and don't appear in unrelated driver errors.
func IsSQLiteBusy(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "database is locked"):
		return true
	case strings.Contains(s, "database table is locked"):
		return true
	case strings.Contains(s, "sqlite_busy"):
		return true
	case strings.Contains(s, "(5)"):
		// modernc surfaces SQLITE_BUSY = 5 with a "(5)" suffix.
		// Bare "(5)" matches too eagerly on its own; require the
		// "locked"/"busy" keyword adjacent to avoid false positives
		// against e.g. constraint codes.
		return strings.Contains(s, "busy") || strings.Contains(s, "locked")
	}
	return false
}
