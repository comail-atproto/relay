// SPDX-License-Identifier: AGPL-3.0-or-later
package admincontrol

import (
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Cursor holds an ID-only or compound timestamp position. Non-unique sort
// columns need a tie-breaker: ID for integer keys or Key for string keys.
// A non-empty Key takes precedence over ID.
type Cursor struct {
	ID   int64
	Time time.Time // zero for ID-only orderings
	Key  string    // non-empty for timestamp/string-key orderings
}

// EncodeCursor uses base64url around one of three forms:
//
//	<id>
//	<unixNano>:<id>
//	k:<unixNano>:<base64url(key)>
//
// The encoded string key keeps colons in DIDs unambiguous.
func EncodeCursor(c Cursor) string {
	var raw string
	switch {
	case c.Key != "":
		raw = "k:" + strconv.FormatInt(c.Time.UTC().UnixNano(), 10) + ":" +
			base64.RawURLEncoding.EncodeToString([]byte(c.Key))
	case !c.Time.IsZero():
		raw = strconv.FormatInt(c.Time.UTC().UnixNano(), 10) + ":" + strconv.FormatInt(c.ID, 10)
	default:
		raw = strconv.FormatInt(c.ID, 10)
	}
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// DecodeCursor returns ok=false for absent or malformed tokens. Callers start
// from the first page on failure and enforce access scope independently of the cursor.
func DecodeCursor(s string) (Cursor, bool) {
	if s == "" {
		return Cursor{}, false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return Cursor{}, false
	}
	raw := string(b)
	if rest, ok := strings.CutPrefix(raw, "k:"); ok {
		// Compound (timestamp, string-key) form.
		i := strings.IndexByte(rest, ':')
		if i < 0 {
			return Cursor{}, false
		}
		ns, err1 := strconv.ParseInt(rest[:i], 10, 64)
		kb, err2 := base64.RawURLEncoding.DecodeString(rest[i+1:])
		if err1 != nil || err2 != nil {
			return Cursor{}, false
		}
		return Cursor{Time: time.Unix(0, ns).UTC(), Key: string(kb)}, true
	}
	if i := strings.IndexByte(raw, ':'); i >= 0 {
		ns, err1 := strconv.ParseInt(raw[:i], 10, 64)
		id, err2 := strconv.ParseInt(raw[i+1:], 10, 64)
		if err1 != nil || err2 != nil {
			return Cursor{}, false
		}
		return Cursor{ID: id, Time: time.Unix(0, ns).UTC()}, true
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return Cursor{}, false
	}
	return Cursor{ID: id}, true
}

// CursorParam decodes the cursor query parameter, returning ok=false if absent or malformed.
func CursorParam(r *http.Request) (Cursor, bool) {
	return DecodeCursor(r.URL.Query().Get("cursor"))
}

// KeysetPage trims a size+1 result and derives the next cursor from the last
// kept row. A non-positive size defaults to 50; no further page yields an empty cursor.
func KeysetPage[T any](rows []T, size int, keyOf func(T) Cursor) (page []T, hasMore bool, nextCursor string) {
	if size <= 0 {
		size = 50
	}
	if len(rows) > size {
		rows = rows[:size]
		hasMore = true
	}
	if hasMore && len(rows) > 0 {
		nextCursor = EncodeCursor(keyOf(rows[len(rows)-1]))
	}
	return rows, hasMore, nextCursor
}
