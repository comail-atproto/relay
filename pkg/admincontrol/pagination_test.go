// SPDX-License-Identifier: AGPL-3.0-or-later

package admincontrol

import (
	"testing"
	"time"
)

func TestCursorRoundTrip(t *testing.T) {
	// Single-key (id only).
	single := Cursor{ID: 4242}
	if got, ok := DecodeCursor(EncodeCursor(single)); !ok || got.ID != 4242 || !got.Time.IsZero() {
		t.Errorf("single-key round-trip = %+v ok=%v, want {ID:4242, zero Time}", got, ok)
	}
	// Compound (timestamp, id) — nanosecond precision preserved.
	ts := time.Unix(1719331200, 123456789).UTC()
	comp := Cursor{ID: 99, Time: ts}
	got, ok := DecodeCursor(EncodeCursor(comp))
	if !ok || got.ID != 99 || !got.Time.Equal(ts) {
		t.Errorf("compound round-trip = %+v ok=%v, want {ID:99, Time:%v}", got, ok, ts)
	}
	// Compound string-key (members.did tie-break) — the key contains ':' (DID),
	// which must survive the encoding.
	keyed := Cursor{Time: ts, Key: "did:plc:abc123xyz"}
	gk, ok := DecodeCursor(EncodeCursor(keyed))
	if !ok || gk.Key != "did:plc:abc123xyz" || !gk.Time.Equal(ts) {
		t.Errorf("string-key round-trip = %+v ok=%v, want {Key:did:plc:abc123xyz, Time:%v}", gk, ok, ts)
	}
	// Soft-fail on bad input (never a 500).
	for _, bad := range []string{"", "!!!notbase64!!!", "Zm9vOmJhcg", "MTIz:bad"} {
		if _, ok := DecodeCursor(bad); ok {
			t.Errorf("DecodeCursor(%q) ok=true, want false (soft-fail to newest page)", bad)
		}
	}
}

func TestKeysetPage(t *testing.T) {
	keyOf := func(n int) Cursor { return Cursor{ID: int64(n)} }

	// Peeked size+1 → trim to size, hasMore, cursor from the last KEPT row.
	page, more, cur := KeysetPage([]int{10, 9, 8}, 2, keyOf)
	if len(page) != 2 || !more || cur == "" {
		t.Fatalf("peek of 3 size 2 → len %d more %v cur %q", len(page), more, cur)
	}
	if c, _ := DecodeCursor(cur); c.ID != 9 {
		t.Errorf("nextCursor points to id %d, want 9 (last kept row)", c.ID)
	}
	// Exactly size → no more, empty cursor.
	if page, more, cur := KeysetPage([]int{10, 9}, 2, keyOf); len(page) != 2 || more || cur != "" {
		t.Errorf("exactly size → len %d more %v cur %q, want 2 false \"\"", len(page), more, cur)
	}
	// Empty → no more.
	if page, more, cur := KeysetPage([]int{}, 2, keyOf); len(page) != 0 || more || cur != "" {
		t.Errorf("empty → len %d more %v cur %q", len(page), more, cur)
	}
}
