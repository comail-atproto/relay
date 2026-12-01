// SPDX-License-Identifier: AGPL-3.0-or-later

package relaystore

import (
	"testing"
	"time"
)

func TestResolveFoundingCutoff(t *testing.T) {
	def := mustParseCutoffTime(FoundingMemberCutoff)

	cases := []struct {
		name string
		env  string
		want time.Time
	}{
		{"unset → default", "", def},
		{"blank/whitespace → default", "   ", def},
		{"valid RFC3339 override is used", "2027-03-01T00:00:00Z", time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)},
		{"override with surrounding whitespace is trimmed", "  2027-03-01T00:00:00Z  ", time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)},
		{"non-UTC offset normalised to UTC", "2027-03-01T00:00:00+05:00", time.Date(2027, 2, 28, 19, 0, 0, 0, time.UTC)},
		{"malformed → default (no panic)", "not-a-timestamp", def},
		{"date-only (not RFC3339) → default", "2027-03-01", def},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := resolveFoundingCutoff(c.env)
			if !got.Equal(c.want) {
				t.Errorf("resolveFoundingCutoff(%q) = %s, want %s", c.env, got.Format(time.RFC3339), c.want.Format(time.RFC3339))
			}
			if got.Location() != time.UTC {
				t.Errorf("resolveFoundingCutoff(%q) location = %s, want UTC", c.env, got.Location())
			}
		})
	}
}

// The test process has no ATMOS_FOUNDER_CUTOFF override.
func TestFoundingCutoff_DefaultIsFrozenConst(t *testing.T) {
	want := mustParseCutoffTime(FoundingMemberCutoff)
	if !FoundingCutoff().Equal(want) {
		t.Errorf("FoundingCutoff() = %s, want default %s", FoundingCutoff().Format(time.RFC3339), want.Format(time.RFC3339))
	}
}
