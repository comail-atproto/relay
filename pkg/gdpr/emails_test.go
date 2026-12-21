// SPDX-License-Identifier: AGPL-3.0-or-later

package gdpr

import (
	"testing"
	"time"
)

func TestURLBuilder_AbsoluteJoin(t *testing.T) {
	cases := []struct {
		name       string
		publicBase string
		method     func(*URLBuilder) string
		want       string
	}{
		{"reactivate happy path", "https://comail.at", (*URLBuilder).Reactivate, "https://comail.at/account/settings"},
		{"export during cooldown", "https://comail.at", (*URLBuilder).ExportDuringCooldown, "https://comail.at/account/settings/data-export"},
		{"retention", "https://comail.at", (*URLBuilder).Retention, "https://comail.at/privacy/data-deletion"},
		{"trims trailing slash", "https://comail.at/", (*URLBuilder).Reactivate, "https://comail.at/account/settings"},
		{"empty base falls back to relative", "", (*URLBuilder).Reactivate, "/account/settings"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := &URLBuilder{PublicBase: tc.publicBase}
			got := tc.method(b)
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestFormatDeletionDate_UTC(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skipf("America/New_York not in tzdata: %v", err)
	}
	in := time.Date(2026, 5, 26, 23, 30, 0, 0, loc) // 03:30 UTC on the 27th
	if got := FormatDeletionDate(in); got != "2026-05-27" {
		t.Errorf("got %q, want 2026-05-27", got)
	}
}
