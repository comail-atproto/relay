// SPDX-License-Identifier: AGPL-3.0-or-later

package webhooks

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestTruncateDeliveryError_Boundaries(t *testing.T) {
	if deliveryErrorMaxRunes != 200 {
		t.Fatalf("deliveryErrorMaxRunes = %d, tests assume 200", deliveryErrorMaxRunes)
	}
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "empty unchanged",
			in:   "",
			want: "",
		},
		{
			name: "199 runes unchanged",
			in:   strings.Repeat("a", 199),
			want: strings.Repeat("a", 199),
		},
		{
			name: "exactly 200 runes unchanged, no ellipsis",
			in:   strings.Repeat("a", 200),
			want: strings.Repeat("a", 200),
		},
		{
			name: "201 runes truncated to 199 content runes plus ellipsis",
			in:   strings.Repeat("a", 201),
			want: strings.Repeat("a", 199) + "…",
		},
		{
			// A rune limit must leave this multibyte input unchanged.
			name: "200 multibyte runes (400 bytes) unchanged",
			in:   strings.Repeat("é", 200),
			want: strings.Repeat("é", 200),
		},
		{
			// Keep the first emoji whole at the final content-rune boundary.
			name: "multibyte runes straddling the boundary",
			in:   strings.Repeat("a", 198) + "🦀🦀🦀",
			want: strings.Repeat("a", 198) + "🦀" + "…",
		},
		{
			name: "201 four-byte emoji truncated to 199 plus ellipsis",
			in:   strings.Repeat("🦀", 201),
			want: strings.Repeat("🦀", 199) + "…",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := TruncateDeliveryError(tc.in)
			if got != tc.want {
				t.Errorf("TruncateDeliveryError(%d runes) = %q (%d runes), want %q (%d runes)",
					len([]rune(tc.in)), got, len([]rune(got)), tc.want, len([]rune(tc.want)))
			}
			if !utf8.ValidString(got) {
				t.Errorf("output is not valid UTF-8: %q", got)
			}
			if n := len([]rune(got)); n > deliveryErrorMaxRunes {
				t.Errorf("output = %d runes, exceeds cap %d", n, deliveryErrorMaxRunes)
			}
		})
	}
}
