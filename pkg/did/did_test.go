// SPDX-License-Identifier: AGPL-3.0-or-later

package did

import (
	"strings"
	"testing"
)

func TestValid(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want bool
	}{
		// did:plc happy path
		{"plc valid 24-char", "did:plc:abcdefghijklmnopqrstuvwx", true},
		{"plc with digits", "did:plc:aabbccdd2233445566777722", true},

		// did:plc invalid
		{"plc too short", "did:plc:short", false},
		{"plc too long", "did:plc:abcdefghijklmnopqrstuvwxyz", false},
		{"plc uppercase", "did:plc:ABCDEFGHIJKLMNOPQRSTUVWX", false},
		{"plc bad charset (1)", "did:plc:abcdefghijklmnopqrstuvw1", false},
		{"plc bad charset (8)", "did:plc:abcdefghijklmnopqrstuvw8", false},

		// did:web happy paths — the % case is the regression #247 closes
		{"web simple", "did:web:example.com", true},
		{"web with subdomain", "did:web:foo.bar.example.com", true},
		{"web with port via %3A", "did:web:example.com%3A8080", true},
		{"web with path via colon", "did:web:example.com:user:alice", true},
		{"web max length", "did:web:" + strings.Repeat("a", MaxLength-len("did:web:")), true},

		// did:web invalid
		{"web empty host", "did:web:", false},
		{"web with slash", "did:web:example.com/path", false},
		{"web with space", "did:web:example .com", false},
		{"web over MaxLength", "did:web:" + strings.Repeat("a", MaxLength), false},

		// Other rejections
		{"empty string", "", false},
		{"non-DID", "https://example.com", false},
		{"unknown method", "did:foo:bar", false},
		{"prefix-only", "did:plc:", false},
		{"trailing newline plc", "did:plc:abcdefghijklmnopqrstuvwx\n", false},
		{"trailing newline web", "did:web:example.com\n", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Valid(tc.in); got != tc.want {
				t.Errorf("Valid(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestMaxLengthIsBytes(t *testing.T) {
	// MaxLength applies to the byte length, not rune count. Verify that
	// a multi-byte UTF-8 input that exceeds MaxLength in bytes is rejected
	// even if its rune count is under the cap.
	multibyte := "did:web:" + strings.Repeat("é", MaxLength) // each é is 2 bytes
	if Valid(multibyte) {
		t.Error("multi-byte input over MaxLength bytes should be rejected")
	}
}
