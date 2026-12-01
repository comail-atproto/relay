// SPDX-License-Identifier: AGPL-3.0-or-later

package loghash

import (
	"strings"
	"testing"
)

func TestForLog(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", "<empty>"},
		// Stable hash of the literal string "did:plc:abcdefghijklmnopqrstuvwx"
		// — pinned so a copy-paste typo in the constant set off a test.
		{"plc", "did:plc:abcdefghijklmnopqrstuvwx", "e253131024780eb9"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ForLog(tc.in); got != tc.want {
				t.Errorf("ForLog(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestForLogStability(t *testing.T) {
	// Two identical inputs must hash identically — that's the whole point
	// of the function (operator log-line correlation).
	a := ForLog("did:plc:zzzzzzzzzzzzzzzzzzzzzzzz")
	b := ForLog("did:plc:zzzzzzzzzzzzzzzzzzzzzzzz")
	if a != b {
		t.Errorf("ForLog not deterministic: %q != %q", a, b)
	}
}

func TestForLogDistinguishability(t *testing.T) {
	// Different inputs must produce different hashes (modulo the 64-bit
	// truncation collision rate, which is astronomical at our scale).
	a := ForLog("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")
	b := ForLog("did:plc:bbbbbbbbbbbbbbbbbbbbbbbb")
	if a == b {
		t.Errorf("ForLog should distinguish distinct DIDs, both got %q", a)
	}
}

func TestForLogPrefixLen(t *testing.T) {
	// Pinned at 16 hex chars (64 bits). Any future tweak should be
	// deliberate and should bump every grafana panel that aggregates
	// on hash prefixes — fail loudly here so it can't drift.
	got := ForLog("anything")
	if len(got) != prefixLen {
		t.Errorf("ForLog length = %d, want %d", len(got), prefixLen)
	}
}

// setTestSalt installs a deterministic salt so the address-redaction
// tests below don't depend on package state from a prior test run.
func setTestSalt(t *testing.T) {
	t.Helper()
	SetSalt([]byte("test-salt-32-bytes-deadbeef-1234"))
	t.Cleanup(func() { SetSalt(nil) })
}

func TestRecipient_DomainPreservedLocalRedacted(t *testing.T) {
	setTestSalt(t)
	got := Recipient("member@example.com")
	if !strings.HasPrefix(got, "h") {
		t.Errorf("Recipient = %q, want h-prefixed", got)
	}
	if !strings.HasSuffix(got, "@example.com") {
		t.Errorf("Recipient = %q, want @example.com suffix", got)
	}
	if strings.Contains(got, "member") {
		t.Errorf("Recipient = %q leaks local-part", got)
	}
}

func TestRecipient_DomainLowercased(t *testing.T) {
	setTestSalt(t)
	if got := Recipient("member@Example.COM"); !strings.HasSuffix(got, "@example.com") {
		t.Errorf("Recipient = %q, want lowercased domain", got)
	}
}

func TestRecipient_DeterministicAndDistinct(t *testing.T) {
	setTestSalt(t)
	a := Recipient("member@example.com")
	b := Recipient("member@example.com")
	if a != b {
		t.Errorf("Recipient not deterministic: %q vs %q", a, b)
	}
	if Recipient("alice@example.com") == a {
		t.Errorf("Recipient collision between distinct locals")
	}
	if Recipient("member@other.com") == a {
		t.Errorf("Recipient should differ when domain differs (different suffix)")
	}
}

func TestRecipient_MalformedFallsBackToMember(t *testing.T) {
	setTestSalt(t)
	for _, in := range []string{"not-an-email", "@no-local", "no-domain@"} {
		got := Recipient(in)
		if !strings.HasPrefix(got, "m") {
			t.Errorf("Recipient(%q) = %q, want m-prefixed Member fallback", in, got)
		}
	}
}

func TestRecipient_Empty(t *testing.T) {
	setTestSalt(t)
	if got := Recipient(""); got != "<empty>" {
		t.Errorf("Recipient(\"\") = %q, want <empty>", got)
	}
}

func TestMember_FullRedactionNoDomain(t *testing.T) {
	setTestSalt(t)
	got := Member("member@gmail.com")
	if !strings.HasPrefix(got, "m") {
		t.Errorf("Member = %q, want m-prefixed", got)
	}
	if strings.Contains(got, "@") || strings.Contains(got, "gmail") {
		t.Errorf("Member = %q leaks domain", got)
	}
	if len(got) != 1+prefixLen {
		t.Errorf("Member length = %d, want %d", len(got), 1+prefixLen)
	}
}

func TestMember_CaseInsensitive(t *testing.T) {
	setTestSalt(t)
	if Member("Member@Gmail.com") != Member("member@gmail.com") {
		t.Errorf("Member should be case-insensitive")
	}
}

func TestSaltChangeChangesOutput(t *testing.T) {
	SetSalt([]byte("salt-A-................................"))
	a := Recipient("member@example.com")
	SetSalt([]byte("salt-B-................................"))
	b := Recipient("member@example.com")
	t.Cleanup(func() { SetSalt(nil) })
	if a == b {
		t.Errorf("Recipient output should differ across salts: both %q", a)
	}
}

func TestEmptySalt_StillRedactsViaFallback(t *testing.T) {
	// Without a salt the helpers fall back to unsalted SHA-256. The
	// fallback is weak but must NEVER return plaintext — that's the
	// invariant we care about most.
	SetSalt(nil)
	if got := Recipient("member@example.com"); strings.Contains(got, "member") {
		t.Errorf("Recipient with no salt leaked local-part: %q", got)
	}
	if got := Member("member@gmail.com"); strings.Contains(got, "member") || strings.Contains(got, "gmail") {
		t.Errorf("Member with no salt leaked: %q", got)
	}
}

func TestRedactURL(t *testing.T) {
	// A webhook URL embeds its secret in the path (Slack/Discord incoming
	// webhook) and sometimes the query (rotation tokens). The redacted
	// form must keep only scheme://host so the secret substring is gone.
	const secretPath = "T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"
	const secretQuery = "token=deadbeefsecrettokenvalue"
	cases := []struct {
		name      string
		in        string
		want      string
		secretSub string // must NOT appear anywhere in the output
	}{
		{
			name:      "slack_incoming_webhook_strips_path",
			in:        "https://hooks.slack.com/services/" + secretPath,
			want:      "https://hooks.slack.com",
			secretSub: secretPath,
		},
		{
			name:      "userinfo_stripped",
			in:        "https://user:pa55w0rd@git.example.com/hooks/rotate?token=abc123",
			want:      "https://git.example.com",
			secretSub: "pa55w0rd",
		},
		{
			name:      "query_stripped",
			in:        "https://ntfy.example.com/topic?" + secretQuery,
			want:      "https://ntfy.example.com",
			secretSub: secretQuery,
		},
		{name: "host_and_port_preserved", in: "http://localhost:8080/hook/secret", want: "http://localhost:8080", secretSub: "secret"},
		{name: "empty", in: "", want: "invalid-url", secretSub: ""},
		{name: "no_scheme", in: "hooks.slack.com/services/X", want: "invalid-url", secretSub: ""},
		{name: "no_host", in: "https:///services/X", want: "invalid-url", secretSub: ""},
		{name: "malformed_garbage", in: "://not a url at all", want: "invalid-url", secretSub: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := RedactURL(tc.in)
			if got != tc.want {
				t.Errorf("RedactURL(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if tc.secretSub != "" && strings.Contains(got, tc.secretSub) {
				t.Errorf("RedactURL(%q) = %q leaks secret substring %q", tc.in, got, tc.secretSub)
			}
		})
	}
}

func TestScrubAddresses_Empty(t *testing.T) {
	if got := ScrubAddresses(""); got != "" {
		t.Errorf("ScrubAddresses(\"\") = %q, want \"\"", got)
	}
}

func TestScrubAddresses_CleanStringUnchanged(t *testing.T) {
	// An error string with no embedded address must pass through
	// verbatim — status codes, human-readable prose, everything.
	setTestSalt(t)
	in := "550 5.1.1 user unknown — relay denied"
	got := ScrubAddresses(in)
	if got != in {
		t.Errorf("ScrubAddresses clean string changed: got %q, want %q", got, in)
	}
}

func TestScrubAddresses_RedactsEmbeddedAddress(t *testing.T) {
	setTestSalt(t)
	// The canonical leak shape: a remote MX 5xx rejection that echoes
	// the full recipient address in angle brackets.
	in := "550 5.1.1 <alice@example.com> user unknown"
	got := ScrubAddresses(in)
	if strings.Contains(got, "alice") {
		t.Errorf("ScrubAddresses leaked local-part: %q", got)
	}
	if !strings.Contains(got, "@example.com") {
		t.Errorf("ScrubAddresses dropped domain: %q", got)
	}
	if !strings.HasPrefix(got, "550 5.1.1 <h") {
		t.Errorf("ScrubAddresses mangled status/bracket prefix: %q", got)
	}
	if !strings.HasSuffix(got, "> user unknown") {
		t.Errorf("ScrubAddresses mangled trailing prose: %q", got)
	}
}

func TestScrubAddresses_PreservesStatusCodesAndProse(t *testing.T) {
	setTestSalt(t)
	in := "450 4.1.2 <bob@sub.example.co.uk> relay denied: try again later"
	got := ScrubAddresses(in)
	if !strings.HasPrefix(got, "450 4.1.2 <h") {
		t.Errorf("status code / bracket prefix lost: %q", got)
	}
	if !strings.HasSuffix(got, "> relay denied: try again later") {
		t.Errorf("trailing prose lost: %q", got)
	}
	if strings.Contains(got, "bob") {
		t.Errorf("local-part leaked: %q", got)
	}
	if !strings.Contains(got, "@sub.example.co.uk") {
		t.Errorf("domain lost: %q", got)
	}
}

func TestScrubAddresses_MultipleAddresses(t *testing.T) {
	setTestSalt(t)
	in := "forwarded from <alice@a.test> to <bob@b.test> — both rejected"
	got := ScrubAddresses(in)
	if strings.Contains(got, "alice") || strings.Contains(got, "bob") {
		t.Errorf("local-part leaked: %q", got)
	}
	if !strings.Contains(got, "@a.test") || !strings.Contains(got, "@b.test") {
		t.Errorf("domain lost: %q", got)
	}
}

func TestScrubAddresses_SameAddressSameHash(t *testing.T) {
	setTestSalt(t)
	in := "first <alice@example.com> then again <alice@example.com>"
	got := ScrubAddresses(in)
	// Two occurrences of the same address must produce the same
	// redacted token so operators can correlate.
	first := strings.Index(got, "h")
	if first < 0 {
		t.Fatalf("no redacted token found: %q", got)
	}
	redacted := got[first:]
	end := strings.Index(redacted, ">")
	if end < 0 {
		t.Fatalf("no closing bracket: %q", got)
	}
	token := redacted[:end]
	if strings.Count(got, token) != 2 {
		t.Errorf("same address did not produce same hash: %q (token %q)", got, token)
	}
}

func TestScrubAddresses_NoFalsePositiveOnStatusCodes(t *testing.T) {
	setTestSalt(t)
	// "5.1.1" has no @ sign and must not be touched.
	in := "550 5.1.1 mailbox unavailable"
	got := ScrubAddresses(in)
	if got != in {
		t.Errorf("ScrubAddresses touched a non-address string: got %q, want %q", got, in)
	}
}

func TestScrubAddresses_BareAddressWithoutBrackets(t *testing.T) {
	setTestSalt(t)
	// Some remote errors embed the address without angle brackets.
	in := "550 5.1.1 alice@example.com user unknown"
	got := ScrubAddresses(in)
	if strings.Contains(got, "alice") {
		t.Errorf("local-part leaked: %q", got)
	}
	if !strings.Contains(got, "@example.com") {
		t.Errorf("domain lost: %q", got)
	}
	if !strings.HasPrefix(got, "550 5.1.1 h") {
		t.Errorf("status prefix lost: %q", got)
	}
	if !strings.HasSuffix(got, " user unknown") {
		t.Errorf("trailing prose lost: %q", got)
	}
}
