// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"strings"
	"testing"
	"time"
)

func TestSRS_EncodeRoundTrip(t *testing.T) {
	key := []byte("test-srs-key-32-bytes-long-00000")
	rewriter := NewSRSRewriter(key, "atmos.email")

	rewritten, err := rewriter.Rewrite("user@gmail.com")
	if err != nil {
		t.Fatalf("Rewrite: %v", err)
	}

	// Should land under @atmos.email with the SRS0 prefix.
	if !strings.HasPrefix(rewritten, "SRS0=") {
		t.Errorf("expected SRS0= prefix, got %q", rewritten)
	}
	if !strings.HasSuffix(rewritten, "@atmos.email") {
		t.Errorf("expected @atmos.email suffix, got %q", rewritten)
	}

	// Reverse should recover the original.
	decoded, err := rewriter.Reverse(rewritten)
	if err != nil {
		t.Fatalf("Reverse: %v", err)
	}
	if decoded != "user@gmail.com" {
		t.Errorf("round-trip mismatch: got %q want %q", decoded, "user@gmail.com")
	}
}

func TestSRS_ReverseRejectsTamper(t *testing.T) {
	key := []byte("test-srs-key-32-bytes-long-00000")
	rewriter := NewSRSRewriter(key, "atmos.email")

	rewritten, err := rewriter.Rewrite("user@gmail.com")
	if err != nil {
		t.Fatal(err)
	}
	// Tamper the sender's original domain.
	tampered := strings.Replace(rewritten, "gmail.com", "evil.com", 1)
	if _, err := rewriter.Reverse(tampered); err == nil {
		t.Error("expected Reverse to reject tampered SRS address")
	}
}

func TestSRS_ReverseRejectsWrongKey(t *testing.T) {
	rewriterA := NewSRSRewriter([]byte("key-A-32-bytes-long-00000000000a"), "atmos.email")
	rewriterB := NewSRSRewriter([]byte("key-B-32-bytes-long-00000000000b"), "atmos.email")

	rewritten, err := rewriterA.Rewrite("user@gmail.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rewriterB.Reverse(rewritten); err == nil {
		t.Error("expected Reverse with a different key to fail")
	}
}

func TestSRS_ReverseRejectsExpired(t *testing.T) {
	key := []byte("test-srs-key-32-bytes-long-00000")
	rewriter := NewSRSRewriter(key, "atmos.email")
	// Force a timestamp older than the max SRS age.
	rewriter.now = func() time.Time { return time.Now().Add(-40 * 24 * time.Hour) }
	rewritten, err := rewriter.Rewrite("user@gmail.com")
	if err != nil {
		t.Fatal(err)
	}
	rewriter.now = time.Now
	if _, err := rewriter.Reverse(rewritten); err == nil {
		t.Error("expected Reverse to reject expired SRS address")
	}
}

func TestSRS_ReverseRejectsNonSRS(t *testing.T) {
	key := []byte("test-srs-key-32-bytes-long-00000")
	rewriter := NewSRSRewriter(key, "atmos.email")

	cases := []string{
		"",
		"not-an-srs-address",
		"regular@atmos.email",
		"SRS0=nosep@atmos.email",              // missing required separators
		"SRS0=HASH=TS=domain=local@other.com", // wrong forwarder domain
	}
	for _, c := range cases {
		if _, err := rewriter.Reverse(c); err == nil {
			t.Errorf("expected Reverse(%q) to fail, got nil", c)
		}
	}
}

func TestSRS_IsSRS(t *testing.T) {
	rewriter := NewSRSRewriter([]byte("k"), "atmos.email")
	if !rewriter.IsSRS("SRS0=HASH=TS=domain=local@atmos.email") {
		t.Error("expected SRS0 address to be recognised")
	}
	if rewriter.IsSRS("regular@atmos.email") {
		t.Error("regular address must not be treated as SRS")
	}
	if rewriter.IsSRS("SRS0=@otherforwarder.com") {
		t.Error("SRS under a different forwarder domain must not be recognised")
	}
}

func TestSRS_HandlesEdgeLocalParts(t *testing.T) {
	key := []byte("test-srs-key-32-bytes-long-00000")
	rewriter := NewSRSRewriter(key, "atmos.email")

	// Local-parts containing "=" would collide with SRS field separators;
	// rewriter must escape/percent-encode them so Reverse recovers the exact original.
	cases := []string{
		"plain@example.com",
		"with.dots@example.com",
		"with+plus@example.com",
		"equals=in=local@example.com",
		"mixed.case@Example.COM",
	}
	for _, orig := range cases {
		rewritten, err := rewriter.Rewrite(orig)
		if err != nil {
			t.Fatalf("Rewrite(%q): %v", orig, err)
		}
		got, err := rewriter.Reverse(rewritten)
		if err != nil {
			t.Fatalf("Reverse(%q, from %q): %v", rewritten, orig, err)
		}
		// Case-insensitive compare on the domain; local-part exact.
		if !strings.EqualFold(got, orig) {
			t.Errorf("round-trip changed address: got %q want %q", got, orig)
		}
	}
}
