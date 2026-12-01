// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// ContentFingerprint is a deterministic, hex-encoded sha256 over a
// normalized (subject, body) pair. Osprey uses it to correlate the
// same campaign across multiple sender DIDs.
//
// These tests pin the normalization contract — any change here has to
// be a considered one because we compare fingerprints across time.

func TestContentFingerprintStableAcrossCalls(t *testing.T) {
	a := ContentFingerprint("Hello World", "body goes here")
	b := ContentFingerprint("Hello World", "body goes here")
	if a != b {
		t.Fatalf("fingerprint not stable: %q vs %q", a, b)
	}
	if len(a) != sha256.Size*2 {
		t.Errorf("fingerprint length = %d, want %d hex chars", len(a), sha256.Size*2)
	}
	// hex-only
	if _, err := hex.DecodeString(a); err != nil {
		t.Errorf("fingerprint not hex: %v", err)
	}
}

func TestContentFingerprintStripsReplyAndForwardPrefixes(t *testing.T) {
	base := ContentFingerprint("Hello World", "body")
	cases := []string{
		"Re: Hello World",
		"RE: Hello World",
		"re: Hello World",
		"Fwd: Hello World",
		"FWD: Hello World",
		"Fw: Hello World",
		"FW: Hello World",
		"Re: Re: Hello World",
		"Fwd: Re: Hello World",
		"RE:RE:  Hello World", // no space after colon, extra whitespace
		"  Re:  Fwd:  Re:  Hello World  ",
	}
	for _, s := range cases {
		got := ContentFingerprint(s, "body")
		if got != base {
			t.Errorf("subject %q → %s, want %s (base)", s, got, base)
		}
	}
}

func TestContentFingerprintDoesNotStripNonReplyPrefixes(t *testing.T) {
	// "Reply" / "Forward" / "Rex" etc. must NOT be stripped — only the
	// conventional Re:/Fwd:/Fw: forms are safe to collapse.
	base := ContentFingerprint("Hello World", "body")
	for _, s := range []string{
		"Reply: Hello World",
		"Forward Hello World",
		"Rex: Hello World",
		"[External] Hello World",
	} {
		got := ContentFingerprint(s, "body")
		if got == base {
			t.Errorf("subject %q unexpectedly normalized to base", s)
		}
	}
}

func TestContentFingerprintIsCaseInsensitive(t *testing.T) {
	a := ContentFingerprint("Hello World", "Body Text")
	b := ContentFingerprint("HELLO WORLD", "BODY TEXT")
	c := ContentFingerprint("hello world", "body text")
	if a != b || b != c {
		t.Errorf("case-insensitive fingerprint mismatch: %s / %s / %s", a, b, c)
	}
}

func TestContentFingerprintCollapsesInternalWhitespace(t *testing.T) {
	a := ContentFingerprint("Hello World", "body")
	b := ContentFingerprint("Hello    World", "body")
	c := ContentFingerprint("Hello\tWorld", "body")
	d := ContentFingerprint("  Hello World  ", "body")
	if a != b || b != c || c != d {
		t.Errorf("whitespace normalization mismatch: %s / %s / %s / %s", a, b, c, d)
	}
}

func TestContentFingerprintBodyTrimsAndLowercases(t *testing.T) {
	a := ContentFingerprint("Hello", "hello body")
	b := ContentFingerprint("Hello", "   hello body   ")
	c := ContentFingerprint("Hello", "\n\nHELLO BODY\n\n")
	if a != b || b != c {
		t.Errorf("body trim/lowercase mismatch: %s / %s / %s", a, b, c)
	}
}

func TestContentFingerprintBodyCollapsesBlankLines(t *testing.T) {
	a := ContentFingerprint("Hello", "para one\n\npara two")
	b := ContentFingerprint("Hello", "para one\n\n\n\n\npara two")
	c := ContentFingerprint("Hello", "para one\n   \n\n\t\npara two")
	if a != b || b != c {
		t.Errorf("blank-line collapse mismatch: %s / %s / %s", a, b, c)
	}
}

func TestContentFingerprintEmptyBody(t *testing.T) {
	// Empty body must produce a deterministic, non-crashing fingerprint.
	got := ContentFingerprint("Hello", "")
	if len(got) != sha256.Size*2 {
		t.Errorf("empty-body fingerprint length = %d, want %d", len(got), sha256.Size*2)
	}
	// Two empty-body calls must match.
	if got != ContentFingerprint("Hello", "") {
		t.Errorf("empty-body fingerprint not stable")
	}
	// Whitespace-only body normalizes to empty.
	if got != ContentFingerprint("Hello", "   \n\n\t   ") {
		t.Errorf("whitespace-only body should normalize to empty")
	}
}

func TestContentFingerprintEmptySubject(t *testing.T) {
	got := ContentFingerprint("", "body")
	if len(got) != sha256.Size*2 {
		t.Errorf("empty-subject fingerprint length = %d, want %d", len(got), sha256.Size*2)
	}
	// Whitespace-only subject normalizes to empty.
	if got != ContentFingerprint("   \t  ", "body") {
		t.Errorf("whitespace-only subject should normalize to empty")
	}
}

func TestContentFingerprintUnicodeSafe(t *testing.T) {
	// Must not crash on invalid UTF-8 bytes.
	invalid := string([]byte{0xff, 0xfe, 0xfd, 0x80, 0x81})
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("ContentFingerprint panicked on invalid UTF-8: %v", r)
		}
	}()
	got := ContentFingerprint("Hello", invalid)
	if len(got) != sha256.Size*2 {
		t.Errorf("invalid-UTF-8 fingerprint length = %d, want %d", len(got), sha256.Size*2)
	}

	// Valid unicode works and is case-normalized for ASCII letters.
	a := ContentFingerprint("Café ☕", "body")
	b := ContentFingerprint("café ☕", "body")
	if a != b {
		t.Errorf("unicode subject case-insensitivity mismatch: %s vs %s", a, b)
	}
}

func TestContentFingerprintDifferentContentDiffers(t *testing.T) {
	a := ContentFingerprint("Hello", "body one")
	b := ContentFingerprint("Hello", "body two")
	c := ContentFingerprint("Goodbye", "body one")
	if a == b || a == c || b == c {
		t.Errorf("different content produced same fingerprint: %s / %s / %s", a, b, c)
	}
}

func TestContentFingerprintCrossSenderCorrelation(t *testing.T) {
	// Two senders firing the *same* spam campaign (subject+body identical
	// modulo normalization) must produce the same fingerprint — this is
	// the whole point of the feature.
	senderA := ContentFingerprint("URGENT: Verify your account", "Click here: http://bad.example/x")
	senderB := ContentFingerprint("Re: URGENT: Verify your account", "  Click here: http://bad.example/x  ")
	senderC := ContentFingerprint("urgent:    verify your account", "CLICK HERE: http://bad.example/x")
	if senderA != senderB || senderB != senderC {
		t.Errorf("same-campaign fingerprints diverged: %s / %s / %s", senderA, senderB, senderC)
	}
}

// Sanity: the fingerprint of a known-good input must be hex-decodable
// and exactly 32 bytes — catches any accidental encoding regression.
func TestContentFingerprintHexShape(t *testing.T) {
	got := ContentFingerprint("x", "y")
	if strings.ContainsAny(got, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		t.Errorf("fingerprint contains uppercase hex: %q", got)
	}
	raw, err := hex.DecodeString(got)
	if err != nil {
		t.Fatalf("hex decode: %v", err)
	}
	if len(raw) != sha256.Size {
		t.Errorf("decoded length = %d, want %d", len(raw), sha256.Size)
	}
}
