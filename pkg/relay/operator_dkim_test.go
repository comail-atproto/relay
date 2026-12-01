// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"bufio"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/fsprivacy"
)

func TestOperatorDKIMSelector(t *testing.T) {
	now := time.Date(2026, 4, 17, 23, 45, 0, 0, time.UTC)
	got := OperatorDKIMSelector(now)
	want := "atmos20260417"
	if got != want {
		t.Errorf("OperatorDKIMSelector = %q, want %q", got, want)
	}

	// Non-UTC input must still format in UTC, not the local clock.
	eastern := time.FixedZone("EST", -5*3600)
	now2 := time.Date(2026, 4, 17, 23, 45, 0, 0, eastern) // 2026-04-18 04:45 UTC
	got2 := OperatorDKIMSelector(now2)
	want2 := "atmos20260418"
	if got2 != want2 {
		t.Errorf("OperatorDKIMSelector (non-UTC) = %q, want %q", got2, want2)
	}
}

func TestLoadOrCreateOperatorDKIMKeys_CreatesThenReuses(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "operator-dkim-keys.json")

	now := time.Date(2026, 4, 17, 12, 0, 0, 0, time.UTC)
	k1, firstBoot, err := LoadOrCreateOperatorDKIMKeys(path, "atmos.email", now)
	if err != nil {
		t.Fatalf("LoadOrCreateOperatorDKIMKeys (create): %v", err)
	}
	if !firstBoot {
		t.Error("firstBoot = false on initial generation, want true")
	}
	if k1.Selector != "atmos20260417" {
		t.Errorf("Selector = %q, want atmos20260417", k1.Selector)
	}

	// File perms must be 0600 — this key is as sensitive as the member
	// keys kept in SQLite.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); fsprivacy.ModeBitsObservable && mode != 0o600 {
		t.Errorf("file mode = %o, want 0600", mode)
	}

	// A second call with a DIFFERENT date must return the ORIGINAL selector
	// and keys — the selector is baked on first generation so a UTC-midnight
	// restart can't silently rotate away from the published DNS record.
	laterNow := now.Add(48 * time.Hour)
	k2, firstBoot2, err := LoadOrCreateOperatorDKIMKeys(path, "atmos.email", laterNow)
	if err != nil {
		t.Fatalf("LoadOrCreateOperatorDKIMKeys (reuse): %v", err)
	}
	if firstBoot2 {
		t.Error("firstBoot = true on reload, want false")
	}
	if k2.Selector != k1.Selector {
		t.Errorf("Selector changed on reload: %q -> %q", k1.Selector, k2.Selector)
	}
	if k2.RSAPriv.N.Cmp(k1.RSAPriv.N) != 0 {
		t.Error("RSA key changed on reload")
	}
	if string(k2.EdPriv) != string(k1.EdPriv) {
		t.Error("Ed25519 key changed on reload")
	}
}

func TestLoadOrCreateOperatorDKIMKeys_EmptyDomainRejected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keys.json")
	_, _, err := LoadOrCreateOperatorDKIMKeys(path, "", time.Now())
	if err == nil {
		t.Error("want error for empty domain, got nil")
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Error("key file should not be created when domain is empty")
	}
}

func TestLoadOrCreateOperatorDKIMKeys_CorruptFileRejected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "keys.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := LoadOrCreateOperatorDKIMKeys(path, "atmos.email", time.Now())
	if err == nil {
		t.Error("want error on corrupt file, got nil")
	}
}

func TestFeedbackIDHeader(t *testing.T) {
	tests := []struct {
		name, cat, did, domain, want string
	}{
		{
			"well-formed",
			"transactional",
			"did:plc:abc123xyz",
			"example.com",
			"Feedback-ID: transactional:did-plc-abc123xyz:example.com:comail\r\n",
		},
		{
			"empty category defaults to transactional",
			"",
			"did:web:example.com",
			"example.com",
			"Feedback-ID: transactional:did-web-example.com:example.com:comail\r\n",
		},
		{
			"injection attempt sanitized",
			"transactional",
			"did:plc:xyz\r\nBcc: attacker@evil.com",
			"domain.test",
			"Feedback-ID: transactional:did-plc-xyz--Bcc--attacker-evil.com:domain.test:comail\r\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FeedbackIDHeader(tt.cat, tt.did, tt.domain)
			if got != tt.want {
				t.Errorf("FeedbackIDHeader = %q, want %q", got, tt.want)
			}
			// Header must not contain raw CR/LF outside the terminator.
			body := strings.TrimSuffix(got, "\r\n")
			if strings.ContainsAny(body, "\r\n") {
				t.Errorf("header body contains raw CR/LF: %q", body)
			}
		})
	}
}

// TestOutboundPipeline_FeedbackIDSignedByBothDomains exercises the exact
// order main.go uses: prepend Feedback-ID → dual-domain sign. This is the
// path every outbound relay message walks, so a regression here would break
// FBL routing for the entire pool.
func TestOutboundPipeline_FeedbackIDSignedByBothDomains(t *testing.T) {
	memberKeys, _ := GenerateDKIMKeys("atmos20260417")
	operatorKeys, _ := GenerateDKIMKeys("atmos20260417")

	raw := []byte("From: sender@example.com\r\n" +
		"To: recipient@gmail.com\r\n" +
		"Subject: hi\r\n" +
		"Message-Id: <abc@example.com>\r\n" +
		"Date: Fri, 17 Apr 2026 12:00:00 +0000\r\n" +
		"\r\n" +
		"Hello\r\n")

	stamped := PrependFeedbackID(raw, "transactional", "did:plc:abc123xyz", "example.com")

	// Pipeline invariant: the Feedback-ID header must be in the message
	// BEFORE signing. Otherwise the signature won't cover it and receivers
	// won't trust it.
	r := textproto.NewReader(bufio.NewReader(strings.NewReader(string(stamped))))
	hdr, err := r.ReadMIMEHeader()
	if err != nil {
		t.Fatalf("parse pre-sign headers: %v", err)
	}
	if fb := hdr.Get("Feedback-Id"); fb == "" {
		t.Fatal("Feedback-ID absent before signing")
	}

	signer := NewDualDomainSigner(memberKeys, operatorKeys, "example.com", "atmos.email")
	signed, err := signer.Sign(strings.NewReader(string(stamped)))
	if err != nil {
		t.Fatal(err)
	}

	// Post-sign: Feedback-ID header still present, and every signature
	// covers it.
	r2 := textproto.NewReader(bufio.NewReader(strings.NewReader(string(signed))))
	hdr2, err := r2.ReadMIMEHeader()
	if err != nil {
		t.Fatalf("parse signed headers: %v", err)
	}
	want := "transactional:did-plc-abc123xyz:example.com:comail"
	if got := hdr2.Get("Feedback-Id"); got != want {
		t.Errorf("signed Feedback-ID = %q, want %q", got, want)
	}

	// Every DKIM-Signature should list feedback-id in its h= tag.
	dkimHeaders := hdr2.Values("Dkim-Signature")
	if len(dkimHeaders) != 4 {
		t.Fatalf("DKIM-Signature count = %d, want 4", len(dkimHeaders))
	}
	for i, s := range dkimHeaders {
		if !strings.Contains(strings.ToLower(s), "feedback-id") {
			t.Errorf("DKIM-Signature #%d does not cover feedback-id: %s", i, s)
		}
	}
}

func TestPrependFeedbackID(t *testing.T) {
	msg := []byte("From: test@example.com\r\nSubject: hi\r\n\r\nbody\r\n")
	out := PrependFeedbackID(msg, "transactional", "did:plc:abc", "example.com")

	r := textproto.NewReader(bufio.NewReader(strings.NewReader(string(out))))
	hdr, err := r.ReadMIMEHeader()
	if err != nil {
		t.Fatalf("parse header: %v", err)
	}
	fb := hdr.Get("Feedback-Id")
	if fb == "" {
		t.Fatal("Feedback-ID header not found")
	}
	want := "transactional:did-plc-abc:example.com:comail"
	if fb != want {
		t.Errorf("Feedback-ID = %q, want %q", fb, want)
	}

	// Original From/Subject must still parse (header prepend didn't corrupt
	// the rest of the message).
	if got := hdr.Get("From"); got != "test@example.com" {
		t.Errorf("From = %q after prepend, want test@example.com", got)
	}
	if got := hdr.Get("Subject"); got != "hi" {
		t.Errorf("Subject = %q after prepend, want hi", got)
	}
}
