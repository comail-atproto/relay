// SPDX-License-Identifier: AGPL-3.0-or-later

package enroll

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// fakeLookuper is a test double for the TXT resolver. Tests hand it a map
// from query name → TXT records. Missing names return ErrNoSuchDomain; the
// verifier treats that as "record not found" rather than a transient error.
type fakeLookuper struct {
	records map[string][]string
	err     error // override — if non-nil, all lookups fail with this
}

func (f *fakeLookuper) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if f.err != nil {
		return nil, f.err
	}
	if rs, ok := f.records[name]; ok {
		return rs, nil
	}
	return nil, ErrNoSuchDomain
}

func TestDomainVerifier_HappyPath(t *testing.T) {
	lk := &fakeLookuper{
		records: map[string][]string{
			"_atmos-enroll.example.com": {"atmos-verify=happy-token-123"},
		},
	}
	v := NewDomainVerifier(lk, 2*time.Second)
	if err := v.Verify(context.Background(), "example.com", "happy-token-123"); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestDomainVerifier_RecordMissing(t *testing.T) {
	lk := &fakeLookuper{records: map[string][]string{}}
	v := NewDomainVerifier(lk, 2*time.Second)
	err := v.Verify(context.Background(), "missing.example.com", "any-token")
	if err == nil {
		t.Fatal("expected error when TXT record is absent")
	}
	if !errors.Is(err, ErrNoTXTRecord) {
		t.Errorf("err = %v, want ErrNoTXTRecord", err)
	}
}

func TestDomainVerifier_WrongToken(t *testing.T) {
	lk := &fakeLookuper{
		records: map[string][]string{
			"_atmos-enroll.wrong.example.com": {"atmos-verify=different-token"},
		},
	}
	v := NewDomainVerifier(lk, 2*time.Second)
	err := v.Verify(context.Background(), "wrong.example.com", "expected-token")
	if err == nil {
		t.Fatal("expected error when TXT token doesn't match")
	}
	if !errors.Is(err, ErrTokenMismatch) {
		t.Errorf("err = %v, want ErrTokenMismatch", err)
	}
}

func TestDomainVerifier_IgnoresUnrelatedRecords(t *testing.T) {
	// Real-world zones have SPF, DMARC, or other TXT records at the same
	// label. We only care about the atmos-verify= line. Pinning that a
	// noise record doesn't cause the real match to be missed.
	lk := &fakeLookuper{
		records: map[string][]string{
			"_atmos-enroll.multi.example.com": {
				"v=spf1 -all",
				"atmos-verify=correct",
				"random=garbage",
			},
		},
	}
	v := NewDomainVerifier(lk, 2*time.Second)
	if err := v.Verify(context.Background(), "multi.example.com", "correct"); err != nil {
		t.Errorf("Verify: %v (should match second TXT record)", err)
	}
}

func TestDomainVerifier_TrimsWhitespace(t *testing.T) {
	// Some DNS control panels add whitespace or quote characters around
	// the TXT record value. The verifier is permissive about these cosmetic
	// variations so users don't get stuck because their registrar added a
	// trailing space.
	lk := &fakeLookuper{
		records: map[string][]string{
			"_atmos-enroll.ws.example.com": {"  atmos-verify=trim-me   "},
		},
	}
	v := NewDomainVerifier(lk, 2*time.Second)
	if err := v.Verify(context.Background(), "ws.example.com", "trim-me"); err != nil {
		t.Errorf("Verify should tolerate whitespace: %v", err)
	}
}

func TestDomainVerifier_PropagatesTransientError(t *testing.T) {
	// When the resolver itself fails (SERVFAIL, I/O timeout), the verifier
	// must surface a retryable error — distinct from "record missing" so
	// the caller can render "try again" rather than "the record isn't
	// there".
	lk := &fakeLookuper{err: errors.New("SERVFAIL: upstream DNS failure")}
	v := NewDomainVerifier(lk, 2*time.Second)
	err := v.Verify(context.Background(), "flaky.example.com", "t")
	if err == nil {
		t.Fatal("expected transient error to propagate")
	}
	if errors.Is(err, ErrNoTXTRecord) || errors.Is(err, ErrTokenMismatch) {
		t.Errorf("transient error misclassified as definitive: %v", err)
	}
	if !strings.Contains(err.Error(), "SERVFAIL") {
		t.Errorf("transient error should preserve underlying cause, got: %v", err)
	}
}

func TestDomainVerifier_UsesCorrectRecordName(t *testing.T) {
	// The record lives at `_atmos-enroll.<domain>` — underscored to make
	// it a dedicated, non-conflicting label. Pin the exact name so a
	// refactor can't silently change where we look.
	var queried string
	lk := &fakeLookuper{}
	wrapped := lookuperFunc(func(ctx context.Context, name string) ([]string, error) {
		queried = name
		return lk.LookupTXT(ctx, name)
	})
	v := NewDomainVerifier(wrapped, 2*time.Second)
	_ = v.Verify(context.Background(), "host.example.com", "t")
	if queried != "_atmos-enroll.host.example.com" {
		t.Errorf("queried name = %q, want _atmos-enroll.host.example.com", queried)
	}
}

func TestDomainVerifier_RespectsContext(t *testing.T) {
	// Caller-supplied cancellation must abort the lookup — the verifier
	// applies its own timeout but must not swallow an outer cancel.
	lk := lookuperFunc(func(ctx context.Context, name string) ([]string, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	v := NewDomainVerifier(lk, 5*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := v.Verify(ctx, "example.com", "t")
	if err == nil {
		t.Fatal("expected context.Canceled-derived error")
	}
}

// lookuperFunc is a function adapter for TXTLookuper so tests can inline
// custom behavior (e.g., capturing the queried name) without a full struct.
type lookuperFunc func(ctx context.Context, name string) ([]string, error)

func (f lookuperFunc) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return f(ctx, name)
}

func TestNewToken_UniqueAndUrlSafe(t *testing.T) {
	// Tokens go in URLs and DNS TXT values — must contain only URL-safe and
	// DNS-text-safe characters. 32 hex chars = 128 bits of entropy; plenty.
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		tok, err := NewToken()
		if err != nil {
			t.Fatalf("NewToken: %v", err)
		}
		if seen[tok] {
			t.Fatalf("NewToken collision: %q", tok)
		}
		seen[tok] = true
		if len(tok) < 24 {
			t.Errorf("token too short (%d chars): %q", len(tok), tok)
		}
		for _, c := range tok {
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
				t.Errorf("token contains unsafe char %q: %q", c, tok)
				break
			}
		}
	}
}
