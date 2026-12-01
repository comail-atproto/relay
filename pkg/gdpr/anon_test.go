// SPDX-License-Identifier: AGPL-3.0-or-later

package gdpr

import (
	"strings"
	"testing"
)

func TestAnonymizeDID_Deterministic(t *testing.T) {
	t.Setenv("GDPR_ANON_SALT", strings.Repeat("x", 32))
	a := AnonymizeDID("did:plc:alice")
	b := AnonymizeDID("did:plc:alice")
	if a != b {
		t.Fatalf("AnonymizeDID not deterministic: %q != %q", a, b)
	}
	if !strings.HasPrefix(a, AnonPrefix) {
		t.Fatalf("AnonymizeDID missing prefix: %q", a)
	}
}

func TestAnonymizeDID_DifferentInputsDifferentOutputs(t *testing.T) {
	t.Setenv("GDPR_ANON_SALT", strings.Repeat("x", 32))
	a := AnonymizeDID("did:plc:alice")
	b := AnonymizeDID("did:plc:bob")
	if a == b {
		t.Fatalf("AnonymizeDID collision: %q == %q", a, b)
	}
}

func TestAnonymizeRecipient_DIDScoped(t *testing.T) {
	t.Setenv("GDPR_ANON_SALT", strings.Repeat("x", 32))
	aliceX := AnonymizeRecipient("did:plc:alice", "user@example.com")
	aliceY := AnonymizeRecipient("did:plc:alice", "user@example.com")
	bobX := AnonymizeRecipient("did:plc:bob", "user@example.com")

	if aliceX != aliceY {
		t.Fatalf("AnonymizeRecipient not deterministic: %q != %q", aliceX, aliceY)
	}
	if aliceX == bobX {
		t.Fatalf("AnonymizeRecipient leaked across DIDs: alice and bob produced %q", aliceX)
	}
}

func TestAnonymizeRecipient_ReEnrollInheritsHistory(t *testing.T) {
	t.Setenv("GDPR_ANON_SALT", strings.Repeat("x", 32))
	before := AnonymizeRecipient("did:plc:alice", "bouncer@example.com")
	after := AnonymizeRecipient("did:plc:alice", "bouncer@example.com")
	if before != after {
		t.Fatalf("re-enrollment lost suppression linkage: %q != %q", before, after)
	}
}

func TestAnonymizeDID_PanicsOnMissingSalt(t *testing.T) {
	t.Setenv("GDPR_ANON_SALT", "")
	defer func() {
		if r := recover(); r == nil {
			t.Fatal("AnonymizeDID did not panic on missing salt")
		}
	}()
	_ = AnonymizeDID("did:plc:alice")
}

func TestRequireSalt_RejectsEmptyAndShort(t *testing.T) {
	t.Setenv("GDPR_ANON_SALT", "")
	if _, err := RequireSalt(); err == nil {
		t.Fatal("RequireSalt accepted empty salt")
	}
	t.Setenv("GDPR_ANON_SALT", "tooshort")
	if _, err := RequireSalt(); err == nil {
		t.Fatal("RequireSalt accepted 8-char salt")
	}
	t.Setenv("GDPR_ANON_SALT", strings.Repeat("x", 32))
	if _, err := RequireSalt(); err != nil {
		t.Fatalf("RequireSalt rejected valid 32-char salt: %v", err)
	}
}

func TestIsAnonymized(t *testing.T) {
	if !IsAnonymized("anon:deadbeef") {
		t.Error("IsAnonymized rejected anon: prefix")
	}
	if IsAnonymized("did:plc:alice") {
		t.Error("IsAnonymized treated a DID as anonymized")
	}
	if IsAnonymized("") {
		t.Error("IsAnonymized treated empty string as anonymized")
	}
}
