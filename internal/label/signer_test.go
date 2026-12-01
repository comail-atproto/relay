// SPDX-License-Identifier: AGPL-3.0-or-later

package label

import (
	"bytes"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/fsprivacy"

	"github.com/fxamacker/cbor/v2"
)

func testSigner(t *testing.T) *Signer {
	t.Helper()
	keyPath := filepath.Join(t.TempDir(), "signing.key")
	if err := GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}
	s, err := NewSigner(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestGenerateAndLoadKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "signing.key")

	if err := GenerateKey(keyPath); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("key file not created: %v", err)
	}

	s, err := NewSigner(keyPath)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}

	did := s.DID()
	if !strings.HasPrefix(did, "did:key:z") {
		t.Errorf("DID = %q, want did:key:z... prefix", did)
	}
}

func TestSignLabel(t *testing.T) {
	s := testSigner(t)

	now := time.Now().UTC().Format(time.RFC3339)
	signed, err := s.SignLabel(s.DID(), "did:plc:test", "verified-mail-operator", now, false)
	if err != nil {
		t.Fatalf("SignLabel: %v", err)
	}

	if signed.Src != s.DID() {
		t.Errorf("Src = %q, want %q", signed.Src, s.DID())
	}
	if signed.URI != "did:plc:test" {
		t.Errorf("URI = %q", signed.URI)
	}
	if signed.Val != "verified-mail-operator" {
		t.Errorf("Val = %q", signed.Val)
	}
	if len(signed.Sig) != 64 {
		t.Errorf("Sig length = %d, want 64", len(signed.Sig))
	}
	if len(signed.RawCBOR) == 0 {
		t.Error("RawCBOR is empty")
	}
	if signed.Neg {
		t.Error("Neg should be false")
	}
}

func TestSignLabelLowS(t *testing.T) {
	s := testSigner(t)

	// Sign many labels to increase chance of hitting a high-S signature pre-normalization.
	for i := 0; i < 100; i++ {
		now := time.Now().UTC().Format(time.RFC3339)
		signed, err := s.SignLabel(s.DID(), "did:plc:test", "verified-mail-operator", now, false)
		if err != nil {
			t.Fatalf("SignLabel iteration %d: %v", i, err)
		}

		sValue := new(big.Int).SetBytes(signed.Sig[32:])
		if sValue.Cmp(secp256k1HalfN) > 0 {
			t.Fatalf("iteration %d: S > N/2 (low-S normalization failed)", i)
		}
	}
}

func TestSignLabelNegation(t *testing.T) {
	s := testSigner(t)

	now := time.Now().UTC().Format(time.RFC3339)
	signed, err := s.SignLabel(s.DID(), "did:plc:test", "verified-mail-operator", now, true)
	if err != nil {
		t.Fatalf("SignLabel (neg): %v", err)
	}

	if !signed.Neg {
		t.Error("Neg should be true for negation label")
	}
}

func TestNewSignerRejectsUnsafePermissions(t *testing.T) {
	if !fsprivacy.ModeBitsObservable {
		t.Skip("POSIX permission bits are synthesised on this platform; nothing to observe (see internal/fsprivacy)")
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "signing.key")
	if err := GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}

	// Make key world-readable
	if err := os.Chmod(keyPath, 0644); err != nil {
		t.Fatal(err)
	}

	_, err := NewSigner(keyPath)
	if err == nil {
		t.Fatal("expected error for world-readable key file")
	}
	if !strings.Contains(err.Error(), "unsafe permissions") {
		t.Errorf("error = %q, want mention of unsafe permissions", err)
	}
}

func TestNewSignerAccepts0600(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "signing.key")
	if err := GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}

	// GenerateKey already writes 0600, but be explicit
	if err := os.Chmod(keyPath, 0600); err != nil {
		t.Fatal(err)
	}

	s, err := NewSigner(keyPath)
	if err != nil {
		t.Fatalf("NewSigner with 0600: %v", err)
	}
	if !strings.HasPrefix(s.DID(), "did:key:z") {
		t.Errorf("DID = %q", s.DID())
	}
}

func TestCBOREncodingGolden(t *testing.T) {
	s := testSigner(t)
	cts := "2024-01-01T00:00:00Z"

	// Same inputs must produce identical CBOR (deterministic encoding)
	signed1, err := s.SignLabel(s.DID(), "did:plc:subject", "verified-mail-operator", cts, false)
	if err != nil {
		t.Fatal(err)
	}
	signed2, err := s.SignLabel(s.DID(), "did:plc:subject", "verified-mail-operator", cts, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(signed1.RawCBOR, signed2.RawCBOR) {
		t.Errorf("CBOR not deterministic:\n  got1: %x\n  got2: %x", signed1.RawCBOR, signed2.RawCBOR)
	}

	// Verify neg=false is omitted from CBOR (atproto convention)
	var decoded map[string]any
	if err := cbor.Unmarshal(signed1.RawCBOR, &decoded); err != nil {
		t.Fatal(err)
	}
	if _, ok := decoded["neg"]; ok {
		t.Error("neg=false should be omitted from CBOR encoding")
	}
	if _, ok := decoded["ver"]; !ok {
		t.Error("ver should always be present in CBOR encoding")
	}
	if ver, ok := decoded["ver"].(uint64); !ok || ver != 1 {
		t.Errorf("ver = %v, want 1", decoded["ver"])
	}

	// Verify neg=true IS included
	signedNeg, err := s.SignLabel(s.DID(), "did:plc:subject", "verified-mail-operator", cts, true)
	if err != nil {
		t.Fatal(err)
	}
	var decodedNeg map[string]any
	if err := cbor.Unmarshal(signedNeg.RawCBOR, &decodedNeg); err != nil {
		t.Fatal(err)
	}
	if _, ok := decodedNeg["neg"]; !ok {
		t.Error("neg=true should be present in CBOR encoding")
	}

	// Verify DAG-CBOR key ordering: alphabetical for same-length 3-char keys
	// Expected order: cts, src, uri, val, ver (neg omitted when false)
	raw := signed1.RawCBOR
	ctsIdx := bytes.Index(raw, []byte("cts"))
	srcIdx := bytes.Index(raw, []byte("src"))
	uriIdx := bytes.Index(raw, []byte("uri"))
	valIdx := bytes.Index(raw, []byte("val"))
	verIdx := bytes.Index(raw, []byte("ver"))
	if ctsIdx < 0 || srcIdx < 0 || uriIdx < 0 || valIdx < 0 || verIdx < 0 {
		t.Fatalf("missing key in CBOR: cts@%d src@%d uri@%d val@%d ver@%d", ctsIdx, srcIdx, uriIdx, valIdx, verIdx)
	}
	if !(ctsIdx < srcIdx && srcIdx < uriIdx && uriIdx < valIdx && valIdx < verIdx) {
		t.Errorf("CBOR key order wrong (must be alphabetical for DAG-CBOR): cts@%d src@%d uri@%d val@%d ver@%d",
			ctsIdx, srcIdx, uriIdx, valIdx, verIdx)
	}
}

func TestDIDDeterministic(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "signing.key")
	if err := GenerateKey(keyPath); err != nil {
		t.Fatal(err)
	}

	s1, err := NewSigner(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := NewSigner(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	if s1.DID() != s2.DID() {
		t.Errorf("DID not deterministic: %q != %q", s1.DID(), s2.DID())
	}
}
