// SPDX-License-Identifier: AGPL-3.0-or-later

package sessions

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestEd25519ConsumerCannotForgeOperatorSession(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := NewEd25519Issuer(private, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewEd25519Verifier(public)
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := issuer.Issue("did:plc:operator", "", "", "browser", FlowOperator)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(ticket, "browser", FlowOperator); err != nil {
		t.Fatal(err)
	}

	// A consumer knows its service credentials, the member HMAC key, and the
	// operator public key. None of them may sign an operator session.
	for _, key := range [][]byte{public, []byte("synthetic-member-key-000000000000"), []byte("synthetic-service-token-000000000")} {
		forger, err := NewIssuer(key, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		forged, err := forger.Issue("did:plc:operator", "", "", "browser", FlowOperator)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := verifier.Verify(forged, "browser", FlowOperator); err == nil {
			t.Fatal("accepted consumer-signed operator session")
		}
	}
	_, unrelated, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewEd25519Issuer(unrelated, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := other.Issue("did:plc:operator", "", "", "browser", FlowOperator)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(forged, "browser", FlowOperator); err == nil {
		t.Fatal("accepted unrelated signing key")
	}
	if _, err := verifier.Verify(ticket, "another browser", FlowOperator); err == nil {
		t.Fatal("lost user-agent binding")
	}
	if _, err := verifier.Verify(ticket, "browser", FlowEnrollAuth); err == nil {
		t.Fatal("lost flow binding")
	}
	verifier.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if _, err := verifier.Verify(ticket, "browser", FlowOperator); err == nil {
		t.Fatal("accepted expired session")
	}
}

func TestEd25519RejectsMissingExpiryAndAlgorithmSubstitution(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewEd25519Verifier(public)
	if err != nil {
		t.Fatal(err)
	}
	claims := Claims{DID: "did:plc:operator", Flow: string(FlowOperator), UAHash: hashUA("browser")}
	noExpiry, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(private)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(noExpiry, "browser", FlowOperator); err == nil {
		t.Fatal("accepted missing expiry")
	}
	claims.ExpiresAt = jwt.NewNumericDate(time.Now().Add(time.Hour))
	unsigned, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(unsigned, "browser", FlowOperator); err == nil {
		t.Fatal("accepted unsigned session")
	}
}

func TestEd25519KeyFilesFailClosed(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	privatePath, publicPath := filepath.Join(dir, "private.pem"), filepath.Join(dir, "public.pem")
	if err := os.WriteFile(privatePath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(publicPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}), 0600); err != nil {
		t.Fatal(err)
	}
	issuer, err := LoadEd25519Issuer(privatePath, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := LoadEd25519Verifier(publicPath)
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := issuer.Issue("did:plc:operator", "", "", "browser", FlowOperator)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(ticket, "browser", FlowOperator); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEd25519Issuer(publicPath, time.Hour); err == nil {
		t.Fatal("public key accepted as signing key")
	}
	if _, err := LoadEd25519Verifier(privatePath); err == nil {
		t.Fatal("private key accepted by consumer")
	}
	if _, err := LoadEd25519Verifier(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing key accepted")
	}
	if err := os.WriteFile(publicPath, []byte("synthetic-member-key-000000000000"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEd25519Verifier(publicPath); err == nil {
		t.Fatal("HMAC key accepted as public key")
	}
	if _, err := NewEd25519Issuer(nil, time.Hour); err == nil {
		t.Fatal("empty private key accepted")
	}
	if _, err := NewEd25519Issuer(private, 0); err == nil {
		t.Fatal("zero lifetime accepted")
	}
	if _, err := NewEd25519Verifier(nil); err == nil {
		t.Fatal("empty public key accepted")
	}
}
