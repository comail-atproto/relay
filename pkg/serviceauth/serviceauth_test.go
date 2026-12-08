// SPDX-License-Identifier: AGPL-3.0-or-later

package serviceauth_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/serviceauth"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
)

// fixtureDoc builds a minimal DID document for a given DID and public key multibase.
func fixtureDoc(did, pubKeyMultibase string) serviceauth.DIDDocument {
	return serviceauth.DIDDocument{
		ID: did,
		VerificationMethod: []serviceauth.VerificationMethod{
			{
				ID:                 did + "#atproto",
				Type:               "Multikey",
				PublicKeyMultibase: pubKeyMultibase,
			},
		},
	}
}

// fixtureResolver returns a DIDResolver that serves fixture docs from an in-memory map.
// Tests must not hit the network.
type fixtureResolver struct {
	docs map[string]serviceauth.DIDDocument
}

func (f *fixtureResolver) ResolveDIDDocument(ctx context.Context, did string) (*serviceauth.DIDDocument, error) {
	doc, ok := f.docs[did]
	if !ok {
		return nil, fmt.Errorf("serviceauth: DID not found: %s", did)
	}
	return &doc, nil
}

// mintToken creates a compact JWT with the given claims and signs it with privKey.
// alg must be "ES256K" or "ES256".
func mintToken(t *testing.T, privKey atcrypto.PrivateKey, alg string, claims map[string]any) string {
	t.Helper()

	header := map[string]any{
		"typ": "JWT",
		"alg": alg,
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}

	headerB64 := base64.RawURLEncoding.EncodeToString(headerJSON)
	claimsB64 := base64.RawURLEncoding.EncodeToString(claimsJSON)
	signingInput := headerB64 + "." + claimsB64

	sig, err := privKey.HashAndSign([]byte(signingInput))
	if err != nil {
		t.Fatalf("HashAndSign: %v", err)
	}
	sigB64 := base64.RawURLEncoding.EncodeToString(sig)

	return signingInput + "." + sigB64
}

// defaultClaims returns a valid set of claims for the given iss/aud/lxm/jti.
func defaultClaims(iss, aud, lxm, jti string) map[string]any {
	now := time.Now().Unix()
	return map[string]any{
		"iss": iss,
		"aud": aud,
		"exp": now + 300,
		"iat": now,
		"lxm": lxm,
		"jti": jti,
	}
}

func TestVerifyHappyPath_K256(t *testing.T) {
	priv, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatalf("GeneratePrivateKeyK256: %v", err)
	}
	pub, err := priv.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}

	iss := "did:plc:testuserk256aaaaaaaaaaaa"
	aud := "did:web:comail.example.com"
	lxm := "com.atproto.server.getServiceAuth"

	resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{
		iss: fixtureDoc(iss, pub.Multibase()),
	}}

	v := serviceauth.NewVerifier(aud, resolver, relaystoretest.New(t))
	token := mintToken(t, priv, "ES256K", defaultClaims(iss, aud, lxm, "jti-k256-1"))

	claims, err := v.Verify(context.Background(), token, lxm)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.Issuer != iss {
		t.Errorf("iss = %q, want %q", claims.Issuer, iss)
	}
}

func TestVerifyForIssuerRejectsBeforeResolution(t *testing.T) {
	priv, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "did:web:member.example.test"
	const aud = "did:web:relay.example.test"
	const lxm = "email.atmos.pdsSendingAllowance"
	token := mintToken(t, priv, "ES256K", defaultClaims(issuer, aud, lxm, "wrong-issuer"))
	for _, permitted := range []string{"did:web:inbox.example.test", ""} {
		t.Run(permitted, func(t *testing.T) {
			// Rejected issuers must not need a resolver or replay store.
			v := serviceauth.NewVerifier(aud, nil, nil)
			if claims, err := v.VerifyForIssuer(t.Context(), token, lxm, permitted); err == nil || claims != nil {
				t.Fatalf("issuer accepted: claims=%+v err=%v", claims, err)
			}
		})
	}
}

// TestVerifyRejectsAlgKeyMismatch checks that the JWT header `alg`
// matches the issuer key's curve.
// A token signed with the issuer's real key but declaring the wrong alg must
// be rejected with ErrBadAlg, even though the signature itself is valid.
func TestVerifyRejectsAlgKeyMismatch(t *testing.T) {
	aud := "did:web:comail.example.com"
	lxm := "com.atproto.server.getServiceAuth"

	// secp256k1 key, but token declares alg=ES256 (P-256).
	t.Run("K256 key declares ES256", func(t *testing.T) {
		priv, err := atcrypto.GeneratePrivateKeyK256()
		if err != nil {
			t.Fatalf("GeneratePrivateKeyK256: %v", err)
		}
		pub, _ := priv.PublicKey()
		iss := "did:plc:testalgconfk256aaaaaaaaa"
		resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{
			iss: fixtureDoc(iss, pub.Multibase()),
		}}
		v := serviceauth.NewVerifier(aud, resolver, relaystoretest.New(t))
		token := mintToken(t, priv, "ES256", defaultClaims(iss, aud, lxm, "jti-algconf-1"))
		_, err = v.Verify(context.Background(), token, lxm)
		if !errors.Is(err, serviceauth.ErrBadAlg) {
			t.Fatalf("want ErrBadAlg for K256 key with alg=ES256, got %v", err)
		}
	})

	// P-256 key, but token declares alg=ES256K (secp256k1).
	t.Run("P256 key declares ES256K", func(t *testing.T) {
		priv, err := atcrypto.GeneratePrivateKeyP256()
		if err != nil {
			t.Fatalf("GeneratePrivateKeyP256: %v", err)
		}
		pub, _ := priv.PublicKey()
		iss := "did:plc:testalgconfp256aaaaaaaaa"
		resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{
			iss: fixtureDoc(iss, pub.Multibase()),
		}}
		v := serviceauth.NewVerifier(aud, resolver, relaystoretest.New(t))
		token := mintToken(t, priv, "ES256K", defaultClaims(iss, aud, lxm, "jti-algconf-2"))
		_, err = v.Verify(context.Background(), token, lxm)
		if !errors.Is(err, serviceauth.ErrBadAlg) {
			t.Fatalf("want ErrBadAlg for P256 key with alg=ES256K, got %v", err)
		}
	})
}

func TestVerifyHappyPath_P256(t *testing.T) {
	priv, err := atcrypto.GeneratePrivateKeyP256()
	if err != nil {
		t.Fatalf("GeneratePrivateKeyP256: %v", err)
	}
	pub, err := priv.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}

	iss := "did:plc:testuserpnnaaaaaaaaaaaaaa"
	aud := "did:web:comail.example.com"
	lxm := "com.atproto.server.getServiceAuth"

	resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{
		iss: fixtureDoc(iss, pub.Multibase()),
	}}

	v := serviceauth.NewVerifier(aud, resolver, relaystoretest.New(t))
	token := mintToken(t, priv, "ES256", defaultClaims(iss, aud, lxm, "jti-p256-1"))

	claims, err := v.Verify(context.Background(), token, lxm)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.Issuer != iss {
		t.Errorf("iss = %q, want %q", claims.Issuer, iss)
	}
}

func TestVerifyRejectsAlgNone(t *testing.T) {
	iss := "did:plc:testusernoneaaaaaaaaaaaa"
	aud := "did:web:comail.example.com"
	lxm := "com.atproto.server.getServiceAuth"

	resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{}}
	v := serviceauth.NewVerifier(aud, resolver, relaystoretest.New(t))

	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	claims := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(
		`{"iss":%q,"aud":%q,"exp":%d,"lxm":%q,"jti":"j1"}`,
		iss, aud, time.Now().Unix()+300, lxm,
	)))
	token := header + "." + claims + "."

	_, err := v.Verify(context.Background(), token, lxm)
	if err == nil {
		t.Fatal("expected error for alg=none")
	}
	if !serviceauth.IsErrBadAlg(err) {
		t.Errorf("expected ErrBadAlg, got: %v", err)
	}
}

func TestVerifyRejectsUnknownAlg(t *testing.T) {
	iss := "did:plc:testuserhsaaaaaaaaaaaaaaa"
	aud := "did:web:comail.example.com"
	lxm := "com.atproto.server.getServiceAuth"

	resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{}}
	v := serviceauth.NewVerifier(aud, resolver, relaystoretest.New(t))

	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	claims := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(
		`{"iss":%q,"aud":%q,"exp":%d,"lxm":%q,"jti":"j2"}`,
		iss, aud, time.Now().Unix()+300, lxm,
	)))
	token := header + "." + claims + ".fakesig"

	_, err := v.Verify(context.Background(), token, lxm)
	if err == nil {
		t.Fatal("expected error for unknown alg")
	}
	if !serviceauth.IsErrBadAlg(err) {
		t.Errorf("expected ErrBadAlg, got: %v", err)
	}
}

func TestVerifyRejectsExpiredToken(t *testing.T) {
	priv, _ := atcrypto.GeneratePrivateKeyK256()
	pub, _ := priv.PublicKey()
	iss := "did:plc:testuserexpirednaaaaaaaaaaa"
	aud := "did:web:comail.example.com"
	lxm := "com.atproto.server.getServiceAuth"

	resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{
		iss: fixtureDoc(iss, pub.Multibase()),
	}}
	v := serviceauth.NewVerifier(aud, resolver, relaystoretest.New(t))

	claims := defaultClaims(iss, aud, lxm, "jti-expired-1")
	claims["exp"] = time.Now().Unix() - 60 // expired 60s ago, beyond 30s skew

	token := mintToken(t, priv, "ES256K", claims)
	_, err := v.Verify(context.Background(), token, lxm)
	if err == nil {
		t.Fatal("expected error for expired token")
	}
	if !serviceauth.IsErrExpired(err) {
		t.Errorf("expected ErrExpired, got: %v", err)
	}
}

func TestVerifyRejectsTokenExpiredBeyondSkew(t *testing.T) {
	priv, _ := atcrypto.GeneratePrivateKeyK256()
	pub, _ := priv.PublicKey()
	iss := "did:plc:testuserexpskewaaaaaaaaaaa"
	aud := "did:web:comail.example.com"
	lxm := "com.atproto.server.getServiceAuth"

	resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{
		iss: fixtureDoc(iss, pub.Multibase()),
	}}
	v := serviceauth.NewVerifier(aud, resolver, relaystoretest.New(t))

	claims := defaultClaims(iss, aud, lxm, "jti-skew-1")
	claims["exp"] = time.Now().Unix() - 29 // 29s ago, within 30s skew → should pass

	token := mintToken(t, priv, "ES256K", claims)
	_, err := v.Verify(context.Background(), token, lxm)
	if err != nil {
		t.Fatalf("expected token within 30s skew to pass, got: %v", err)
	}
}

func TestVerifyRejectsFarFutureExp(t *testing.T) {
	priv, _ := atcrypto.GeneratePrivateKeyK256()
	pub, _ := priv.PublicKey()
	iss := "did:plc:testuserfarfutureaaaaaaaa"
	aud := "did:web:comail.example.com"
	lxm := "com.atproto.server.getServiceAuth"

	resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{
		iss: fixtureDoc(iss, pub.Multibase()),
	}}
	v := serviceauth.NewVerifier(aud, resolver, relaystoretest.New(t))

	claims := defaultClaims(iss, aud, lxm, "jti-farfuture-1")
	claims["exp"] = time.Now().Unix() + 25*3600 // 25 hours — beyond 24h limit

	token := mintToken(t, priv, "ES256K", claims)
	_, err := v.Verify(context.Background(), token, lxm)
	if err == nil {
		t.Fatal("expected error for exp > 24h in future")
	}
	if !serviceauth.IsErrExpired(err) {
		t.Errorf("expected ErrExpired, got: %v", err)
	}
}

func TestVerifyRejectsFutureIat(t *testing.T) {
	priv, _ := atcrypto.GeneratePrivateKeyK256()
	pub, _ := priv.PublicKey()
	iss := "did:plc:testuseriatfutureaaaaaaaa"
	aud := "did:web:comail.example.com"
	lxm := "com.atproto.server.getServiceAuth"

	resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{
		iss: fixtureDoc(iss, pub.Multibase()),
	}}
	v := serviceauth.NewVerifier(aud, resolver, relaystoretest.New(t))

	claims := defaultClaims(iss, aud, lxm, "jti-futureiat-1")
	claims["iat"] = time.Now().Unix() + 60 // 60s in future, beyond 30s skew

	token := mintToken(t, priv, "ES256K", claims)
	_, err := v.Verify(context.Background(), token, lxm)
	if err == nil {
		t.Fatal("expected error for iat > 30s in future")
	}
	if !serviceauth.IsErrExpired(err) {
		t.Errorf("expected ErrExpired, got: %v", err)
	}
}

func TestVerifyRejectsWrongAud(t *testing.T) {
	priv, _ := atcrypto.GeneratePrivateKeyK256()
	pub, _ := priv.PublicKey()
	iss := "did:plc:testuseraudaaaaaaaaaaaaaaa"
	aud := "did:web:comail.example.com"
	lxm := "com.atproto.server.getServiceAuth"

	resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{
		iss: fixtureDoc(iss, pub.Multibase()),
	}}
	v := serviceauth.NewVerifier(aud, resolver, relaystoretest.New(t))

	claims := defaultClaims(iss, "did:web:wrong.example.com", lxm, "jti-wrongaud-1")
	token := mintToken(t, priv, "ES256K", claims)

	_, err := v.Verify(context.Background(), token, lxm)
	if err == nil {
		t.Fatal("expected error for wrong aud")
	}
	if !serviceauth.IsErrWrongAud(err) {
		t.Errorf("expected ErrWrongAud, got: %v", err)
	}
}

func TestVerifyRejectsWrongLxm(t *testing.T) {
	priv, _ := atcrypto.GeneratePrivateKeyK256()
	pub, _ := priv.PublicKey()
	iss := "did:plc:testuserlxmaaaaaaaaaaaaaaa"
	aud := "did:web:comail.example.com"
	lxm := "com.atproto.server.getServiceAuth"

	resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{
		iss: fixtureDoc(iss, pub.Multibase()),
	}}
	v := serviceauth.NewVerifier(aud, resolver, relaystoretest.New(t))

	claims := defaultClaims(iss, aud, "com.atproto.server.refreshSession", "jti-wronglxm-1")
	token := mintToken(t, priv, "ES256K", claims)

	_, err := v.Verify(context.Background(), token, lxm)
	if err == nil {
		t.Fatal("expected error for wrong lxm")
	}
	if !serviceauth.IsErrWrongLxm(err) {
		t.Errorf("expected ErrWrongLxm, got: %v", err)
	}
}

func TestVerifyRejectsMissingLxm(t *testing.T) {
	priv, _ := atcrypto.GeneratePrivateKeyK256()
	pub, _ := priv.PublicKey()
	iss := "did:plc:testusernolxmaaaaaaaaaaaa"
	aud := "did:web:comail.example.com"
	lxm := "com.atproto.server.getServiceAuth"

	resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{
		iss: fixtureDoc(iss, pub.Multibase()),
	}}
	v := serviceauth.NewVerifier(aud, resolver, relaystoretest.New(t))

	claims := defaultClaims(iss, aud, lxm, "jti-nolxm-1")
	delete(claims, "lxm")
	token := mintToken(t, priv, "ES256K", claims)

	_, err := v.Verify(context.Background(), token, lxm)
	if err == nil {
		t.Fatal("expected error for missing lxm")
	}
	if !serviceauth.IsErrWrongLxm(err) {
		t.Errorf("expected ErrWrongLxm, got: %v", err)
	}
}

func TestVerifyRejectsMissingJti(t *testing.T) {
	priv, _ := atcrypto.GeneratePrivateKeyK256()
	pub, _ := priv.PublicKey()
	iss := "did:plc:testusernojtiaaaaaaaaaaaaa"
	aud := "did:web:comail.example.com"
	lxm := "com.atproto.server.getServiceAuth"

	resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{
		iss: fixtureDoc(iss, pub.Multibase()),
	}}
	v := serviceauth.NewVerifier(aud, resolver, relaystoretest.New(t))

	claims := defaultClaims(iss, aud, lxm, "")
	delete(claims, "jti")
	token := mintToken(t, priv, "ES256K", claims)

	_, err := v.Verify(context.Background(), token, lxm)
	if err == nil {
		t.Fatal("expected error for missing jti")
	}
	if !serviceauth.IsErrReplayedJTI(err) {
		t.Errorf("expected ErrReplayedJTI, got: %v", err)
	}
}

func TestVerifyRejectsReplayedJti(t *testing.T) {
	priv, _ := atcrypto.GeneratePrivateKeyK256()
	pub, _ := priv.PublicKey()
	iss := "did:plc:testuserreplayaaaaaaaaaaa"
	aud := "did:web:comail.example.com"
	lxm := "com.atproto.server.getServiceAuth"

	resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{
		iss: fixtureDoc(iss, pub.Multibase()),
	}}
	path := filepath.Join(t.TempDir(), "relay.db")
	store, err := relaystoretest.OpenPath(t, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	v := serviceauth.NewVerifier(aud, resolver, store)

	claims := defaultClaims(iss, aud, lxm, "jti-replay-unique")
	token := mintToken(t, priv, "ES256K", claims)

	_, err = v.Verify(context.Background(), token, lxm)
	if err != nil {
		t.Fatalf("first verify: %v", err)
	}

	_, err = v.Verify(context.Background(), token, lxm)
	if err == nil {
		t.Fatal("expected error on second verify (replay)")
	}
	if !serviceauth.IsErrReplayedJTI(err) {
		t.Errorf("expected ErrReplayedJTI, got: %v", err)
	}

	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := relaystoretest.OpenPath(t, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restarted.Close() })
	v = serviceauth.NewVerifier(aud, resolver, restarted)
	if _, err := v.Verify(context.Background(), token, lxm); !errors.Is(err, serviceauth.ErrReplayedJTI) {
		t.Fatalf("replay after restart = %v, want ErrReplayedJTI", err)
	}
	if err := restarted.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), token, lxm); err == nil {
		t.Fatal("closed replay store allowed authentication")
	}
	if _, err := serviceauth.NewVerifier(aud, resolver, nil).Verify(context.Background(), token, lxm); err == nil {
		t.Fatal("missing replay store allowed authentication")
	}
}

func TestVerifyRejectsUnresolvableDID(t *testing.T) {
	priv, _ := atcrypto.GeneratePrivateKeyK256()
	iss := "did:plc:testuserunresolvableaaaaaa"
	aud := "did:web:comail.example.com"
	lxm := "com.atproto.server.getServiceAuth"

	resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{}}
	v := serviceauth.NewVerifier(aud, resolver, relaystoretest.New(t))

	claims := defaultClaims(iss, aud, lxm, "jti-unresolvable-1")
	token := mintToken(t, priv, "ES256K", claims)

	_, err := v.Verify(context.Background(), token, lxm)
	if err == nil {
		t.Fatal("expected error for unresolvable DID")
	}
	if !serviceauth.IsErrUnresolvableDID(err) {
		t.Errorf("expected ErrUnresolvableDID, got: %v", err)
	}
}

func TestVerifyRejectsBadSignature(t *testing.T) {
	priv, _ := atcrypto.GeneratePrivateKeyK256()
	wrongPriv, _ := atcrypto.GeneratePrivateKeyK256()
	wrongPub, _ := wrongPriv.PublicKey()

	iss := "did:plc:testuserbadsigaaaaaaaaaaaa"
	aud := "did:web:comail.example.com"
	lxm := "com.atproto.server.getServiceAuth"

	resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{
		iss: fixtureDoc(iss, wrongPub.Multibase()), // wrong key in DID doc
	}}
	v := serviceauth.NewVerifier(aud, resolver, relaystoretest.New(t))

	claims := defaultClaims(iss, aud, lxm, "jti-badsig-1")
	token := mintToken(t, priv, "ES256K", claims) // signed with different key

	_, err := v.Verify(context.Background(), token, lxm)
	if err == nil {
		t.Fatal("expected error for bad signature")
	}
	if !serviceauth.IsErrBadSignature(err) {
		t.Errorf("expected ErrBadSignature, got: %v", err)
	}

	token = mintToken(t, wrongPriv, "ES256K", claims)
	if _, err := v.Verify(context.Background(), token, lxm); err != nil {
		t.Fatalf("valid token after invalid signature = %v", err)
	}
}

func TestVerifyRejectsMissingIss(t *testing.T) {
	priv, _ := atcrypto.GeneratePrivateKeyK256()
	iss := "did:plc:testusernoissaaaaaaaaaaaa"
	aud := "did:web:comail.example.com"
	lxm := "com.atproto.server.getServiceAuth"

	resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{}}
	v := serviceauth.NewVerifier(aud, resolver, relaystoretest.New(t))

	claims := defaultClaims(iss, aud, lxm, "jti-noiss-1")
	delete(claims, "iss")
	token := mintToken(t, priv, "ES256K", claims)

	_, err := v.Verify(context.Background(), token, lxm)
	if err == nil {
		t.Fatal("expected error for missing iss")
	}
	if !serviceauth.IsErrUnresolvableDID(err) {
		t.Errorf("expected ErrUnresolvableDID (missing iss), got: %v", err)
	}
}

func TestVerifyRejectsMissingAud(t *testing.T) {
	priv, _ := atcrypto.GeneratePrivateKeyK256()
	iss := "did:plc:testusernoaudaaaaaaaaaaaa"
	aud := "did:web:comail.example.com"
	lxm := "com.atproto.server.getServiceAuth"

	resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{}}
	v := serviceauth.NewVerifier(aud, resolver, relaystoretest.New(t))

	claims := defaultClaims(iss, aud, lxm, "jti-noaud-1")
	delete(claims, "aud")
	token := mintToken(t, priv, "ES256K", claims)

	_, err := v.Verify(context.Background(), token, lxm)
	if err == nil {
		t.Fatal("expected error for missing aud")
	}
	if !serviceauth.IsErrWrongAud(err) {
		t.Errorf("expected ErrWrongAud (missing aud), got: %v", err)
	}
}

func TestVerifyMalformedToken(t *testing.T) {
	resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{}}
	v := serviceauth.NewVerifier("did:web:comail.example.com", resolver, relaystoretest.New(t))

	for _, bad := range []string{
		"",
		"notajwt",
		"only.two",
		"one.two.three.four",
	} {
		_, err := v.Verify(context.Background(), bad, "com.atproto.server.getServiceAuth")
		if err == nil {
			t.Errorf("expected error for malformed token %q", bad)
		}
	}
}

// TestHTTPDIDResolver verifies the HTTP resolver's plc and did:web paths using
// a local httptest server — no real network calls.
func TestHTTPDIDResolver_PLC(t *testing.T) {
	doc := serviceauth.DIDDocument{
		ID: "did:plc:testplcresolveaaaaaaaaaa",
		VerificationMethod: []serviceauth.VerificationMethod{
			{
				ID:                 "did:plc:testplcresolveaaaaaaaaaa#atproto",
				Type:               "Multikey",
				PublicKeyMultibase: "zQ3shTestKey123",
			},
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/did:plc:testplcresolveaaaaaaaaaa" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(doc)
	}))
	defer srv.Close()

	resolver := serviceauth.NewHTTPDIDResolver(srv.Client(), srv.URL)
	resolved, err := resolver.ResolveDIDDocument(context.Background(), "did:plc:testplcresolveaaaaaaaaaa")
	if err != nil {
		t.Fatalf("ResolveDIDDocument: %v", err)
	}
	if resolved.VerificationMethod[0].PublicKeyMultibase != "zQ3shTestKey123" {
		t.Errorf("unexpected key: %s", resolved.VerificationMethod[0].PublicKeyMultibase)
	}
}

func TestHTTPDIDResolver_Web(t *testing.T) {
	doc := serviceauth.DIDDocument{
		ID: "did:web:example.com",
		VerificationMethod: []serviceauth.VerificationMethod{
			{
				ID:                 "did:web:example.com#atproto",
				Type:               "Multikey",
				PublicKeyMultibase: "zDnaekWebKey456",
			},
		},
	}
	// Use a TLS test server because did:web resolution uses https://.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/did.json" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(doc)
	}))
	defer srv.Close()

	// Build a fake did:web using the TLS test server's host:port.
	// srv.URL is "https://127.0.0.1:PORT", strip the scheme.
	host := strings.TrimPrefix(srv.URL, "https://")
	// Percent-encode the colon before the port so the DID is valid per
	// the did:web spec (%3A = port separator).
	webDID := "did:web:" + strings.ReplaceAll(host, ":", "%3A")
	// srv.Client() trusts the test server's self-signed cert.
	resolver := serviceauth.NewHTTPDIDResolver(srv.Client(), "")
	resolved, err := resolver.ResolveDIDDocument(context.Background(), webDID)
	if err != nil {
		t.Fatalf("ResolveDIDDocument did:web: %v", err)
	}
	if resolved.ID != "did:web:example.com" {
		t.Errorf("unexpected doc ID: %s", resolved.ID)
	}
}

func TestHTTPDIDResolver_CacheTTL(t *testing.T) {
	callCount := 0
	doc := serviceauth.DIDDocument{
		ID: "did:plc:testcachettlaaaaaaaaaaaa",
		VerificationMethod: []serviceauth.VerificationMethod{
			{
				ID:                 "did:plc:testcachettlaaaaaaaaaaaa#atproto",
				Type:               "Multikey",
				PublicKeyMultibase: "zQ3shCacheKey",
			},
		},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount++
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(doc)
	}))
	defer srv.Close()

	resolver := serviceauth.NewHTTPDIDResolver(srv.Client(), srv.URL)
	for i := 0; i < 5; i++ {
		if _, err := resolver.ResolveDIDDocument(context.Background(), "did:plc:testcachettlaaaaaaaaaaaa"); err != nil {
			t.Fatalf("resolve %d: %v", i, err)
		}
	}
	if callCount != 1 {
		t.Errorf("expected 1 HTTP call (cached), got %d", callCount)
	}
}

func TestVerifyDidWeb_EndToEnd(t *testing.T) {
	priv, _ := atcrypto.GeneratePrivateKeyK256()
	pub, _ := priv.PublicKey()

	iss := "did:web:issuer.example.com"
	aud := "did:web:comail.example.com"
	lxm := "com.atproto.server.getServiceAuth"

	resolver := &fixtureResolver{docs: map[string]serviceauth.DIDDocument{
		iss: fixtureDoc(iss, pub.Multibase()),
	}}
	v := serviceauth.NewVerifier(aud, resolver, relaystoretest.New(t))

	claims := defaultClaims(iss, aud, lxm, "jti-web-end2end-1")
	token := mintToken(t, priv, "ES256K", claims)

	_, err := v.Verify(context.Background(), token, lxm)
	if err != nil {
		t.Fatalf("Verify did:web end-to-end: %v", err)
	}
}
