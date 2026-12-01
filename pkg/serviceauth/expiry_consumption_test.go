// SPDX-License-Identifier: AGPL-3.0-or-later

package serviceauth_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
	"github.com/comail-atproto/comail-relay/pkg/serviceauth"
)

type delayedExpiryResolver struct {
	arrived chan struct{}
	release chan struct{}
	doc     serviceauth.DIDDocument
}

func (r *delayedExpiryResolver) ResolveDIDDocument(ctx context.Context, _ string) (*serviceauth.DIDDocument, error) {
	r.arrived <- struct{}{}
	select {
	case <-r.release:
		return &r.doc, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestVerifyRejectsExpiryDuringResolution(t *testing.T) {
	key, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "did:plc:expirytestaaaaaaaaaaaaaa"
	const audience = "did:web:comail.example.com"
	const lxm = "com.atproto.server.getServiceAuth"
	resolver := &delayedExpiryResolver{make(chan struct{}, 2), make(chan struct{}), fixtureDoc(issuer, pub.Multibase())}
	verifier := serviceauth.NewVerifier(audience, resolver, relaystoretest.New(t))
	claims := defaultClaims(issuer, audience, lxm, "delayed-expiry")
	exp := time.Now().Unix() - 28
	claims["exp"] = exp
	token := mintToken(t, key, "ES256K", claims)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	results := make(chan error, 2)
	for range 2 {
		go func() { _, err := verifier.Verify(ctx, token, lxm); results <- err }()
	}
	for range 2 {
		select {
		case <-resolver.arrived:
		case <-ctx.Done():
			t.Fatal("verifications did not reach the resolver before expiry")
		}
	}
	// Outlast both the accepted skew and the durable claim's extra retention second.
	time.Sleep(time.Until(time.Unix(exp+31, 0).Add(100 * time.Millisecond)))
	close(resolver.release)
	for range 2 {
		if err := <-results; !errors.Is(err, serviceauth.ErrExpired) {
			t.Errorf("verification after delayed resolution = %v, want ErrExpired", err)
		}
	}
}
