package admin

import (
	"context"
	"testing"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/relay"
	"github.com/comail-atproto/comail-relay/pkg/relaystore"
	"github.com/comail-atproto/comail-relay/pkg/relaystore/relaystoretest"
)

// The member API remembers a key that signed in recently, like the other
// sign-in paths. Revoking it in the store must stop the next sign-in.
func TestMemberAPIKeyStopsAtOnceWhenRevoked(t *testing.T) {
	api, store := testAccountAPI(t)
	ctx := context.Background()
	const did = "did:plc:revokedadminkey"
	now := time.Now().UTC()
	if err := relaystoretest.InsertMember(ctx, store, &relaystore.Member{DID: did, Status: relaystore.StatusActive, HourlyLimit: 100, DailyLimit: 1000, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	key, err := relay.GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := relay.HashAPIKey(key)
	if err != nil {
		t.Fatal(err)
	}
	id, err := relaystore.NewAPIKeyID()
	if err != nil {
		t.Fatal(err)
	}
	if err := relaystoretest.InsertAPIKey(ctx, store, &relaystore.APIKey{ID: id, MemberDID: did, KeyHash: hash, Name: "member key"}); err != nil {
		t.Fatalf("InsertAPIKey: %v", err)
	}
	for range 2 {
		if _, ok, err := api.matchMemberAPIKey(ctx, did, nil, key); err != nil || !ok {
			t.Fatalf("sign-in before revocation: ok=%v err=%v", ok, err)
		}
	}
	if err := relaystoretest.RevokeAPIKey(ctx, store, did, id); err != nil {
		t.Fatalf("RevokeAPIKey: %v", err)
	}
	if _, ok, err := api.matchMemberAPIKey(ctx, did, nil, key); err != nil || ok {
		t.Fatalf("revoked key still signed in: ok=%v err=%v", ok, err)
	}
}
