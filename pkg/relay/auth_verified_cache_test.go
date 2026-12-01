// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"testing"
	"time"
)

// TestVerifiedKeyRemembersOnlyTheRightKey checks that a key that matched once
// is remembered for its hash, and a wrong key for the same hash is not.
func TestVerifiedKeyRemembersOnlyTheRightKey(t *testing.T) {
	key, err := GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := HashAPIKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if verifiedKeys.has(key, hash) {
		t.Fatal("key remembered before any check")
	}
	start := time.Now()
	if !VerifyAPIKey(key, hash) {
		t.Fatal("right key did not match")
	}
	first := time.Since(start)
	if !verifiedKeys.has(key, hash) {
		t.Fatal("right key not remembered after a match")
	}
	start = time.Now()
	if !VerifyAPIKey(key, hash) {
		t.Fatal("right key did not match from memory")
	}
	t.Logf("first sign-in %s, later sign-in %s", first, time.Since(start))
	if VerifyAPIKey(key+"x", hash) || verifiedKeys.has(key+"x", hash) {
		t.Fatal("wrong key matched a remembered hash")
	}
	other, err := HashAPIKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if verifiedKeys.has(key, other) {
		t.Fatal("a key remembered for one hash counted for another")
	}
}

// TestMatchAPIKeyRemembersFourthKey checks that a member's fourth key, once
// seen, is found in memory, so the three keys before it cost no bcrypt.
func TestMatchAPIKeyRemembersFourthKey(t *testing.T) {
	member := &MemberWithDomains{}
	var last string
	for i := range 4 {
		key, err := GenerateAPIKey()
		if err != nil {
			t.Fatal(err)
		}
		hash, err := HashAPIKey(key)
		if err != nil {
			t.Fatal(err)
		}
		member.APIKeys = append(member.APIKeys, APIKeyAuth{ID: string(rune('a' + i)), Hash: hash})
		last = key
	}
	start := time.Now()
	if got, ok := member.MatchAPIKey(last); !ok || got.KeyID != "d" {
		t.Fatalf("first match = %+v, %v", got, ok)
	}
	first := time.Since(start)
	for i, stored := range member.APIKeys {
		if verifiedKeys.has(last, stored.Hash) != (i == 3) {
			t.Fatalf("key %d remembered = %v", i, i != 3)
		}
	}
	start = time.Now()
	if got, ok := member.MatchAPIKey(last); !ok || got.KeyID != "d" || !got.AllDomains {
		t.Fatalf("second match = %+v, %v", got, ok)
	}
	t.Logf("fourth key: first sign-in %s, later sign-in %s", first, time.Since(start))
	member.APIKeys = member.APIKeys[:3]
	if _, ok := member.MatchAPIKey(last); ok {
		t.Fatal("a remembered key matched after its hash was no longer offered")
	}
}

func TestVerifiedKeyCacheStaysBoundedAndExpires(t *testing.T) {
	cache := newVerifiedKeyCache(3, time.Hour)
	for i := range 10 {
		cache.add("key", []byte{byte(i)})
	}
	if len(cache.byHash) != 3 {
		t.Fatalf("cache holds %d hashes, want 3", len(cache.byHash))
	}
	if !cache.has("key", []byte{9}) || cache.has("other", []byte{9}) {
		t.Fatal("latest entry not kept, or wrong key accepted")
	}
	short := newVerifiedKeyCache(3, -time.Second)
	short.add("key", []byte{1})
	if short.has("key", []byte{1}) {
		t.Fatal("expired entry still counted")
	}
}
