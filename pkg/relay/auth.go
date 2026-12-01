// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// GenerateAPIKey creates a new random API key with the "atmos_" prefix.
func GenerateAPIKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate random bytes: %w", err)
	}
	return "atmos_" + base64.RawURLEncoding.EncodeToString(b), nil
}

// HashAPIKey returns a bcrypt hash of the API key for storage.
func HashAPIKey(key string) ([]byte, error) {
	return bcrypt.GenerateFromPassword([]byte(key), bcrypt.DefaultCost)
}

// VerifyAPIKey checks if a plaintext API key matches a bcrypt hash. A key
// that matched this hash in the last verifiedKeyTTL is confirmed from memory;
// any other key still pays the full bcrypt cost.
func VerifyAPIKey(key string, hash []byte) bool {
	return verifiedKeys.has(key, hash) || bcryptMatch(key, hash)
}

// bcryptMatch runs the bcrypt check and remembers a match.
func bcryptMatch(key string, hash []byte) bool {
	if bcrypt.CompareHashAndPassword(hash, []byte(key)) != nil {
		return false
	}
	verifiedKeys.add(key, hash)
	return true
}

const (
	// verifiedKeyLimit bounds the memory of keys already checked by bcrypt.
	verifiedKeyLimit = 4096
	// verifiedKeyTTL makes a remembered key pay bcrypt again now and then.
	verifiedKeyTTL = 10 * time.Minute
)

// verifiedKeys remembers, per stored bcrypt hash, a keyed digest of the key
// that matched it. It never decides on its own that a key is valid: callers
// must pass the hashes freshly loaded for this sign-in, with revoked keys
// left out (every caller loads them from the store on each sign-in). So a
// revoked or rotated key stops working at once, because its hash is no
// longer offered. A wrong key never matches a remembered digest and falls
// through to bcrypt, so failed sign-ins take as long as before.
//
// The digests are HMAC-SHA256 under a secret made at start-up. Someone who
// can read process memory could test guesses against them faster than
// bcrypt allows; generated keys are 256-bit random values, so that does not
// make them guessable.
var verifiedKeys = newVerifiedKeyCache(verifiedKeyLimit, verifiedKeyTTL)

type verifiedKey struct {
	digest  [sha256.Size]byte
	expires time.Time
}

type verifiedKeyCache struct {
	secret []byte
	limit  int
	ttl    time.Duration
	mu     sync.Mutex
	byHash map[string]verifiedKey
}

func newVerifiedKeyCache(limit int, ttl time.Duration) *verifiedKeyCache {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		panic(fmt.Sprintf("relay: crypto/rand.Read for verified key cache: %v", err))
	}
	return &verifiedKeyCache{secret: secret, limit: limit, ttl: ttl, byHash: make(map[string]verifiedKey)}
}

func (c *verifiedKeyCache) digest(key string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, c.secret)
	mac.Write([]byte(key))
	var sum [sha256.Size]byte
	copy(sum[:], mac.Sum(nil))
	return sum
}

func (c *verifiedKeyCache) has(key string, hash []byte) bool {
	c.mu.Lock()
	entry, ok := c.byHash[string(hash)]
	c.mu.Unlock()
	if !ok || time.Now().After(entry.expires) {
		return false
	}
	got := c.digest(key)
	return hmac.Equal(got[:], entry.digest[:])
}

func (c *verifiedKeyCache) add(key string, hash []byte) {
	entry := verifiedKey{digest: c.digest(key), expires: time.Now().Add(c.ttl)}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.byHash[string(hash)]; !ok && len(c.byHash) >= c.limit {
		now := time.Now()
		for old, e := range c.byHash {
			if now.After(e.expires) {
				delete(c.byHash, old)
			}
		}
		for old := range c.byHash {
			if len(c.byHash) < c.limit {
				break
			}
			delete(c.byHash, old)
		}
	}
	c.byHash[string(hash)] = entry
}

// dummyAPIKeyHash is a bcrypt hash over random-at-startup bytes, used
// solely to burn bcrypt-shaped CPU on auth paths that short-circuit
// before reaching the real VerifyAPIKey call (e.g. "DID not found",
// "domain not registered"). Without this, the no-record branch returns
// in <1ms while the bad-key branch runs a full bcrypt (~100ms), which
// is a reliable remote enumeration oracle against any caller who can
// time the relay.
//
// HC-3 fail-closed: a silently failed crypto/rand.Read would leave the
// dummy hash deterministic across restarts and — worse — based on
// zeroed input, producing the same hash every boot. That turns the
// "no-record" timing-equalizer into a constant-time oracle for a
// fixed hash, defeating the defense. Panic at package init mirrors
// the pattern in cmd/relay/send_api.go and internal/admin/api.go:
// if the RNG is broken at startup, the whole relay is unsafe to run,
// so refuse to start.
//
// The secret that was hashed is never referenced again — the only
// property we care about is "CompareHashAndPassword against this hash
// takes the same time as against any other DefaultCost hash", which is
// true for any hash produced by bcrypt.GenerateFromPassword at the same
// cost. Fresh bytes on every process start avoid shipping a statically-
// known hash in the binary.
var dummyAPIKeyHash = func() []byte {
	h, err := computeDummyAPIKeyHash(rand.Reader)
	if err != nil {
		panic(fmt.Sprintf("relay: computeDummyAPIKeyHash at startup: %v", err))
	}
	return h
}()

// computeDummyAPIKeyHash generates a bcrypt-shaped dummy hash from
// random bytes drawn from randSource. Returns an error rather than
// silently producing a degraded hash when either the RNG read or the
// bcrypt step fails. Exported (within-package) so callers — both the
// package-level var initializer and tests — can opt into fail-closed
// behavior by handling the error explicitly.
func computeDummyAPIKeyHash(randSource io.Reader) ([]byte, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(randSource, b); err != nil {
		return nil, fmt.Errorf("read random bytes: %w", err)
	}
	h, err := HashAPIKey(string(b))
	if err != nil {
		return nil, fmt.Errorf("hash api key: %w", err)
	}
	return h, nil
}

// MatchAPIKey verifies a presented plaintext key against the member's
// credentials and returns the matched scope (chainlink #350). The order is
// load-bearing:
//
//  1. Account-owned api_keys rows (m.APIKeys) are checked FIRST. These are
//     the source of truth post-decouple: they carry per-key scope and
//     revocation (the store only loads non-revoked rows into APIKeys, so a
//     revoked key never appears here and can never match).
//  2. Legacy per-domain member_domains.api_key_hash (m.Domains[i].APIKeyHash)
//     is the cutover fallback so a key that hasn't been backfilled into
//     api_keys yet — or a node where the backfill migration hasn't run —
//     still authenticates. A fallback match is always domain-scoped to the
//     domain whose hash matched (KeyID == "").
//
// Scope is NOT enforced here — the caller compares the returned match against
// the actual send's From: domain (via PermitsDomain) and separately confirms
// the domain is owned by the member. This split keeps the cross-scope-send
// rejection in one obvious place at each call site.
//
// Timing: a key that matched one of these hashes recently is confirmed from
// memory without bcrypt. Any other key gets a bcrypt comparison per
// candidate, breaking on the first match, like the pre-#350 per-domain loop,
// so a wrong key costs what it did before. It does NOT itself equalize
// the unknown-member branch — callers still invoke EqualizeAPIKeyBcryptTiming
// on the member-not-found path so the DID-enumeration oracle defense (#592)
// is preserved end-to-end.
func (m *MemberWithDomains) MatchAPIKey(key string) (APIKeyMatch, bool) {
	// A key seen before matches from memory, so a member with several keys
	// does not pay bcrypt for the ones listed ahead of it.
	for i := range m.APIKeys {
		if verifiedKeys.has(key, m.APIKeys[i].Hash) {
			return apiKeyMatch(m.APIKeys[i]), true
		}
	}
	for i := range m.APIKeys {
		if bcryptMatch(key, m.APIKeys[i].Hash) {
			return apiKeyMatch(m.APIKeys[i]), true
		}
	}
	// Cutover fallback: legacy per-domain hash. Always domain-scoped.
	for i := range m.Domains {
		if VerifyAPIKey(key, m.Domains[i].APIKeyHash) {
			return APIKeyMatch{
				KeyID:       "",
				ScopeDomain: m.Domains[i].Domain,
				AllDomains:  false,
			}, true
		}
	}
	return APIKeyMatch{}, false
}

func apiKeyMatch(key APIKeyAuth) APIKeyMatch {
	return APIKeyMatch{KeyID: key.ID, ScopeDomain: key.ScopeDomain, AllDomains: key.ScopeDomain == ""}
}

// EqualizeAPIKeyBcryptTiming burns an approximately-bcrypt-shaped
// amount of CPU so an auth path that short-circuits before reaching
// VerifyAPIKey (e.g. unknown DID, unregistered domain) takes the same
// wall-clock time as the real "found, wrong key" branch. The result
// is intentionally discarded — the cycles are the point.
//
// Call this on every auth branch that *doesn't* run VerifyAPIKey but
// otherwise would expose response-time information about whether a
// record exists. The HTTP send API, SMTP AUTH, and admin self-service
// endpoints all use this pattern. See chainlink #592 and CR-6.
func EqualizeAPIKeyBcryptTiming(providedKey string) {
	_ = VerifyAPIKey(providedKey, dummyAPIKeyHash)
}
