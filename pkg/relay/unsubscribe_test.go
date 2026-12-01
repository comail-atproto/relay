// SPDX-License-Identifier: AGPL-3.0-or-later

package relay

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSuppStore is a minimal in-memory SuppressionStore for handler tests.
type fakeSuppStore struct {
	mu      sync.Mutex
	entries map[string]string // key "did|recipient" -> source
	err     error             // optional injected error for InsertSuppression
}

func newFakeSuppStore() *fakeSuppStore {
	return &fakeSuppStore{entries: map[string]string{}}
}

func (f *fakeSuppStore) InsertSuppression(ctx context.Context, did, recipient, source string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.entries[did+"|"+strings.ToLower(recipient)] = source
	return nil
}

func (f *fakeSuppStore) IsSuppressed(ctx context.Context, did, recipient string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.entries[did+"|"+strings.ToLower(recipient)]
	return ok, nil
}

func TestSignAndVerifyUnsubToken_RoundTrip(t *testing.T) {
	key := []byte("test-key-32-bytes-long-000000000")
	now := time.Now()
	tok := UnsubToken{
		MemberDID: "did:plc:test1234567890",
		Recipient: "user@example.com",
		ExpiresAt: now.Add(time.Hour),
	}
	signed := SignUnsubToken(key, tok)
	if signed == "" {
		t.Fatal("expected non-empty token")
	}
	if !strings.Contains(signed, ".") {
		t.Fatalf("expected token to contain '.' separator: %q", signed)
	}

	got, err := VerifyUnsubToken(key, signed, now)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got.MemberDID != tok.MemberDID {
		t.Errorf("MemberDID: got %q want %q", got.MemberDID, tok.MemberDID)
	}
	if got.Recipient != tok.Recipient {
		t.Errorf("Recipient: got %q want %q", got.Recipient, tok.Recipient)
	}
	if got.ExpiresAt.Unix() != tok.ExpiresAt.Unix() {
		t.Errorf("ExpiresAt: got %v want %v", got.ExpiresAt, tok.ExpiresAt)
	}
}

func TestVerifyUnsubToken_RejectsTampered(t *testing.T) {
	key := []byte("test-key-32-bytes-long-000000000")
	now := time.Now()
	signed := SignUnsubToken(key, UnsubToken{
		MemberDID: "did:plc:test",
		Recipient: "user@example.com",
		ExpiresAt: now.Add(time.Hour),
	})

	// Flip a character in the MIDDLE of the signature. Flipping the last
	// base64url character only changes padding bits and may leave the
	// decoded byte sequence identical — not a reliable tamper test.
	dot := strings.IndexByte(signed, '.')
	if dot < 0 || dot >= len(signed)-3 {
		t.Fatalf("unexpected signed token shape: %q", signed)
	}
	midIdx := dot + 3 // well inside the signature, not padding
	runes := []byte(signed)
	// Swap the character to a definitely-different one in the base64url alphabet.
	if runes[midIdx] == 'A' {
		runes[midIdx] = 'B'
	} else {
		runes[midIdx] = 'A'
	}
	tampered := string(runes)
	if tampered == signed {
		t.Fatal("tamper did not actually modify the token")
	}

	if _, err := VerifyUnsubToken(key, tampered, now); err == nil {
		t.Fatal("expected error for tampered signature, got nil")
	}
}

func TestVerifyUnsubToken_RejectsWrongKey(t *testing.T) {
	key1 := []byte("key-one-32-bytes-long-0000000000")
	key2 := []byte("key-two-32-bytes-long-0000000000")
	now := time.Now()
	signed := SignUnsubToken(key1, UnsubToken{
		MemberDID: "did:plc:test",
		Recipient: "user@example.com",
		ExpiresAt: now.Add(time.Hour),
	})

	if _, err := VerifyUnsubToken(key2, signed, now); err == nil {
		t.Fatal("expected signature mismatch with wrong key")
	}
}

func TestVerifyUnsubToken_RejectsExpired(t *testing.T) {
	key := []byte("test-key-32-bytes-long-000000000")
	issued := time.Now()
	signed := SignUnsubToken(key, UnsubToken{
		MemberDID: "did:plc:test",
		Recipient: "user@example.com",
		ExpiresAt: issued.Add(time.Hour),
	})

	// Verify one second after expiry — should fail.
	if _, err := VerifyUnsubToken(key, signed, issued.Add(time.Hour+time.Second)); err == nil {
		t.Fatal("expected expired token error")
	}
}

func TestVerifyUnsubToken_RejectsBadFormat(t *testing.T) {
	key := []byte("test-key-32-bytes-long-000000000")
	now := time.Now()

	cases := []string{
		"",                 // empty
		"no-dot-separator", // missing signature separator
		"bad!chars.!!",     // invalid base64
		"....",             // empty components
		".justsig",         // empty payload
	}
	for _, c := range cases {
		if _, err := VerifyUnsubToken(key, c, now); err == nil {
			t.Errorf("expected error for %q, got nil", c)
		}
	}
}

func TestUnsubscriber_HeaderValues(t *testing.T) {
	key := []byte("test-key-32-bytes-long-000000000")
	store := newFakeSuppStore()
	u := NewUnsubscriber(key, store, "https://smtp.atmos.email")
	now := time.Now()

	lu, lup := u.HeaderValues("did:plc:abc", "user@example.com", now)
	if !strings.HasPrefix(lu, "<https://smtp.atmos.email/u/") {
		t.Errorf("List-Unsubscribe should start with angle-bracketed HTTPS URL: %q", lu)
	}
	if !strings.Contains(lu, "<mailto:unsubscribe@atmos.email") {
		t.Errorf("List-Unsubscribe should include mailto: URI: %q", lu)
	}
	if lup != "List-Unsubscribe=One-Click" {
		t.Errorf("List-Unsubscribe-Post: got %q want %q", lup, "List-Unsubscribe=One-Click")
	}
}

func TestUnsubscriber_HandlerPostRecordsSuppression(t *testing.T) {
	key := []byte("test-key-32-bytes-long-000000000")
	store := newFakeSuppStore()
	u := NewUnsubscriber(key, store, "https://smtp.atmos.email")
	now := time.Now()

	tok := SignUnsubToken(key, UnsubToken{
		MemberDID: "did:plc:abc",
		Recipient: "user@example.com",
		ExpiresAt: now.Add(UnsubTokenTTL),
	})

	req := httptest.NewRequest(http.MethodPost, "/u/"+tok, strings.NewReader("List-Unsubscribe=One-Click"))
	rec := httptest.NewRecorder()

	u.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
	}
	suppressed, _ := store.IsSuppressed(context.Background(), "did:plc:abc", "user@example.com")
	if !suppressed {
		t.Error("expected suppression to be recorded")
	}
}

func TestUnsubscriber_HandlerGetShowsConfirmation(t *testing.T) {
	key := []byte("test-key-32-bytes-long-000000000")
	store := newFakeSuppStore()
	u := NewUnsubscriber(key, store, "https://smtp.atmos.email")
	now := time.Now()

	tok := SignUnsubToken(key, UnsubToken{
		MemberDID: "did:plc:abc",
		Recipient: "user@example.com",
		ExpiresAt: now.Add(UnsubTokenTTL),
	})

	req := httptest.NewRequest(http.MethodGet, "/u/"+tok, nil)
	rec := httptest.NewRecorder()

	u.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("expected text/html response, got %q", ct)
	}
	if !strings.Contains(rec.Body.String(), "user@example.com") {
		t.Errorf("expected recipient in confirmation body")
	}
	suppressed, _ := store.IsSuppressed(context.Background(), "did:plc:abc", "user@example.com")
	if !suppressed {
		t.Error("expected GET to also record suppression")
	}
}

func TestUnsubscriber_HandlerHeadDoesNotSuppress(t *testing.T) {
	// Email-link checkers (Outlook SafeLinks, anti-phishing) issue HEAD/GET
	// requests. GET is the user-facing confirmation; HEAD must NOT record a
	// suppression, otherwise a link-scanner could accidentally unsubscribe
	// the whole world.
	key := []byte("test-key-32-bytes-long-000000000")
	store := newFakeSuppStore()
	u := NewUnsubscriber(key, store, "https://smtp.atmos.email")
	now := time.Now()

	tok := SignUnsubToken(key, UnsubToken{
		MemberDID: "did:plc:abc",
		Recipient: "user@example.com",
		ExpiresAt: now.Add(UnsubTokenTTL),
	})

	req := httptest.NewRequest(http.MethodHead, "/u/"+tok, nil)
	rec := httptest.NewRecorder()
	u.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected HEAD 200, got %d", rec.Code)
	}
	if supp, _ := store.IsSuppressed(context.Background(), "did:plc:abc", "user@example.com"); supp {
		t.Error("HEAD must NOT record suppression")
	}
}

func TestUnsubscriber_HandlerRejectsInvalidToken(t *testing.T) {
	key := []byte("test-key-32-bytes-long-000000000")
	store := newFakeSuppStore()
	u := NewUnsubscriber(key, store, "https://smtp.atmos.email")

	cases := []string{
		"/u/",                 // empty
		"/u/malformed",        // no dot separator
		"/u/AAAA.BBBB",        // valid b64 but bad sig
		"/u/some/nested/path", // extra slashes
	}
	for _, path := range cases {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		rec := httptest.NewRecorder()
		u.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: expected 404, got %d", path, rec.Code)
		}
	}

	// Expired token — separately to exercise the signed-but-stale path.
	expiredTok := SignUnsubToken(key, UnsubToken{
		MemberDID: "did:plc:abc",
		Recipient: "user@example.com",
		ExpiresAt: time.Now().Add(-time.Hour),
	})
	req := httptest.NewRequest(http.MethodPost, "/u/"+expiredTok, nil)
	rec := httptest.NewRecorder()
	u.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("expired token: expected 404, got %d", rec.Code)
	}
}

func TestUnsubscriber_HandlerMethodNotAllowed(t *testing.T) {
	key := []byte("test-key-32-bytes-long-000000000")
	store := newFakeSuppStore()
	u := NewUnsubscriber(key, store, "https://smtp.atmos.email")

	tok := SignUnsubToken(key, UnsubToken{
		MemberDID: "did:plc:abc",
		Recipient: "user@example.com",
		ExpiresAt: time.Now().Add(time.Hour),
	})

	for _, method := range []string{http.MethodPut, http.MethodDelete, http.MethodPatch} {
		req := httptest.NewRequest(method, "/u/"+tok, nil)
		rec := httptest.NewRecorder()
		u.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: expected 405, got %d", method, rec.Code)
		}
	}
}

func TestUnsubscriber_HandlerStoreFailureReturns500(t *testing.T) {
	key := []byte("test-key-32-bytes-long-000000000")
	store := newFakeSuppStore()
	store.err = fmt.Errorf("db down")
	u := NewUnsubscriber(key, store, "https://smtp.atmos.email")

	tok := SignUnsubToken(key, UnsubToken{
		MemberDID: "did:plc:abc",
		Recipient: "user@example.com",
		ExpiresAt: time.Now().Add(time.Hour),
	})
	req := httptest.NewRequest(http.MethodPost, "/u/"+tok, nil)
	rec := httptest.NewRecorder()
	u.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("expected 500 on store failure, got %d", rec.Code)
	}
}

func TestLoadOrCreateUnsubKey_CreatesThenReuses(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/unsub.key"

	key1, err := LoadOrCreateUnsubKey(path)
	if err != nil {
		t.Fatalf("first call: %v", err)
	}
	if len(key1) != 32 {
		t.Fatalf("expected 32 bytes, got %d", len(key1))
	}

	key2, err := LoadOrCreateUnsubKey(path)
	if err != nil {
		t.Fatalf("second call: %v", err)
	}
	if string(key1) != string(key2) {
		t.Error("expected second call to return same key as first")
	}
}

func TestUnsubscribeConfirmationUsesStandaloneBranding(t *testing.T) {
	key := []byte("test-key-32-bytes-long-000000000")
	u := NewUnsubscriber(key, newFakeSuppStore(), "https://smtp.example.test")
	token := SignUnsubToken(key, UnsubToken{MemberDID: "did:plc:synthetic", Recipient: "reader@example.test", ExpiresAt: time.Now().Add(time.Hour)})
	response := httptest.NewRecorder()
	u.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/u/"+token, nil))

	decoder := xml.NewDecoder(response.Body)
	decoder.Strict = false
	decoder.AutoClose = xml.HTMLAutoClose
	decoder.Entity = xml.HTMLEntity
	brand, main := false, 0
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		element, ok := token.(xml.StartElement)
		if !ok {
			continue
		}
		if element.Name.Local == "link" || element.Name.Local == "script" || element.Name.Local == "img" {
			t.Fatalf("standalone confirmation depends on an asset: %s", element.Name.Local)
		}
		if element.Name.Local == "main" {
			main++
		}
		for _, attr := range element.Attr {
			if element.Name.Local == "a" && attr.Name.Local == "aria-label" && attr.Value == "comail home" {
				brand = true
			}
		}
	}
	if !brand || main != 1 {
		t.Fatalf("confirmation has brand link=%t and %d main landmarks; want standalone branding", brand, main)
	}
}

func TestUnsubscribeConfirmationEscapesRecipient(t *testing.T) {
	key := []byte("test-key-32-bytes-long-000000000")
	u := NewUnsubscriber(key, newFakeSuppStore(), "https://smtp.example.test")
	recipient := `<img src=x onerror=alert(1)>@example.test`
	token := SignUnsubToken(key, UnsubToken{MemberDID: "did:plc:synthetic", Recipient: recipient, ExpiresAt: time.Now().Add(time.Hour)})
	response := httptest.NewRecorder()
	u.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/u/"+token, nil))
	body := response.Body.String()
	if response.Code != http.StatusOK || strings.Contains(body, recipient) || !strings.Contains(body, "&lt;img src=x onerror=alert(1)&gt;@example.test") {
		t.Fatalf("confirmation did not safely render the recipient: status=%d", response.Code)
	}
}
