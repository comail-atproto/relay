// SPDX-License-Identifier: AGPL-3.0-or-later

// Package relay — List-Unsubscribe one-click support.
//
// Gmail's February 2024 bulk sender rules require List-Unsubscribe +
// List-Unsubscribe-Post: List-Unsubscribe=One-Click headers for senders
// of >5000 messages/day. Below that threshold the headers still contribute
// positively to deliverability, especially for new-domain senders.
//
// This file implements:
//   - A stateless HMAC-signed token encoding (member_did, recipient, exp)
//   - An HTTP handler serving POST /u/{token} (one-click) and GET /u/{token}
//     (browser confirmation) which records suppressions in the store.
//
// The SMTP accept path (see cmd/relay/main.go) consults Store.IsSuppressed
// to block subsequent sends to a suppressed recipient with 550.
package relay

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// SuppressionStore is the subset of the relay store that the unsubscribe
// handler needs. Keeping the interface narrow makes the handler trivial
// to test with a fake.
type SuppressionStore interface {
	InsertSuppression(ctx context.Context, memberDID, recipient, source string) error
	IsSuppressed(ctx context.Context, memberDID, recipient string) (bool, error)
}

// UnsubTokenTTL is how long an unsubscribe token remains valid once issued.
// Long enough that users can unsubscribe months later; short enough that a
// leaked old token can't be replayed indefinitely.
const UnsubTokenTTL = 365 * 24 * time.Hour

// UnsubToken is the payload encoded into the unsubscribe URL.
type UnsubToken struct {
	MemberDID string
	Recipient string
	ExpiresAt time.Time
}

// SignUnsubToken produces a URL-safe token string for the given payload.
// Format: base64url(did|recipient|exp_unix) + "." + base64url(hmac(payload, key)).
// The "." separator is URL-safe and unambiguous (base64url never contains it).
func SignUnsubToken(key []byte, tok UnsubToken) string {
	payload := tok.MemberDID + "|" + tok.Recipient + "|" + strconv.FormatInt(tok.ExpiresAt.Unix(), 10)
	encPayload := base64.RawURLEncoding.EncodeToString([]byte(payload))
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return encPayload + "." + sig
}

// VerifyUnsubToken parses and verifies a token. Returns the payload on success
// or an error describing what failed (invalid format, bad signature, expired).
// Errors intentionally do not distinguish "bad signature" from "bad format"
// externally — the handler responds 404 for any invalid token to avoid
// leaking signing-key timing information.
func VerifyUnsubToken(key []byte, token string, now time.Time) (UnsubToken, error) {
	dot := strings.IndexByte(token, '.')
	if dot < 0 {
		return UnsubToken{}, errors.New("unsub: missing signature separator")
	}
	encPayload, encSig := token[:dot], token[dot+1:]

	payloadBytes, err := base64.RawURLEncoding.DecodeString(encPayload)
	if err != nil {
		return UnsubToken{}, fmt.Errorf("unsub: decode payload: %w", err)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(encSig)
	if err != nil {
		return UnsubToken{}, fmt.Errorf("unsub: decode signature: %w", err)
	}

	mac := hmac.New(sha256.New, key)
	mac.Write(payloadBytes)
	expected := mac.Sum(nil)
	if !hmac.Equal(expected, sigBytes) {
		return UnsubToken{}, errors.New("unsub: signature mismatch")
	}

	parts := strings.SplitN(string(payloadBytes), "|", 3)
	if len(parts) != 3 {
		return UnsubToken{}, errors.New("unsub: malformed payload")
	}
	expUnix, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil {
		return UnsubToken{}, fmt.Errorf("unsub: parse exp: %w", err)
	}
	tok := UnsubToken{
		MemberDID: parts[0],
		Recipient: parts[1],
		ExpiresAt: time.Unix(expUnix, 0),
	}
	if now.After(tok.ExpiresAt) {
		return UnsubToken{}, errors.New("unsub: token expired")
	}
	if tok.MemberDID == "" || tok.Recipient == "" {
		return UnsubToken{}, errors.New("unsub: empty fields")
	}
	return tok, nil
}

// LoadOrCreateUnsubKey reads a 32-byte HMAC key from path, generating a fresh
// one if the file does not exist. The file is created with 0600 perms.
// A stable key across relay restarts is required so tokens embedded in
// previously-sent messages remain valid.
func LoadOrCreateUnsubKey(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		if len(data) < 32 {
			return nil, fmt.Errorf("unsub key too short (%d bytes, want 32)", len(data))
		}
		return data[:32], nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("read unsub key: %w", err)
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate unsub key: %w", err)
	}
	if err := os.WriteFile(path, key, 0o600); err != nil {
		return nil, fmt.Errorf("write unsub key: %w", err)
	}
	return key, nil
}

// Unsubscriber bundles the signing key + store for the HTTP handler and
// the outbound-header helpers.
type Unsubscriber struct {
	templates *MailTemplateSet
	key       []byte
	store     SuppressionStore
	// BaseURL is the public URL prefix used in List-Unsubscribe headers,
	// e.g. "https://smtp.atmos.email". No trailing slash.
	BaseURL string
}

// NewUnsubscriber constructs an Unsubscriber. baseURL must not have a trailing slash.
func NewUnsubscriber(key []byte, store SuppressionStore, baseURL string) *Unsubscriber {
	return &Unsubscriber{
		key:     key,
		store:   store,
		BaseURL: strings.TrimRight(baseURL, "/"),
	}
}

// SetMailTemplates installs an operator-configured template set used
// for the browser confirmation page. Nil keeps embedded defaults.
func (u *Unsubscriber) SetMailTemplates(set *MailTemplateSet) { u.templates = set }

// HeaderValues returns the value strings for the List-Unsubscribe and
// List-Unsubscribe-Post headers to emit on a message from memberDID to
// recipient. Callers prepend these to the raw message before DKIM signing.
//
// Both mailto: and https: URIs are included per RFC 8058 §3: the MUA
// uses whichever it supports; Gmail uses the https one-click URL.
func (u *Unsubscriber) HeaderValues(memberDID, recipient string, now time.Time) (listUnsub, listUnsubPost string) {
	tok := SignUnsubToken(u.key, UnsubToken{
		MemberDID: memberDID,
		Recipient: recipient,
		ExpiresAt: now.Add(UnsubTokenTTL),
	})
	httpsURL := u.BaseURL + "/u/" + tok
	mailtoURL := "mailto:unsubscribe@atmos.email?subject=unsub-" + tok
	listUnsub = "<" + httpsURL + ">, <" + mailtoURL + ">"
	listUnsubPost = "List-Unsubscribe=One-Click"
	return
}

// Handler returns an http.Handler that serves GET /u/{token} and POST /u/{token}.
//
// POST: RFC 8058 one-click unsubscribe. Body is ignored (per spec, MUAs send
//
//	"List-Unsubscribe=One-Click" but we accept any body). Records suppression,
//	returns 200 with minimal text/plain body.
//
// GET:  Human-facing confirmation page. Records suppression on click and
//
//	returns a minimal HTML confirmation.
//
// Invalid/expired tokens return 404 (to avoid leaking whether the signing
// key has changed).
//
// The handler is mounted under /u/ with trailing-slash strip.
func (u *Unsubscriber) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Expect /u/{token}. r.URL.Path has been routed via /u/ prefix.
		tokenStr := strings.TrimPrefix(r.URL.Path, "/u/")
		if tokenStr == "" || strings.Contains(tokenStr, "/") {
			http.NotFound(w, r)
			return
		}

		tok, err := VerifyUnsubToken(u.key, tokenStr, time.Now())
		if err != nil {
			http.NotFound(w, r)
			return
		}

		// Methods: GET (browser) and POST (one-click) both record suppression.
		// HEAD allowed for link-checkers; does NOT record suppression.
		switch r.Method {
		case http.MethodHead:
			w.WriteHeader(http.StatusOK)
			return
		case http.MethodGet, http.MethodPost:
			// proceed
		default:
			w.Header().Set("Allow", "GET, POST, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		// Drain body (one-click POST bodies are small per RFC 8058).
		if r.Body != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 4096))
			_ = r.Body.Close()
		}

		source := "list-unsubscribe-post"
		if r.Method == http.MethodGet {
			source = "list-unsubscribe-web"
		}

		if err := u.store.InsertSuppression(r.Context(), tok.MemberDID, tok.Recipient, source); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}

		if r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("Unsubscribed.\n"))
			return
		}

		// GET — human confirmation page, rendered from the embedded
		// template with the recipient contextually escaped.
		set := u.templates
		if set == nil {
			set = defaultMailTemplates
		}
		page, err := set.renderUnsubscribeConfirm(tok.Recipient)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(page))
	})
}
