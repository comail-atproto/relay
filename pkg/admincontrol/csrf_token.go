// SPDX-License-Identifier: AGPL-3.0-or-later

package admincontrol

// Double-submit CSRF protection requires matching non-empty cookie and header
// values for writes. Issuance returns an existing non-empty cookie unchanged
// or generates 32 random bytes encoded as base64url. There is no server-side
// token state. Route owners supply authentication, issuance method checks and
// any origin policy independently.

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"time"
)

// CSRFTokenConfig names the cookie and request header for validation.
// Issuance requires CookieName; validation requires both names.
type CSRFTokenConfig struct {
	CookieName string
	HeaderName string

	// Secure sets the issued cookie attribute directly; its zero value is false.
	// Configure it for the browser-facing connection.
	Secure bool

	// MaxAge sets new cookie lifetime; non-positive values use 12 hours.
	// Reusing a request cookie does not renew its lifetime.
	MaxAge time.Duration
}

func (c CSRFTokenConfig) defaultsApplied() CSRFTokenConfig {
	out := c
	if out.MaxAge <= 0 {
		out.MaxAge = 12 * time.Hour
	}
	return out
}

// ErrCSRFTokenMissing identifies absent or empty cookie/header values.
// ErrCSRFTokenMismatch identifies present values that differ.
var (
	ErrCSRFTokenMissing  = errors.New("csrf: token missing")
	ErrCSRFTokenMismatch = errors.New("csrf: token mismatch")
)

// ValidateDoubleSubmit requires non-empty cookie and header values and
// compares them in constant time. It does not validate token format or expiry.
func ValidateDoubleSubmit(r *http.Request, cfg CSRFTokenConfig) error {
	if cfg.CookieName == "" || cfg.HeaderName == "" {
		return errors.New("csrf: middleware misconfigured (empty cookie or header name)")
	}
	c, err := r.Cookie(cfg.CookieName)
	if err != nil || c == nil || c.Value == "" {
		return ErrCSRFTokenMissing
	}
	hdr := r.Header.Get(cfg.HeaderName)
	if hdr == "" {
		return ErrCSRFTokenMissing
	}
	if subtle.ConstantTimeCompare([]byte(c.Value), []byte(hdr)) != 1 {
		return ErrCSRFTokenMismatch
	}
	return nil
}

// IssueToken returns an existing non-empty cookie without replacing it.
// Otherwise it generates a token and sets an HttpOnly, SameSite=Strict cookie
// with Path=/ and the configured Secure attribute. Random-source failures
// return an error. The caller owns authentication and method restrictions.
func IssueToken(w http.ResponseWriter, r *http.Request, cfg CSRFTokenConfig) (string, error) {
	cfg = cfg.defaultsApplied()
	if cfg.CookieName == "" {
		return "", errors.New("csrf: IssueToken called with empty cookie name")
	}
	if c, err := r.Cookie(cfg.CookieName); err == nil && c != nil && c.Value != "" {
		return c.Value, nil
	}
	token, err := newCSRFToken()
	if err != nil {
		return "", err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cfg.CookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   cfg.Secure,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(cfg.MaxAge.Seconds()),
	})
	return token, nil
}

// RequireDoubleSubmitToken lets GET, HEAD and OPTIONS pass through.
// Other methods require matching cookie/header values; failures return 403.
func RequireDoubleSubmitToken(cfg CSRFTokenConfig) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
				next.ServeHTTP(w, r)
				return
			}
			switch err := ValidateDoubleSubmit(r, cfg); {
			case errors.Is(err, ErrCSRFTokenMissing):
				http.Error(w, "forbidden: csrf token required (GET the issuance endpoint first)", http.StatusForbidden)
				return
			case errors.Is(err, ErrCSRFTokenMismatch):
				http.Error(w, "forbidden: csrf token mismatch", http.StatusForbidden)
				return
			case err != nil:
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// newCSRFToken encodes 32 random bytes as unpadded base64url for cookies and headers.
func newCSRFToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}
