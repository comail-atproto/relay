// SPDX-License-Identifier: AGPL-3.0-or-later

// Package operatorclient accesses the Relay operator authority over a Unix
// socket without importing Relay storage or service implementations.
package operatorclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	MaxRequestBytes  = 1 << 20
	MaxResponseBytes = 16 << 20
)

var (
	ErrUnauthorized = errors.New("application control: unauthorized")
	ErrForbidden    = errors.New("application control: forbidden")
	ErrUnsupported  = errors.New("application control: unsupported operation")
	ErrConflict     = errors.New("application control: state conflicts with requested operation")
	ErrNotFound     = errors.New("application control: resource not found")
	ErrInvalid      = errors.New("application control: invalid request")
	ErrInternal     = errors.New("application control: operation failed")
	ErrUnavailable  = errors.New("application control: authority unavailable; outcome may be unknown")
	identifier      = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9-]{0,95}$`)
)

type envelope struct {
	Data  json.RawMessage `json:"data,omitempty"`
	Error string          `json:"error,omitempty"`
}

type errorCodes struct{ byCode map[string]error }

func makeErrorCodes(extra map[string]error) (errorCodes, error) {
	codes := errorCodes{byCode: map[string]error{
		"conflict": ErrConflict, "notfound": ErrNotFound, "unauthorized": ErrUnauthorized, "forbidden": ErrForbidden, "unsupported": ErrUnsupported, "invalid": ErrInvalid,
		"internal": ErrInternal, "unavailable": ErrUnavailable, "cancelled": context.Canceled, "deadline": context.DeadlineExceeded,
	}}
	for name, err := range extra {
		if !(identifier.MatchString(name)) || err == nil || codes.byCode[name] != nil {
			return codes, ErrInvalid
		}
		codes.byCode[name] = err
	}
	return codes, nil
}

type operatorSessionKey struct{}
type operatorSession struct{ ticket, userAgent string }

// WithOperatorSession forwards the signed browser ticket to the authority,
// which verifies it independently and reloads the role.
func WithOperatorSession(ctx context.Context, ticket, userAgent string) context.Context {
	return context.WithValue(ctx, operatorSessionKey{}, operatorSession{ticket, userAgent})
}

// Client reaches only the configured Unix socket; neither request data nor an
// HTTP redirect can select a network destination or leak the credential.
type Client struct {
	scope, token string
	http         *http.Client
	transport    *http.Transport
	errors       errorCodes
}

func validCredential(token string) bool {
	if len(token) < 32 || len(token) > 4096 {
		return false
	}
	for _, r := range token {
		if r <= 0x20 || r >= 0x7f {
			return false
		}
	}
	return true
}

// NewClient dials the authority's Unix socket for the given scope.
func NewClient(socket, scope, token string, timeout time.Duration, codes map[string]error) (*Client, error) {
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket || strings.ContainsAny(socket, "\x00\r\n") ||
		!identifier.MatchString(scope) || !validCredential(token) || timeout <= 0 {
		return nil, ErrInvalid
	}
	registry, err := makeErrorCodes(codes)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socket)
		},
		MaxIdleConns: 16, MaxIdleConnsPerHost: 16, IdleConnTimeout: time.Minute,
		DisableCompression: true, MaxResponseHeaderBytes: 16 << 10,
	}
	return &Client{scope: scope, token: token, transport: transport, errors: registry, http: &http.Client{
		Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *Client) Close() { c.transport.CloseIdleConnections() }

type capabilities struct {
	Version int      `json:"version"`
	Scope   string   `json:"scope"`
	Methods []string `json:"methods"`
}

// RequireMethods proves the serving authority implements the named methods.
func (c *Client) RequireMethods(ctx context.Context, required ...string) error {
	var current capabilities
	if err := c.Call(ctx, "Capabilities", struct{}{}, &current); err != nil {
		return err
	}
	if current.Version != 1 || current.Scope != c.scope {
		return ErrUnsupported
	}
	available := make(map[string]bool, len(current.Methods))
	for _, name := range current.Methods {
		available[name] = true
	}
	for _, name := range required {
		if !available[name] {
			return ErrUnsupported
		}
	}
	return nil
}

func (c *Client) Call(ctx context.Context, name string, in, out any) error {
	if !identifier.MatchString(name) {
		return ErrInvalid
	}
	body, err := json.Marshal(in)
	if err != nil || len(body) > MaxRequestBytes {
		return ErrInvalid
	}
	req, err := c.newRequest(ctx, name, "application/json", body)
	if err != nil {
		return err
	}
	return c.readResponse(ctx, req, out)
}

func (c *Client) newRequest(ctx context.Context, name, contentType string, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/v1/"+c.scope+"/"+name, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", contentType)
	if session, ok := ctx.Value(operatorSessionKey{}).(operatorSession); ok {
		req.Header.Set("X-Comail-Operator-Ticket", session.ticket)
		req.Header.Set("X-Comail-Operator-User-Agent", session.userAgent)
	}
	return req, nil
}

func (c *Client) readResponse(ctx context.Context, req *http.Request, out any) error {
	res, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrUnavailable
	}
	defer res.Body.Close()
	encoded, err := io.ReadAll(io.LimitReader(res.Body, MaxResponseBytes+1))
	if err != nil || len(encoded) > MaxResponseBytes {
		return ErrUnavailable
	}
	var result envelope
	decodeErr := json.Unmarshal(encoded, &result)
	// Preserve wire errors, including unknown codes. Bare authentication
	// rejections are definite; other HTTP failures may follow a committed write.
	if decodeErr != nil || result.Error == "" {
		switch res.StatusCode {
		case http.StatusUnauthorized:
			return ErrUnauthorized
		case http.StatusForbidden:
			return ErrForbidden
		}
	}
	if decodeErr != nil {
		return ErrUnavailable
	}
	if result.Error != "" {
		if err := c.errors.byCode[result.Error]; err != nil {
			return err
		}
		return ErrInternal
	}
	if res.StatusCode != http.StatusOK || len(result.Data) == 0 || json.Unmarshal(result.Data, out) != nil {
		return ErrUnavailable
	}
	return nil
}
