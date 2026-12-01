// SPDX-License-Identifier: AGPL-3.0-or-later

// Package appcontrol carries explicitly registered application operations over
// a host-local Unix socket. It does not expose SQL, reflection, or arbitrary
// store methods. Each application gets a different socket and credential.
package appcontrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/comail-atproto/comail-relay/pkg/operator"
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

type errorCodes struct {
	byCode map[string]error
	names  []string
}

func makeErrorCodes(extra map[string]error) (errorCodes, error) {
	codes := errorCodes{byCode: map[string]error{
		"conflict": ErrConflict, "notfound": ErrNotFound, "unauthorized": ErrUnauthorized, "forbidden": ErrForbidden, "unsupported": ErrUnsupported, "invalid": ErrInvalid,
		"internal": ErrInternal, "unavailable": ErrUnavailable, "cancelled": context.Canceled, "deadline": context.DeadlineExceeded,
	}}
	for name, err := range extra {
		if !(identifier.MatchString(name)) || err == nil || codes.byCode[name] != nil {
			return errorCodes{}, errors.New("application control: invalid error registry")
		}
		codes.byCode[name] = err
	}
	for name := range codes.byCode {
		codes.names = append(codes.names, name)
	}
	sort.Strings(codes.names)
	return codes, nil
}

func (c errorCodes) encode(err error) string {
	for _, name := range c.names {
		if errors.Is(err, c.byCode[name]) {
			return name
		}
	}
	return "internal"
}

func validCredential(token string) bool {
	return len(token) >= 32 && len(token) <= 4096 && !strings.ContainsAny(token, " \t\r\n")
}

// Server serves one application namespace. Construct it once, register the
// fixed operations, and serve it on a filesystem-protected Unix listener.
type Server struct {
	scope        string
	tokenHash    [32]byte
	mux          *http.ServeMux
	errors       errorCodes
	permissions  map[string]operator.Action
	contentTypes map[string]string
	authorize    func(*http.Request, string) (context.Context, error)
}

func NewServer(scope, token string, codes map[string]error) (*Server, error) {
	if !identifier.MatchString(scope) || !validCredential(token) {
		return nil, ErrInvalid
	}
	registry, err := makeErrorCodes(codes)
	if err != nil {
		return nil, err
	}
	server := &Server{scope: scope, tokenHash: sha256.Sum256([]byte(token)), mux: http.NewServeMux(), errors: registry, permissions: make(map[string]operator.Action), contentTypes: make(map[string]string)}
	Register(server, "Capabilities", func(context.Context, struct{}) (capabilities, error) {
		methods := make([]string, 0, len(server.permissions))
		for name := range server.permissions {
			methods = append(methods, name)
		}
		sort.Strings(methods)
		return capabilities{Version: 1, Scope: scope, Methods: methods}, nil
	})
	return server, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	provided := sha256.Sum256([]byte(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") ||
		subtle.ConstantTimeCompare(provided[:], s.tokenHash[:]) != 1 ||
		!strings.HasPrefix(r.URL.Path, "/v1/"+s.scope+"/") {
		s.fail(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		s.fail(w, http.StatusMethodNotAllowed, "unsupported")
		return
	}
	if r.URL.RawQuery != "" {
		s.fail(w, http.StatusBadRequest, "invalid")
		return
	}
	// An omitted session verifier must never turn an operator authority into
	// a service-token-only API, including its readiness endpoint.
	if s.scope == "operator" && s.authorize == nil {
		s.fail(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	handler, pattern := s.mux.Handler(r)
	if pattern == "" {
		s.fail(w, http.StatusNotFound, "unsupported")
		return
	}
	if r.Header.Get("Content-Type") != s.contentTypes[strings.TrimPrefix(r.URL.Path, "/v1/"+s.scope+"/")] {
		s.fail(w, http.StatusBadRequest, "invalid")
		return
	}
	if s.authorize != nil {
		ctx, err := s.authorize(r, strings.TrimPrefix(r.URL.Path, "/v1/"+s.scope+"/"))
		if err != nil {
			status := http.StatusUnauthorized
			if errors.Is(err, ErrForbidden) {
				status = http.StatusForbidden
			}
			s.fail(w, status, s.errors.encode(err))
			return
		}
		r = r.WithContext(ctx)
	}
	handler.ServeHTTP(w, r)
}

func (s *Server) fail(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(envelope{Error: code})
}

// Register binds a typed request and response to an exact operation name.
// Operations retain their original transactions; transport never retries them.
func Register[In, Out any](s *Server, name string, operation func(context.Context, In) (Out, error)) {
	if !identifier.MatchString(name) {
		panic("application control: invalid operation name")
	}
	s.permissions[name] = operator.ActionDestructive
	s.contentTypes[name] = "application/json"
	s.mux.HandleFunc("/v1/"+s.scope+"/"+name, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxRequestBytes))
		if err != nil {
			s.fail(w, http.StatusRequestEntityTooLarge, "invalid")
			return
		}
		if len(bytes.TrimSpace(body)) == 0 || bytes.TrimSpace(body)[0] != '{' {
			s.fail(w, http.StatusBadRequest, "invalid")
			return
		}
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		var in In
		if err := decoder.Decode(&in); err != nil {
			s.fail(w, http.StatusBadRequest, "invalid")
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			s.fail(w, http.StatusBadRequest, "invalid")
			return
		}
		out, err := operation(r.Context(), in)
		if err != nil {
			s.fail(w, http.StatusConflict, s.errors.encode(err))
			return
		}
		writeOperationResult(s, w, out)
	})
}

// Client can only reach the configured Unix socket. Neither request data nor
// an HTTP redirect can select a network destination or receive its credential.
type Client struct {
	scope, token string
	http         *http.Client
	transport    *http.Transport
	errors       errorCodes
}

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

// RequireMethods proves the current authority supports an app's contract.
// Deployment readiness must call this against the serving authority, rather
// than infer compatibility from a repository pin or a previous health receipt.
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
	if !identifier.MatchString(name) {
		return nil, ErrInvalid
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/v1/"+c.scope+"/"+name, bytes.NewReader(body))
	if err != nil {
		return nil, ErrInvalid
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
	if json.Unmarshal(encoded, &result) != nil {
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

func writeOperationResult(s *Server, w http.ResponseWriter, out any) {
	data, err := json.Marshal(out)
	if err != nil || len(data) > MaxResponseBytes-1024 {
		s.fail(w, http.StatusInternalServerError, "internal")
		return
	}
	_ = json.NewEncoder(w).Encode(envelope{Data: data})
}
